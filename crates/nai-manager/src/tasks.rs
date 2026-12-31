//! Managed async long-running tasks (`image.pull`, `image.materialize`, `image.import_raw`,
//! `image.import_ipsw`, `snapshot.promote`, `gc`) with SSE progress streaming and cancellation.

use crate::events::EventBus;
use crate::now_unix_ms;
use anyhow::{bail, Result};
use nai_protocol::{TaskInfo, TaskKind, TaskLayerProgress, TaskStatus};
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch};

const MAX_RETAINED_TASKS: usize = 256;
/// Minimum interval between streamed per-layer updates (phase changes always go through).
const LAYER_UPDATE_INTERVAL: Duration = Duration::from_millis(80);

struct ManagedTask {
    info: TaskInfo,
    cancel_tx: watch::Sender<bool>,
    updates_tx: broadcast::Sender<TaskInfo>,
    last_layer_emit: Option<Instant>,
}

pub(crate) struct TaskManager {
    tasks: Mutex<HashMap<String, ManagedTask>>,
    events: Arc<EventBus>,
}

impl TaskManager {
    pub(crate) fn new(events: Arc<EventBus>) -> Self {
        Self {
            tasks: Mutex::new(HashMap::new()),
            events,
        }
    }

    pub(crate) fn create_task(
        &self,
        kind: TaskKind,
        message: impl Into<String>,
    ) -> (TaskInfo, watch::Receiver<bool>) {
        let task_id = format!("task-{}", &uuid::Uuid::new_v4().to_string()[..12]);
        let info = TaskInfo {
            task_id: task_id.clone(),
            kind,
            status: TaskStatus::Running,
            progress: 0.0,
            message: Some(message.into()),
            bytes_done: None,
            bytes_total: None,
            layers: Vec::new(),
            result: None,
            error: None,
            created_at_unix_ms: now_unix_ms(),
            finished_at_unix_ms: None,
        };
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (updates_tx, _) = broadcast::channel(64);
        {
            let mut map = self.tasks.lock();
            if map.len() >= MAX_RETAINED_TASKS {
                // Evict oldest finished task if any.
                if let Some(oldest_id) = map
                    .values()
                    .filter(|t| t.info.status.is_terminal())
                    .min_by_key(|t| t.info.created_at_unix_ms)
                    .map(|t| t.info.task_id.clone())
                {
                    map.remove(&oldest_id);
                }
            }
            map.insert(
                task_id.clone(),
                ManagedTask {
                    info: info.clone(),
                    cancel_tx,
                    updates_tx,
                    last_layer_emit: None,
                },
            );
        }
        self.events.emit(
            "task.created",
            "task",
            &task_id,
            serde_json::to_value(&info).unwrap_or(Value::Null),
        );
        (info, cancel_rx)
    }

    pub(crate) fn update_progress(
        &self,
        task_id: &str,
        progress: f32,
        bytes_done: Option<u64>,
        bytes_total: Option<u64>,
        message: Option<String>,
    ) {
        let snapshot = {
            let mut map = self.tasks.lock();
            let Some(task) = map.get_mut(task_id) else {
                return;
            };
            if task.info.status.is_terminal() {
                return;
            }
            task.info.status = TaskStatus::Running;
            task.info.progress = progress.clamp(0.0, 1.0);
            if bytes_done.is_some() {
                task.info.bytes_done = bytes_done;
            }
            if bytes_total.is_some() {
                task.info.bytes_total = bytes_total;
            }
            if message.is_some() {
                task.info.message = message;
            }
            let snap = task.info.clone();
            let _ = task.updates_tx.send(snap.clone());
            snap
        };
        self.events.emit(
            "task.progress",
            "task",
            task_id,
            serde_json::to_value(&snapshot).unwrap_or(Value::Null),
        );
    }

    /// Upsert one per-layer progress entry (`pull` / `materialize`) and derive the task-wide
    /// progress from the summed layer bytes so `TaskInfo.progress` stays coherent.
    pub(crate) fn update_layer_progress(&self, task_id: &str, layer: TaskLayerProgress) {
        let snapshot = {
            let mut map = self.tasks.lock();
            let Some(task) = map.get_mut(task_id) else {
                return;
            };
            if task.info.status.is_terminal() {
                return;
            }
            // Only throttle pure byte-progress updates: first sightings and phase transitions
            // must always reach subscribers so every bar appears and changes state promptly.
            let existing_pos = task
                .info
                .layers
                .iter()
                .position(|existing| existing.index == layer.index);
            let progress_only = existing_pos
                .map(|pos| task.info.layers[pos].state == layer.state)
                .unwrap_or(false);
            if progress_only {
                if let Some(last) = task.last_layer_emit {
                    if last.elapsed() < LAYER_UPDATE_INTERVAL {
                        return;
                    }
                }
            }
            match existing_pos {
                Some(pos) => task.info.layers[pos] = layer,
                None => task.info.layers.push(layer),
            }
            task.info.layers.sort_by_key(|l| l.index);

            let total: u64 = task.info.layers.iter().map(|l| l.bytes_total).sum();
            let done: u64 = task
                .info
                .layers
                .iter()
                .map(|l| l.bytes_done.min(l.bytes_total))
                .sum();
            if total > 0 {
                let ratio = (done as f32 / total as f32).clamp(0.0, 1.0);
                // Layer transfer is the bulk of the work; cap at 0.95 until the task completes.
                task.info.progress = (ratio * 0.95).min(0.95);
                task.info.bytes_done = Some(done);
                task.info.bytes_total = Some(total);
            }
            let active = task
                .info
                .layers
                .iter()
                .filter(|l| !matches!(l.state.as_str(), "done" | "failed" | "lazy" | "cached"))
                .count();
            if active > 0 {
                task.info.status = TaskStatus::Running;
            }
            let finished = task
                .info
                .layers
                .iter()
                .filter(|l| matches!(l.state.as_str(), "done" | "failed" | "lazy" | "cached"))
                .count();
            let count = task.info.layers.len();
            task.info.message = Some(format!(
                "Transferring {finished}/{count} layer(s), {:.1}/{:.1} MiB",
                done as f64 / 1048576.0,
                total as f64 / 1048576.0
            ));
            task.last_layer_emit = Some(Instant::now());
            let snap = task.info.clone();
            let _ = task.updates_tx.send(snap.clone());
            snap
        };
        self.events.emit(
            "task.progress",
            "task",
            task_id,
            serde_json::to_value(&snapshot).unwrap_or(Value::Null),
        );
    }

    pub(crate) fn complete_task(&self, task_id: &str, result: Value, message: Option<String>) {
        let snapshot = {
            let mut map = self.tasks.lock();
            let Some(task) = map.get_mut(task_id) else {
                return;
            };
            if task.info.status.is_terminal() {
                return;
            }
            task.info.status = TaskStatus::Completed;
            task.info.progress = 1.0;
            task.info.result = Some(result);
            if message.is_some() {
                task.info.message = message;
            }
            task.info.finished_at_unix_ms = Some(now_unix_ms());
            let snap = task.info.clone();
            let _ = task.updates_tx.send(snap.clone());
            snap
        };
        self.events.emit(
            "task.completed",
            "task",
            task_id,
            serde_json::to_value(&snapshot).unwrap_or(Value::Null),
        );
    }

    pub(crate) fn fail_task(&self, task_id: &str, err: impl Into<String>) {
        let err_str = err.into();
        let snapshot = {
            let mut map = self.tasks.lock();
            let Some(task) = map.get_mut(task_id) else {
                return;
            };
            if task.info.status.is_terminal() {
                return;
            }
            task.info.status = TaskStatus::Failed;
            task.info.error = Some(err_str.clone());
            task.info.message = Some(err_str);
            task.info.finished_at_unix_ms = Some(now_unix_ms());
            let snap = task.info.clone();
            let _ = task.updates_tx.send(snap.clone());
            snap
        };
        self.events.emit(
            "task.failed",
            "task",
            task_id,
            serde_json::to_value(&snapshot).unwrap_or(Value::Null),
        );
    }

    pub(crate) fn cancel_task(&self, task_id: &str) -> Result<TaskInfo> {
        let snapshot = {
            let mut map = self.tasks.lock();
            let Some(task) = map.get_mut(task_id) else {
                bail!("unknown task '{task_id}'");
            };
            let _ = task.cancel_tx.send(true);
            if !task.info.status.is_terminal() {
                task.info.status = TaskStatus::Cancelled;
                task.info.message = Some("cancelled by user".to_string());
                task.info.finished_at_unix_ms = Some(now_unix_ms());
                let snap = task.info.clone();
                let _ = task.updates_tx.send(snap.clone());
                snap
            } else {
                task.info.clone()
            }
        };
        self.events.emit(
            "task.cancelled",
            "task",
            task_id,
            serde_json::to_value(&snapshot).unwrap_or(Value::Null),
        );
        Ok(snapshot)
    }

    pub(crate) fn list_tasks(&self) -> Vec<TaskInfo> {
        let mut list: Vec<TaskInfo> = self.tasks.lock().values().map(|t| t.info.clone()).collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_unix_ms));
        list
    }

    pub(crate) fn get_task(&self, task_id: &str) -> Option<TaskInfo> {
        self.tasks.lock().get(task_id).map(|t| t.info.clone())
    }

    pub(crate) fn subscribe(
        &self,
        task_id: &str,
    ) -> Option<(TaskInfo, broadcast::Receiver<TaskInfo>)> {
        let map = self.tasks.lock();
        let task = map.get(task_id)?;
        Some((task.info.clone(), task.updates_tx.subscribe()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn task_lifecycle_emits_events_and_supports_subscription() {
        let bus = Arc::new(EventBus::new());
        let tm = TaskManager::new(Arc::clone(&bus));
        let (info, _cancel) = tm.create_task(TaskKind::SnapshotPromote, "promoting snap-1");
        let (snap, mut rx) = tm.subscribe(&info.task_id).unwrap();
        assert_eq!(snap.status, TaskStatus::Running);

        tm.update_progress(
            &info.task_id,
            0.5,
            Some(50),
            Some(100),
            Some("hashing".into()),
        );
        let u1 = rx.recv().await.unwrap();
        assert!((u1.progress - 0.5).abs() < 0.01);

        tm.complete_task(&info.task_id, json!({"ok": true}), Some("done".into()));
        let u2 = rx.recv().await.unwrap();
        assert_eq!(u2.status, TaskStatus::Completed);
        assert_eq!(
            tm.get_task(&info.task_id).unwrap().status,
            TaskStatus::Completed
        );
    }

    #[test]
    fn layer_progress_upserts_and_drives_task_level_bytes() {
        let bus = Arc::new(EventBus::new());
        let tm = TaskManager::new(Arc::clone(&bus));
        let (info, _cancel) = tm.create_task(TaskKind::ImagePull, "pulling img");
        let tid = &info.task_id;

        let layer = |index: usize, done: u64, total: u64, state: &str| TaskLayerProgress {
            label: format!("layer-{index}.obd"),
            digest: None,
            index,
            bytes_done: done,
            bytes_total: total,
            state: state.to_string(),
        };

        tm.update_layer_progress(tid, layer(0, 0, 1000, "waiting"));
        tm.update_layer_progress(tid, layer(1, 0, 1000, "waiting"));
        let snap = tm.get_task(tid).unwrap();
        assert_eq!(snap.layers.len(), 2);
        assert_eq!(snap.bytes_total, Some(2000));
        assert_eq!(snap.bytes_done, Some(0));

        tm.update_layer_progress(tid, layer(0, 500, 1000, "downloading"));
        let snap = tm.get_task(tid).unwrap();
        assert_eq!(snap.bytes_done, Some(500));
        assert!(
            (snap.progress - 0.2375).abs() < 0.01,
            "got {}",
            snap.progress
        );

        // Terminal layer states replace the previous entry rather than appending.
        tm.update_layer_progress(tid, layer(0, 1000, 1000, "done"));
        tm.update_layer_progress(tid, layer(1, 1000, 1000, "done"));
        let snap = tm.get_task(tid).unwrap();
        assert_eq!(snap.layers.len(), 2);
        assert_eq!(snap.bytes_done, Some(2000));
        assert!((snap.progress - 0.95).abs() < 0.01, "got {}", snap.progress);
    }
}
