//! Managed async long-running tasks (`image.pull`, `image.materialize`, `image.import_raw`,
//! `image.import_ipsw`, `snapshot.promote`, `gc`) with SSE progress streaming and cancellation.

use crate::events::EventBus;
use crate::now_unix_ms;
use anyhow::{bail, Result};
use nai_protocol::{TaskInfo, TaskKind, TaskStatus};
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};

const MAX_RETAINED_TASKS: usize = 256;

struct ManagedTask {
    info: TaskInfo,
    cancel_tx: watch::Sender<bool>,
    updates_tx: broadcast::Sender<TaskInfo>,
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
        let mut list: Vec<TaskInfo> = self
            .tasks
            .lock()
            .values()
            .map(|t| t.info.clone())
            .collect();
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

        tm.update_progress(&info.task_id, 0.5, Some(50), Some(100), Some("hashing".into()));
        let u1 = rx.recv().await.unwrap();
        assert!((u1.progress - 0.5).abs() < 0.01);

        tm.complete_task(&info.task_id, json!({"ok": true}), Some("done".into()));
        let u2 = rx.recv().await.unwrap();
        assert_eq!(u2.status, TaskStatus::Completed);
        assert_eq!(tm.get_task(&info.task_id).unwrap().status, TaskStatus::Completed);
    }
}
