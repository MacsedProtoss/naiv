//! Out-of-process hardware screen recorder supervisor for `nai-vmm`.
//!
//! Spawns a detached `nai-vmm --recorder-for <ctrl.sock> --record <out.mp4> ...`
//! child process that imports the VM's triple-buffered global `IOSurface` ring
//! with zero CPU copies and encodes directly via Apple Silicon VideoToolbox
//! (HEVC / H.264) into fragmented MP4 (`.mp4` / `.mov`).
//!
//! Keeping VideoToolbox and `AVAssetWriter` out of the `nai-vmm` process has
//! three key benefits:
//! - Zero impact on `nai-vmm` COW fork / snapshot state (`vmstate.bin` stays untouched).
//! - Even if `nai-manager` `SIGKILL`s `nai-vmm`, the kernel closes `ctrl.sock` ->
//!   the recorder receives EOF and cleanly flushes the final fMP4 fragment on exit.
//! - Encoder failures or slow disk I/O can never stall guest vCPUs or `PGDisplay`.

use anyhow::{bail, Context, Result};
use nai_gpu::recorder::{RecorderStats, VideoCodec};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub(crate) struct StartRecordingParams {
    pub output: PathBuf,
    pub codec: VideoCodec,
    /// `Some(fps)` caps encoding rate (default 30); `None` records uncapped VFR.
    pub max_fps: Option<u32>,
    /// `0` lets VideoToolbox choose a sensible default for resolution/codec.
    pub bitrate_bps: u32,
    /// `0` follows the first guest frame's native width.
    pub width: u32,
    /// `0` follows the first guest frame's native height.
    pub height: u32,
    pub max_duration_secs: Option<u64>,
    pub faststart: bool,
}

struct ActiveRecorder {
    child: Child,
    pid: u32,
    output: PathBuf,
    stats_path: PathBuf,
    log_path: PathBuf,
    codec: VideoCodec,
    max_fps: Option<u32>,
    bitrate_bps: u32,
    width: u32,
    height: u32,
    started_at: Instant,
}

struct SupervisorState {
    active: Option<ActiveRecorder>,
    last_recording: Option<Value>,
}

pub(crate) struct RecorderSupervisor {
    control_sock: PathBuf,
    run_dir: PathBuf,
    seq: AtomicU64,
    external_recorders: AtomicUsize,
    state: Mutex<SupervisorState>,
}

/// RAII guard tracking an active external recorder subscribed via `display_subscribe`.
pub(crate) struct ExternalRecorderGuard {
    supervisor: Arc<RecorderSupervisor>,
}

impl Drop for ExternalRecorderGuard {
    fn drop(&mut self) {
        self.supervisor
            .external_recorders
            .fetch_sub(1, Ordering::AcqRel);
    }
}

impl RecorderSupervisor {
    pub(crate) fn new(control_sock: PathBuf, run_dir: PathBuf) -> Self {
        Self {
            control_sock,
            run_dir,
            seq: AtomicU64::new(1),
            external_recorders: AtomicUsize::new(0),
            state: Mutex::new(SupervisorState {
                active: None,
                last_recording: None,
            }),
        }
    }

    /// Track an external foreground recorder (`naiv gui record`) while its stream is open.
    pub(crate) fn acquire_external_guard(self: &Arc<Self>) -> ExternalRecorderGuard {
        self.external_recorders.fetch_add(1, Ordering::AcqRel);
        ExternalRecorderGuard {
            supervisor: Arc::clone(self),
        }
    }

    /// Returns `true` if either a supervised background recording or an external
    /// `display_subscribe` recorder is currently active.
    pub(crate) fn is_recording(&self) -> bool {
        if self.external_recorders.load(Ordering::Acquire) > 0 {
            return true;
        }
        let mut guard = self.state.lock();
        reap_if_exited(&mut guard);
        guard.active.is_some()
    }

    /// Start a background out-of-process hardware recording attached to this VM's `control_sock`.
    pub(crate) fn start(&self, params: StartRecordingParams) -> Result<Value> {
        if params.output.as_os_str().is_empty() {
            bail!("recording output path must not be empty");
        }
        if (params.width == 0) != (params.height == 0) {
            bail!("specify both width and height, or omit both to follow guest resolution");
        }
        if let Some(parent) = params.output.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("create recording output directory {}", parent.display())
                })?;
            }
        }

        // First reap any exited child and reject overlapping recordings.
        {
            let mut guard = self.state.lock();
            reap_if_exited(&mut guard);
            if let Some(ref active) = guard.active {
                bail!(
                    "VM is already recording to {} (pid {}); call record_stop first",
                    active.output.display(),
                    active.pid
                );
            }
        }

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let stats_path = self.run_dir.join(format!("recorder-{seq}.stats.json"));
        let _ = std::fs::remove_file(&stats_path);
        let log_path = self.run_dir.join("recorder.log");
        let log_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .with_context(|| format!("open recorder log {}", log_path.display()))?;

        let exe = std::env::current_exe().context("resolve nai-vmm executable path")?;
        let mut cmd = Command::new(&exe);
        cmd.arg("--recorder-for")
            .arg(&self.control_sock)
            .arg("--record")
            .arg(&params.output)
            .arg("--record-codec")
            .arg(params.codec.as_str())
            .arg("--record-fps")
            .arg(params.max_fps.unwrap_or(0).to_string())
            .arg("--record-bitrate")
            .arg(params.bitrate_bps.to_string())
            .arg("--record-width")
            .arg(params.width.to_string())
            .arg("--record-height")
            .arg(params.height.to_string())
            .arg("--record-stats-json")
            .arg(&stats_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file));

        if let Some(secs) = params.max_duration_secs {
            cmd.arg("--record-max-duration").arg(secs.to_string());
        }
        if params.faststart {
            cmd.arg("--record-faststart");
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn detached hardware recorder {}", exe.display()))?;
        let pid = child.id();

        // Give the child a brief window to catch immediate startup errors (invalid path, etc.).
        std::thread::sleep(Duration::from_millis(40));
        if let Some(status) = child.try_wait()? {
            let tail = read_log_tail(&log_path);
            let _ = std::fs::remove_file(&stats_path);
            bail!(
                "recorder exited immediately ({status}): {}",
                if tail.is_empty() {
                    "see recorder.log".to_string()
                } else {
                    tail
                }
            );
        }

        let response = json!({
            "recording": true,
            "pid": pid,
            "output": params.output,
            "codec": params.codec.as_str(),
            "max_fps": params.max_fps,
            "bitrate_bps": params.bitrate_bps,
            "width": params.width,
            "height": params.height,
            "faststart": params.faststart,
            "log_path": log_path,
        });

        let mut guard = self.state.lock();
        if let Some(ref existing) = guard.active {
            // Concurrent record_start raced us; cleanly stop our duplicate child.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            let _ = child.wait();
            let _ = std::fs::remove_file(&stats_path);
            bail!(
                "VM is already recording to {} (pid {}); call record_stop first",
                existing.output.display(),
                existing.pid
            );
        }
        guard.active = Some(ActiveRecorder {
            child,
            pid,
            output: params.output,
            stats_path,
            log_path,
            codec: params.codec,
            max_fps: params.max_fps,
            bitrate_bps: params.bitrate_bps,
            width: params.width,
            height: params.height,
            started_at: Instant::now(),
        });

        tracing::info!(pid, "started detached hardware screen recorder");
        Ok(response)
    }

    /// Inspect current (or most recently finished) background recording status.
    pub(crate) fn status(&self) -> Value {
        let mut guard = self.state.lock();
        reap_if_exited(&mut guard);

        if let Some(ref active) = guard.active {
            let file_bytes = std::fs::metadata(&active.output)
                .map(|m| m.len())
                .unwrap_or(0);
            json!({
                "recording": true,
                "pid": active.pid,
                "output": active.output,
                "codec": active.codec.as_str(),
                "max_fps": active.max_fps,
                "bitrate_bps": active.bitrate_bps,
                "width": active.width,
                "height": active.height,
                "elapsed_ms": active.started_at.elapsed().as_millis() as u64,
                "file_bytes": file_bytes,
                "log_path": active.log_path,
            })
        } else {
            json!({
                "recording": false,
                "last_recording": guard.last_recording,
            })
        }
    }

    /// Gracefully stop the active recorder with `SIGTERM` and wait up to `timeout` for MP4 flush.
    pub(crate) fn stop(&self, timeout: Duration) -> Result<Value> {
        let active_opt = {
            let mut guard = self.state.lock();
            reap_if_exited(&mut guard);
            guard.active.take()
        };

        let Some(mut active) = active_opt else {
            let guard = self.state.lock();
            return Ok(json!({
                "recording": false,
                "stopped": false,
                "message": "no active recording",
                "last_recording": guard.last_recording,
            }));
        };

        let status = match active.child.try_wait()? {
            Some(st) => st,
            None => {
                unsafe {
                    libc::kill(active.pid as libc::pid_t, libc::SIGTERM);
                }
                wait_with_timeout(&mut active.child, timeout)?
            }
        };

        let summary = build_completed_summary(&active, status);
        let _ = std::fs::remove_file(&active.stats_path);

        let mut resp = summary.clone();
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("recording".to_string(), Value::Bool(false));
            obj.insert("stopped".to_string(), Value::Bool(true));
        }

        {
            let mut guard = self.state.lock();
            guard.last_recording = Some(summary);
        }

        tracing::info!(
            pid = active.pid,
            output = %active.output.display(),
            status = %status,
            "stopped detached hardware screen recorder"
        );
        Ok(resp)
    }
}

fn reap_if_exited(state: &mut SupervisorState) {
    let exited_status = match state.active.as_mut() {
        Some(active) => match active.child.try_wait() {
            Ok(Some(st)) => Some(st),
            _ => None,
        },
        None => None,
    };
    if let Some(status) = exited_status {
        if let Some(active) = state.active.take() {
            let summary = build_completed_summary(&active, status);
            let _ = std::fs::remove_file(&active.stats_path);
            state.last_recording = Some(summary);
        }
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait()?;
            bail!("recorder did not finish flushing within {timeout:?} and was killed ({status})");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn build_completed_summary(active: &ActiveRecorder, status: ExitStatus) -> Value {
    let stats = std::fs::read_to_string(&active.stats_path)
        .ok()
        .and_then(|s| serde_json::from_str::<RecorderStats>(&s).ok());
    let file_bytes = std::fs::metadata(&active.output)
        .map(|m| m.len())
        .unwrap_or(0);
    let log_tail = if !status.success() {
        let t = read_log_tail(&active.log_path);
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    } else {
        None
    };

    json!({
        "pid": active.pid,
        "output": active.output,
        "codec": active.codec.as_str(),
        "max_fps": active.max_fps,
        "elapsed_ms": active.started_at.elapsed().as_millis() as u64,
        "file_bytes": file_bytes,
        "exit_code": status.code(),
        "success": status.success(),
        "stats": stats,
        "log_path": active.log_path,
        "error_tail": log_tail,
    })
}

fn read_log_tail(path: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return String::new();
    };
    raw.lines()
        .rev()
        .take(5)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_recorder_guard_toggles_is_recording() {
        let sup = Arc::new(RecorderSupervisor::new(
            PathBuf::from("/tmp/nai-test.ctrl.sock"),
            PathBuf::from("/tmp"),
        ));
        assert!(!sup.is_recording());
        {
            let _g1 = sup.acquire_external_guard();
            assert!(sup.is_recording());
            {
                let _g2 = sup.acquire_external_guard();
                assert!(sup.is_recording());
            }
            assert!(sup.is_recording());
        }
        assert!(!sup.is_recording());
    }
}
