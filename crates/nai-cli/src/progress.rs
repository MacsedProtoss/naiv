//! Docker-style terminal progress rendering for `nai` (`pull`, `materialize`, `push`, `build`).
//!
//! Two rendering shapes are provided:
//! - [`LayerBars`]: one `indicatif` bar per OCI layer inside a `MultiProgress`, mirroring
//!   `docker pull` / `docker push` (per-layer bytes, rate, and terminal state).
//! - [`TaskProgress`]: consumes `TaskInfo` SSE updates and drives [`LayerBars`] when per-layer
//!   data is present, otherwise a single spinner showing the task message and percentage.
//!
//! Everything is drawn on **stderr** so `stdout` stays machine-parseable, and rendering is
//! disabled automatically for non-TTY output, `-o json`, `-q`, and `TERM=dumb`.

use crate::output::OutputCtx;
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use nai_protocol::{TaskInfo, TaskLayerProgress};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Whether animated progress output should be drawn for this invocation.
pub fn progress_enabled(out: &OutputCtx) -> bool {
    std::io::stderr().is_terminal()
        && !out.is_json()
        && !out.quiet
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

fn active_style() -> ProgressStyle {
    ProgressStyle::with_template(
        "{prefix:>26} {bar:24.cyan/blue} {bytes:>9} / {total_bytes:<9} {msg}",
    )
    .unwrap_or_else(|_| ProgressStyle::default_bar())
    .progress_chars("=>-")
}

fn passive_style() -> ProgressStyle {
    ProgressStyle::with_template("{prefix:>26} {wide_msg}")
        .unwrap_or_else(|_| ProgressStyle::default_bar())
}

fn phase_message(state: &str, is_push: bool) -> &'static str {
    match state {
        "waiting" => "Waiting",
        "hashing" => "Hashing",
        "downloading" => "Downloading",
        "uploading" => "Uploading",
        "cached" => "Already exists",
        "lazy" => "Lazy (on-demand)",
        "done" => {
            if is_push {
                "Pushed"
            } else {
                "Pull complete"
            }
        }
        "failed" => "Failed",
        _ => "Waiting",
    }
}

fn is_terminal_state(state: &str) -> bool {
    matches!(state, "done" | "cached" | "lazy" | "failed")
}

/// One bar per layer, rendered like `docker pull` / `docker push`.
///
/// Methods take `&self` so the struct can be shared through the `nai-oci` progress sink.
pub struct LayerBars {
    multi: MultiProgress,
    bars: Mutex<HashMap<usize, ProgressBar>>,
    label_width: usize,
    is_push: bool,
}

impl LayerBars {
    pub fn new(is_push: bool) -> Self {
        Self {
            multi: MultiProgress::with_draw_target(ProgressDrawTarget::stderr_with_hz(10)),
            bars: Mutex::new(HashMap::new()),
            label_width: 24,
            is_push,
        }
    }

    /// Create (or reuse) the bar for `index` and apply one layer update.
    pub fn apply(&self, layer: &TaskLayerProgress) {
        let mut bars = self.bars.lock().unwrap_or_else(|e| e.into_inner());
        let bar = bars.entry(layer.index).or_insert_with(|| {
            let bar = self.multi.add(ProgressBar::new(0));
            bar.set_style(passive_style());
            bar
        });

        let prefix = format!(
            "{:>width$}",
            truncate(&layer.label, self.label_width),
            width = self.label_width
        );
        bar.set_prefix(prefix);

        let message = phase_message(&layer.state, self.is_push);
        if is_terminal_state(&layer.state) {
            bar.set_style(passive_style());
            if layer.state == "failed" {
                bar.abandon_with_message(format!("[!!] {message}"));
            } else {
                bar.finish_with_message(format!("[ok] {message}"));
            }
        } else if layer.state == "waiting" {
            bar.set_style(passive_style());
            bar.set_message(message);
        } else {
            bar.set_style(active_style());
            if layer.bytes_total > 0 {
                bar.set_length(layer.bytes_total);
            }
            bar.set_position(layer.bytes_done);
            bar.set_message(message);
        }
    }

    /// Clear every bar (used before printing the final summary).
    pub fn clear(&self) {
        let mut bars = self.bars.lock().unwrap_or_else(|e| e.into_inner());
        for (_, bar) in bars.drain() {
            bar.finish_and_clear();
        }
        let _ = self.multi.clear();
    }
}

impl Drop for LayerBars {
    fn drop(&mut self) {
        self.clear();
    }
}

fn truncate(label: &str, width: usize) -> String {
    if label.chars().count() <= width {
        return label.to_string();
    }
    let keep = width.saturating_sub(1);
    let mut out: String = label.chars().take(keep).collect();
    out.push('…');
    out
}

/// Build a `nai-oci` progress sink that feeds one [`LayerBars`] instance
/// (used by the in-process `pull --no-register` / `push` paths).
pub fn layer_sink(bars: Arc<LayerBars>) -> nai_oci::ProgressSink {
    let sink: nai_oci::ProgressSink = Arc::new(move |lp: nai_oci::LayerProgress| {
        bars.apply(&TaskLayerProgress {
            label: lp.label,
            digest: lp.digest,
            index: lp.index,
            bytes_done: lp.bytes_done,
            bytes_total: lp.bytes_total,
            state: lp.phase.as_str().to_string(),
        });
    });
    sink
}

/// Aggregated renderer for one background task (`TaskInfo` stream).
pub struct TaskProgress {
    enabled: bool,
    bars: Option<LayerBars>,
    spinner: Option<ProgressBar>,
}

impl TaskProgress {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            bars: None,
            spinner: None,
        }
    }

    /// Apply one `TaskInfo` snapshot: per-layer bars when available, else a spinner.
    pub fn update(&mut self, info: &TaskInfo) {
        if !self.enabled {
            return;
        }
        if !info.layers.is_empty() {
            if let Some(spinner) = self.spinner.take() {
                spinner.finish_and_clear();
            }
            let bars = self.bars.get_or_insert_with(|| LayerBars::new(false));
            for layer in &info.layers {
                bars.apply(layer);
            }
            return;
        }

        let spinner = self.spinner.get_or_insert_with(|| {
            let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr_with_hz(10));
            bar.set_style(
                ProgressStyle::with_template("{spinner:.cyan} {msg} [{elapsed_precise}]")
                    .unwrap_or_else(|_| ProgressStyle::default_spinner()),
            );
            bar.enable_steady_tick(Duration::from_millis(100));
            bar
        });
        let msg = info
            .message
            .clone()
            .unwrap_or_else(|| "Working".to_string());
        spinner.set_message(format!("{:.0}% {msg}", info.progress * 100.0));
    }

    /// Finish the task UI, clearing live bars and optionally printing a summary line
    /// (only when animation is enabled, so piped/quiet/JSON output stays untouched).
    pub fn finish(&mut self, summary: Option<&str>) {
        if let Some(spinner) = self.spinner.take() {
            spinner.finish_and_clear();
        }
        if let Some(bars) = self.bars.take() {
            bars.clear();
        }
        if let Some(summary) = summary {
            if self.enabled {
                eprintln!("{summary}");
            }
        }
    }
}

impl Drop for TaskProgress {
    fn drop(&mut self) {
        self.finish(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{TaskInfo, TaskKind, TaskStatus};

    fn info_with_layers(layers: Vec<TaskLayerProgress>) -> TaskInfo {
        TaskInfo {
            task_id: "task-test".into(),
            kind: TaskKind::ImagePull,
            status: TaskStatus::Running,
            progress: 0.5,
            message: Some("Transferring 1/2 layer(s)".into()),
            bytes_done: Some(512),
            bytes_total: Some(1024),
            layers,
            result: None,
            error: None,
            created_at_unix_ms: 0,
            finished_at_unix_ms: None,
        }
    }

    #[test]
    fn phase_messages_match_docker_wording() {
        assert_eq!(phase_message("waiting", false), "Waiting");
        assert_eq!(phase_message("downloading", false), "Downloading");
        assert_eq!(phase_message("done", false), "Pull complete");
        assert_eq!(phase_message("done", true), "Pushed");
        assert_eq!(phase_message("lazy", false), "Lazy (on-demand)");
    }

    #[test]
    fn terminal_states_are_classified() {
        for state in ["done", "cached", "lazy", "failed"] {
            assert!(is_terminal_state(state), "{state} should be terminal");
        }
        for state in ["waiting", "hashing", "downloading", "uploading"] {
            assert!(!is_terminal_state(state), "{state} should be active");
        }
    }

    #[test]
    fn truncate_keeps_short_labels_and_ellipsizes_long_ones() {
        assert_eq!(truncate("aux.img", 24), "aux.img");
        let long = "layer-0.aaaaaaaaaaaaaaaaaaaaaaaaaaaa.obd";
        let cut = truncate(long, 10);
        assert_eq!(cut.chars().count(), 10);
        assert!(cut.ends_with('…'));
    }

    #[test]
    fn disabled_progress_never_creates_widgets() {
        let mut tp = TaskProgress::new(false);
        tp.update(&info_with_layers(vec![TaskLayerProgress {
            label: "aux.img".into(),
            digest: None,
            index: 0,
            bytes_done: 0,
            bytes_total: 0,
            state: "waiting".into(),
        }]));
        assert!(tp.bars.is_none());
        assert!(tp.spinner.is_none());
        tp.finish(Some("done"));
    }
}

/// BuildKit-style build view: a header bar tracking overall step count, a detail line for the
/// current slow phase (bytes when the backend reports them), and `COPY`/`RUN` logs printed above.
///
/// Only used for `nai build --progress=tty` (or `auto` on a TTY); `plain` keeps the line-based
/// renderer in `cmd::build`.
pub struct BuildView {
    multi: MultiProgress,
    header: ProgressBar,
    detail: ProgressBar,
    logs: Mutex<BuildLogBuffer>,
}

#[derive(Default)]
struct BuildLogBuffer {
    stdout: String,
    stderr: String,
}

impl Default for BuildView {
    fn default() -> Self {
        Self::new()
    }
}

impl BuildView {
    pub fn new() -> Self {
        // Defensive: never emit escape sequences when stderr is not a terminal.
        let target = if std::io::stderr().is_terminal() {
            ProgressDrawTarget::stderr_with_hz(10)
        } else {
            ProgressDrawTarget::hidden()
        };
        let multi = MultiProgress::with_draw_target(target);
        let header = multi.add(ProgressBar::new(0));
        header.set_style(
            ProgressStyle::with_template("{spinner:.cyan} [{pos}/{len}] {msg} [{elapsed_precise}]")
                .unwrap_or_else(|_| ProgressStyle::default_bar())
                .progress_chars("=>-"),
        );
        header.enable_steady_tick(Duration::from_millis(100));
        header.set_message("starting builder");
        let detail = multi.add(ProgressBar::new(0));
        detail.set_style(passive_style());
        detail.set_message("waiting for builder VM");
        Self {
            multi,
            header,
            detail,
            logs: Mutex::new(BuildLogBuffer::default()),
        }
    }

    fn println(&self, line: &str) {
        if !line.trim().is_empty() {
            let _ = self.multi.println(line);
        }
    }

    fn phase_detail(
        &self,
        phase: &str,
        message: &str,
        bytes_done: Option<u64>,
        bytes_total: Option<u64>,
    ) {
        match (bytes_done, bytes_total) {
            (Some(done), Some(total)) if total > 0 => {
                self.detail.set_style(active_style());
                self.detail.set_length(total);
                self.detail.set_position(done.min(total));
                self.detail.set_message(format!("[{phase}] {message}"));
            }
            _ => {
                self.detail.set_style(passive_style());
                self.detail.set_message(format!("[{phase}] {message}"));
            }
        }
    }

    /// Flush complete lines from a buffered `StepLog` chunk.
    fn append_log(&self, stream: &str, data: &str) {
        let mut buf = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        let slot = if stream == "stderr" {
            &mut buf.stderr
        } else {
            &mut buf.stdout
        };
        slot.push_str(data);
        while let Some(idx) = slot.find('\n') {
            let line: String = slot.drain(..=idx).collect();
            let text = line.trim_end_matches(['\r', '\n']);
            if !text.trim().is_empty() {
                let _ = self.multi.println(text);
            }
        }
        // Guard against pathological no-newline streams (e.g. progress dots) ballooning memory.
        if slot.len() > 8192 {
            let text = std::mem::take(slot);
            let _ = self.multi.println(text);
        }
    }

    /// Apply one `BuildEvent` to the live view.
    pub fn on_event(&self, ev: &nai_protocol::api::BuildEvent) {
        use nai_protocol::api::BuildEvent as Ev;
        match ev {
            Ev::Started {
                total_steps, stage, ..
            } => {
                self.header.set_length(*total_steps as u64);
                self.header
                    .set_message(format!("stage {}", stage.as_deref().unwrap_or("default")));
            }
            Ev::StepStart {
                step_index,
                total_steps,
                stage,
                instruction,
            } => {
                self.header.set_length(*total_steps as u64);
                self.header.set_position(*step_index as u64);
                self.header.set_message(format!("({stage}) {instruction}"));
                self.detail.set_style(passive_style());
                self.detail.set_message(format!(
                    "step {}/{} starting",
                    step_index + 1,
                    total_steps
                ));
            }
            Ev::StepCached {
                step_index,
                layer_digest,
                ..
            } => {
                let dig = layer_digest
                    .as_deref()
                    .map(|d| format!(" ({})", &d[..d.len().min(19)]))
                    .unwrap_or_default();
                self.println(&format!("  --> CACHED [step {}]{dig}", step_index + 1));
            }
            Ev::StepLog { stream, data, .. } => self.append_log(stream, data),
            Ev::StepSeal {
                layer_digest,
                size_bytes,
                empty,
                duration_ms,
                ..
            } => {
                if *empty {
                    self.println(&format!(
                        "  --> sealed empty delta (skipped, {duration_ms}ms)"
                    ));
                } else {
                    let dig = layer_digest.as_deref().unwrap_or("sha256:unknown");
                    self.println(&format!(
                        "  --> sealed layer {} ({}, {}ms)",
                        &dig[..dig.len().min(19)],
                        crate::output::format_bytes(*size_bytes),
                        duration_ms
                    ));
                }
            }
            Ev::StepProgress {
                phase,
                message,
                bytes_done,
                bytes_total,
                done,
                ..
            } => {
                self.phase_detail(phase, message, *bytes_done, *bytes_total);
                if *done {
                    self.println(&format!("  --> [{phase}] {message}"));
                }
            }
            Ev::Warning { message } => self.println(&format!("warning: {message}")),
            Ev::StepDone { .. } | Ev::Done { .. } | Ev::Error { .. } => {}
        }
    }

    /// Clear the live view before the caller prints the final summary.
    pub fn finish(&self) {
        self.header.finish_and_clear();
        self.detail.finish_and_clear();
        let _ = self.multi.clear();
    }
}

impl Drop for BuildView {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Single-line byte transfer bar used by `nai cp` and `nai image init` (IPSW).
///
/// With a known `total` it renders bytes/rate/ETA; otherwise it degrades to a spinner that
/// still shows the byte counter. Always `hidden` when progress output is disabled.
pub struct TransferBar {
    bar: ProgressBar,
}

impl TransferBar {
    pub fn new(enabled: bool, label: &str, total: Option<u64>) -> Self {
        let bar = if enabled {
            ProgressBar::with_draw_target(total, ProgressDrawTarget::stderr_with_hz(10))
        } else {
            ProgressBar::hidden()
        };
        if let Some(total) = total.filter(|t| *t > 0) {
            bar.set_length(total);
            bar.set_style(
                ProgressStyle::with_template(
                    "{prefix:.bold} [{bar:28.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
                )
                .unwrap_or_else(|_| ProgressStyle::default_bar())
                .progress_chars("=>-"),
            );
        } else {
            bar.set_style(
                ProgressStyle::with_template(
                    "{prefix:.bold} [{spinner:.cyan}] {msg} [{elapsed_precise}]",
                )
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
            );
            bar.enable_steady_tick(Duration::from_millis(100));
        }
        bar.set_prefix(label.to_string());
        bar.set_message("");
        Self { bar }
    }

    /// Record cumulative transferred bytes.
    pub fn set_bytes(&self, done: u64) {
        self.bar.set_position(done);
    }

    /// Update the trailing status message (e.g. `uploading`, `extracting`).
    pub fn set_message(&self, msg: &str) {
        self.bar.set_message(msg.to_string());
    }

    /// Finish and clear the bar (used before printing the final summary line).
    pub fn finish_and_clear(&self) {
        self.bar.finish_and_clear();
    }

    /// Build a sink closure suitable for `nai-oci`/client byte callbacks.
    pub fn sink(self: &Arc<Self>) -> Arc<dyn Fn(u64) + Send + Sync> {
        let bar = Arc::clone(self);
        Arc::new(move |done: u64| bar.set_bytes(done))
    }
}

impl Drop for TransferBar {
    fn drop(&mut self) {
        if !self.bar.is_hidden() && !self.bar.is_finished() {
            self.bar.finish_and_clear();
        }
    }
}

#[cfg(test)]
mod build_view_tests {
    use super::*;
    use nai_protocol::api::{BuildEvent, BuildSummary};

    fn summary() -> BuildSummary {
        BuildSummary {
            build_id: "b1".into(),
            image_names: vec!["app:test".into()],
            layer_count: 2,
            cache_hits: 0,
            steps_executed: 2,
            total_duration_ms: 1234,
            manifest_digest: None,
            warm_snapshot_id: None,
        }
    }

    #[test]
    fn build_view_accepts_every_event_variant() {
        let view = BuildView::new();
        view.on_event(&BuildEvent::Started {
            build_id: "b1".into(),
            total_steps: 3,
            stage: Some("stage-0".into()),
        });
        view.on_event(&BuildEvent::StepStart {
            step_index: 0,
            total_steps: 3,
            stage: "stage-0".into(),
            instruction: "FROM macos:26.5".into(),
        });
        view.on_event(&BuildEvent::StepProgress {
            step_index: 0,
            phase: "base".into(),
            message: "Pulling base image ghcr.io/nai-vm/macos:26.5".into(),
            bytes_done: None,
            bytes_total: None,
            done: false,
        });
        view.on_event(&BuildEvent::StepProgress {
            step_index: 0,
            phase: "copy".into(),
            message: "COPY -> /app".into(),
            bytes_done: Some(512),
            bytes_total: Some(1024),
            done: false,
        });
        view.on_event(&BuildEvent::StepProgress {
            step_index: 0,
            phase: "copy".into(),
            message: "COPY -> /app".into(),
            bytes_done: Some(1024),
            bytes_total: Some(1024),
            done: true,
        });
        view.on_event(&BuildEvent::StepLog {
            step_index: 1,
            stream: "stdout".into(),
            data: "line one\nline two\npartial".into(),
        });
        view.on_event(&BuildEvent::StepCached {
            step_index: 1,
            cache_key: "sha256:abc".into(),
            layer_digest: Some("sha256:deadbeefdeadbeef".into()),
        });
        view.on_event(&BuildEvent::StepSeal {
            step_index: 1,
            layer_digest: Some("sha256:deadbeefdeadbeef".into()),
            size_bytes: 4096,
            empty: false,
            duration_ms: 42,
        });
        view.on_event(&BuildEvent::StepDone {
            step_index: 1,
            duration_ms: 42,
            cached: false,
        });
        view.on_event(&BuildEvent::Warning {
            message: "something odd".into(),
        });
        view.on_event(&BuildEvent::Done { summary: summary() });
        view.finish();
    }

    #[test]
    fn build_view_buffers_partial_log_lines() {
        let view = BuildView::new();
        view.on_event(&BuildEvent::StepLog {
            step_index: 0,
            stream: "stdout".into(),
            data: "abc".into(),
        });
        view.on_event(&BuildEvent::StepLog {
            step_index: 0,
            stream: "stdout".into(),
            data: "def\n".into(),
        });
        // The buffer must have flushed the completed line.
        let buf = view.logs.lock().unwrap();
        assert!(buf.stdout.is_empty(), "completed line should be flushed");
    }
}

/// Infer a human-readable guest boot phase from the trailing lines of a VM's serial console log.
pub fn infer_boot_stage(serial_tail: &str) -> &'static str {
    let lower = serial_tail.to_ascii_lowercase();
    if lower.contains("nai-agent")
        || lower.contains("windowserver")
        || lower.contains("loginwindow")
        || lower.contains("launchservices")
    {
        "Starting macOS services…"
    } else if lower.contains("launchd")
        || lower.contains("bsd root")
        || lower.contains("rooting via")
        || lower.contains("apfs_vfsop_mount")
    {
        "Booting macOS…"
    } else if lower.contains("darwin kernel")
        || lower.contains("vm_page_bootstrap")
        || lower.contains("virtualmac")
        || lower.contains("xnu-")
    {
        "Booting XNU kernel…"
    } else if lower.contains("ambrosia")
        || lower.contains("iboot")
        || lower.contains("kernelcache")
    {
        "Booting firmware…"
    } else {
        "Starting VM…"
    }
}

/// Extract `(bytes_used, cache_misses, cache_refills)` from `GET /v1/storage/cached`.
pub fn parse_storage_cached_snapshot(val: &serde_json::Value) -> Option<(u64, u64, u64)> {
    if !val
        .get("connected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return None;
    }
    let stats = val.get("stats")?;
    let bytes_used = stats.get("bytes_used").and_then(|v| v.as_u64())?;
    let misses = stats
        .get("cache_misses")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let refills = stats
        .get("cache_refills")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Some((bytes_used, misses, refills))
}

/// Format the single-line stderr boot status message shown while waiting for a VM to become ready.
pub fn format_boot_status_line(
    stage: &str,
    elapsed: Duration,
    lazy_delta_bytes: u64,
    lazy_rate_bps: f64,
) -> String {
    let secs = elapsed.as_secs();
    if lazy_delta_bytes > 0 {
        let mib = lazy_delta_bytes as f64 / (1024.0 * 1024.0);
        if lazy_rate_bps >= 1024.0 {
            let rate_mib = lazy_rate_bps / (1024.0 * 1024.0);
            format!("{stage} ({secs}s) · ↓ lazy +{mib:.1} MiB ({rate_mib:.1} MiB/s)")
        } else {
            format!("{stage} ({secs}s) · ↓ lazy +{mib:.1} MiB")
        }
    } else {
        format!("{stage} ({secs}s)")
    }
}

/// Background stderr boot monitor for `nai run`:
/// - Default (TTY, non-verbose): waits 300ms (so sub-second Warm Snapshot forks stay silent) and
///   then shows a single erasable spinner with boot stage + live lazy block pull throughput.
/// - `--verbose`: streams live serial console logs (`GET /v1/vms/{id}/logs?follow=true`) and
///   periodic lazy-pull deltas to stderr.
pub struct BootProgressGuard {
    stop: Arc<std::sync::atomic::AtomicBool>,
    bar: Arc<Mutex<Option<ProgressBar>>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BootProgressGuard {
    pub fn start(
        client: crate::client::NaiClient,
        vm_id: String,
        show_spinner: bool,
        verbose: bool,
    ) -> Self {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bar: Arc<Mutex<Option<ProgressBar>>> = Arc::new(Mutex::new(None));
        if !verbose && !show_spinner {
            return Self {
                stop,
                bar,
                task: None,
            };
        }

        let stop_bg = Arc::clone(&stop);
        let bar_bg = Arc::clone(&bar);
        let task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let base_storage = client
                .get_json("/v1/storage/cached")
                .await
                .ok()
                .and_then(|v| parse_storage_cached_snapshot(&v));
            let base_bytes = base_storage.map(|s| s.0).unwrap_or(0);
            let mut prev_bytes = base_bytes;
            let mut prev_sample = std::time::Instant::now();

            if verbose {
                let logs_url = format!(
                    "/v1/vms/{}/logs?follow=true",
                    crate::client::percent_encode(&vm_id)
                );
                let stop_lazy = Arc::clone(&stop_bg);
                let client_lazy = client.clone();
                let lazy_task = tokio::spawn(async move {
                    let mut last_reported_bytes = base_bytes;
                    let mut last_tick = std::time::Instant::now();
                    while !stop_lazy.load(std::sync::atomic::Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        if stop_lazy.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        if let Ok(val) = client_lazy.get_json("/v1/storage/cached").await {
                            if let Some((cur_bytes, misses, refills)) =
                                parse_storage_cached_snapshot(&val)
                            {
                                let step_bytes = cur_bytes.saturating_sub(last_reported_bytes);
                                let dt = last_tick.elapsed().as_secs_f64().max(0.01);
                                if step_bytes >= 512 * 1024 {
                                    let total_delta_mib =
                                        cur_bytes.saturating_sub(base_bytes) as f64
                                            / (1024.0 * 1024.0);
                                    let rate_mib = (step_bytes as f64 / dt) / (1024.0 * 1024.0);
                                    eprintln!(
                                        "[lazy] pulled +{total_delta_mib:.1} MiB ({rate_mib:.1} MiB/s, misses={misses}, refills={refills})"
                                    );
                                    last_reported_bytes = cur_bytes;
                                }
                                last_tick = std::time::Instant::now();
                            }
                        }
                    }
                });

                // Retry opening the SSE serial log briefly while `nai-vmm` creates `serial.log`.
                let mut sse = None;
                for _ in 0..20 {
                    if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    match client.open_sse(&logs_url).await {
                        Ok(s) => {
                            sse = Some(s);
                            break;
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(150)).await,
                    }
                }
                if let Some(mut stream) = sse {
                    while !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        match tokio::time::timeout(
                            Duration::from_millis(250),
                            stream.next_event(),
                        )
                        .await
                        {
                            Ok(Ok(Some(ev))) if ev.event == "log" => {
                                if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                                    break;
                                }
                                for raw_line in ev.data.split('\n') {
                                    let line = raw_line.trim_end_matches('\r');
                                    if !line.is_empty() {
                                        eprintln!("[boot] {line}");
                                    }
                                }
                            }
                            Ok(Ok(Some(_))) => {}
                            Ok(Ok(None)) | Ok(Err(_)) => break,
                            Err(_) => {}
                        }
                    }
                }
                lazy_task.abort();
                return;
            }

            // Default spinner mode: delay 300ms so fast Warm Snapshot forks emit zero noise.
            tokio::time::sleep(Duration::from_millis(300)).await;
            if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }

            let pb = ProgressBar::new_spinner();
            pb.set_draw_target(ProgressDrawTarget::stderr_with_hz(10));
            pb.set_style(
                ProgressStyle::with_template("{spinner:.cyan} {wide_msg}")
                    .unwrap_or_else(|_| ProgressStyle::default_spinner()),
            );
            pb.enable_steady_tick(Duration::from_millis(100));
            pb.set_message(format_boot_status_line(
                "Starting VM…",
                started.elapsed(),
                0,
                0.0,
            ));
            {
                let mut guard = bar_bg.lock().unwrap_or_else(|e| e.into_inner());
                if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                    pb.finish_and_clear();
                    return;
                }
                *guard = Some(pb);
            }

            let logs_tail_url = format!(
                "/v1/vms/{}/logs?tail=12",
                crate::client::percent_encode(&vm_id)
            );
            while !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                let stage = match client.get_bytes(&logs_tail_url).await {
                    Ok((_, bytes)) => infer_boot_stage(&String::from_utf8_lossy(&bytes)),
                    Err(_) => "Starting VM…",
                };
                let (delta_bytes, rate_bps) = match client.get_json("/v1/storage/cached").await {
                    Ok(val) => {
                        if let Some((cur_bytes, _, _)) = parse_storage_cached_snapshot(&val) {
                            let dt = prev_sample.elapsed().as_secs_f64().max(0.05);
                            let step = cur_bytes.saturating_sub(prev_bytes);
                            let rate = step as f64 / dt;
                            prev_bytes = cur_bytes;
                            prev_sample = std::time::Instant::now();
                            (cur_bytes.saturating_sub(base_bytes), rate)
                        } else {
                            (0, 0.0)
                        }
                    }
                    Err(_) => (0, 0.0),
                };
                let msg = format_boot_status_line(stage, started.elapsed(), delta_bytes, rate_bps);
                if let Some(pb) = bar_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                {
                    if !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        pb.set_message(msg);
                    }
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        });

        Self {
            stop,
            bar,
            task: Some(task),
        }
    }

    /// Synchronously stop monitoring and clear the spinner line from stderr.
    pub fn stop(&mut self) {
        self.stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(pb) = self
            .bar
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            pb.finish_and_clear();
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }

    /// Return a lightweight stopper closure that can be triggered from an `on_ready` callback
    /// before guest output is written to stdout/stderr.
    pub fn stopper(&self) -> Box<dyn FnOnce() + Send> {
        let stop = Arc::clone(&self.stop);
        let bar = Arc::clone(&self.bar);
        Box::new(move || {
            stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(pb) = bar.lock().unwrap_or_else(|e| e.into_inner()).take() {
                pb.finish_and_clear();
            }
        })
    }
}

impl Drop for BootProgressGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod boot_progress_tests {
    use super::*;

    #[test]
    fn infer_boot_stage_tracks_macos_boot_milestones() {
        assert_eq!(infer_boot_stage(""), "Starting VM…");
        assert_eq!(
            infer_boot_stage("Ambrosia loading kernelcache.im4p"),
            "Booting firmware…"
        );
        assert_eq!(
            infer_boot_stage("Darwin Kernel Version 25.5.0: RELEASE_ARM64_VMAPPLE"),
            "Booting XNU kernel…"
        );
        assert_eq!(
            infer_boot_stage("BSD root: disk0s1s1, major 1, minor 2\nlaunchd starting"),
            "Booting macOS…"
        );
        assert_eq!(
            infer_boot_stage("WindowServer ready\nnai-agent listening on :9900"),
            "Starting macOS services…"
        );
    }

    #[test]
    fn format_boot_status_line_omits_lazy_when_zero_and_shows_rate_when_pulling() {
        let plain = format_boot_status_line("Booting macOS…", Duration::from_secs(7), 0, 0.0);
        assert_eq!(plain, "Booting macOS… (7s)");

        let pulling = format_boot_status_line(
            "Booting macOS…",
            Duration::from_secs(12),
            64 * 1024 * 1024,
            16.0 * 1024.0 * 1024.0,
        );
        assert_eq!(
            pulling,
            "Booting macOS… (12s) · ↓ lazy +64.0 MiB (16.0 MiB/s)"
        );
    }

    #[test]
    fn parse_storage_cached_snapshot_extracts_stats_when_connected() {
        let disconnected = serde_json::json!({ "connected": false });
        assert!(parse_storage_cached_snapshot(&disconnected).is_none());

        let connected = serde_json::json!({
            "connected": true,
            "stats": {
                "bytes_used": 104857600u64,
                "cache_misses": 400u64,
                "cache_refills": 398u64
            }
        });
        assert_eq!(
            parse_storage_cached_snapshot(&connected),
            Some((104857600, 400, 398))
        );
    }
}
