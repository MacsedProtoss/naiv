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
