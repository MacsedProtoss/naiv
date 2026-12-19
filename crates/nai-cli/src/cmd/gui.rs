use crate::client::{resolve_ctrl_sock, NaiClient};
use crate::output::OutputCtx;
use crate::parse::absolutize_path;
use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct ViewArgs {
    /// Target VM ID (or explicit `.sock` path).
    pub vm_id: String,
    /// Optional native window title.
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long, hide = true)]
    pub ctrl_sock: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum GuiCmd {
    /// Capture a PNG screenshot of a running GUI VM's virtual display.
    Screenshot {
        /// Target VM ID.
        vm_id: String,
        /// Output PNG file path.
        path: PathBuf,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Query current virtual display resolution, HiDPI scale, and surface metadata.
    Display {
        /// Target VM ID.
        vm_id: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Dynamically resize a running GUI VM's virtual display (logical points + HiDPI toggle).
    Resize {
        /// Target VM ID.
        vm_id: String,
        #[arg(long)]
        width: Option<u32>,
        #[arg(long)]
        height: Option<u32>,
        #[arg(long)]
        hidpi: Option<bool>,
        #[arg(long, default_value_t = 60)]
        refresh_hz: u32,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Record a running GUI VM's virtual display to an MP4 (`-d` for detached, or `stop`/`status`).
    Record(RecordArgs),
    /// Inject keyboard, text, pointer, scroll, or trackpad gesture events via `virtio-input`.
    Input {
        /// Target VM ID.
        vm_id: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
        #[command(subcommand)]
        action: InputCmd,
    },
    /// Attach, detach, label, or inspect the virtual USB UVC camera on a running VM.
    Camera {
        /// Target VM ID.
        vm_id: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
        #[command(subcommand)]
        action: CameraCmd,
    },
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct RecordArgs {
    #[command(subcommand)]
    pub action: Option<RecordSubCmd>,
    /// Target VM ID (when starting a recording).
    pub vm_id: Option<String>,
    /// Output MP4 file path (when starting a recording).
    pub path: Option<PathBuf>,
    /// Run background recording inside `nai-vmm` and return immediately.
    #[arg(short = 'd', long)]
    pub detach: bool,
    /// Video codec: `hevc` (default) or `h264`.
    #[arg(long, default_value = "hevc")]
    pub codec: String,
    /// Maximum encoded FPS (`0` = uncapped VFR, default `30`).
    #[arg(long, default_value_t = 30)]
    pub fps: u32,
    /// Target average bitrate in bits/sec (`0` = auto).
    #[arg(long, default_value_t = 0)]
    pub bitrate: u32,
    /// Output video width in pixels (`0` = follow guest display).
    #[arg(long, default_value_t = 0)]
    pub width: u32,
    /// Output video height in pixels (`0` = follow guest display).
    #[arg(long, default_value_t = 0)]
    pub height: u32,
    /// Optional maximum recording duration in seconds.
    #[arg(long)]
    pub duration: Option<u64>,
    #[arg(long, hide = true)]
    pub ctrl_sock: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum RecordSubCmd {
    /// Gracefully stop a VM's active background recording and flush the MP4 cleanly.
    Stop {
        vm_id: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Query a VM's active or most recent background recording status.
    Status {
        vm_id: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CameraCmd {
    /// Query live virtual UVC camera status.
    Status,
    /// Hot-plug a virtual UVC camera (`test-pattern[:WxH[@fps]]` or `shm:/path/to/camera.shm`).
    Attach {
        source: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Update or clear the per-VM text overlay on an attached virtual camera.
    SetLabel { label: Option<String> },
    /// Hot-unplug the virtual UVC camera.
    Detach,
}

#[derive(Subcommand, Debug)]
pub enum InputCmd {
    /// Press, release, or tap a key or combo (e.g. `return`, `cmd+space`, `cmd+shift+4`).
    Key {
        key: String,
        #[arg(long)]
        pressed: Option<bool>,
    },
    /// Type an ASCII text string via virtio-input keyboard.
    Text {
        text: String,
        #[arg(long, default_value_t = 15)]
        delay_ms: u64,
    },
    /// Move the absolute pointer to guest display pixel coordinates `(x, y)`.
    Move { x: f64, y: f64 },
    /// Click at guest display pixel coordinates `(x, y)`.
    Click {
        x: f64,
        y: f64,
        #[arg(long, default_value = "left")]
        button: String,
    },
    /// Send vertical/horizontal scroll wheel deltas (`dy > 0` scrolls up).
    Scroll {
        #[arg(allow_hyphen_values = true)]
        dx: i32,
        #[arg(allow_hyphen_values = true)]
        dy: i32,
    },
    /// Send native macOS trackpad smooth pixel scroll (`AppleVirtualPlatformHIDBridge`).
    ScrollPrecise {
        #[arg(allow_hyphen_values = true)]
        dx_pixels: f64,
        #[arg(allow_hyphen_values = true)]
        dy_pixels: f64,
        /// Optional gesture phase (began|changed|ended|cancelled|may_begin|none).
        #[arg(long)]
        phase: Option<String>,
        /// Optional scroll momentum (none|start|continue|end).
        #[arg(long)]
        momentum: Option<String>,
        /// Number of smooth interpolation steps when `--phase` is omitted.
        #[arg(long, default_value_t = 4)]
        steps: u32,
    },
    /// Send native macOS trackpad pinch-to-zoom (`Scale`) gesture.
    Magnify {
        #[arg(allow_hyphen_values = true)]
        magnification: f64,
        #[arg(long)]
        phase: Option<String>,
    },
    /// Send native macOS trackpad two-finger rotation (`Rotation`) gesture in degrees.
    Rotate {
        #[arg(allow_hyphen_values = true)]
        degrees: f64,
        #[arg(long)]
        phase: Option<String>,
    },
    /// Send native macOS trackpad two-finger double-tap Smart Zoom (`ZoomToggle`) gesture.
    SmartMagnify,
    /// Send native macOS multi-finger swipe (`navigation` or `dock`) gesture.
    Swipe {
        /// Swipe direction: up, down, left, or right.
        direction: String,
        /// Swipe class: `navigation` (app/browser) or `dock` (Spaces/Mission Control).
        #[arg(long, default_value = "navigation")]
        kind: String,
        #[arg(long)]
        phase: Option<String>,
        #[arg(long, default_value_t = 1.0)]
        progress: f64,
    },
}

/// Must be called on the OS main thread (macOS AppKit/Metal requirement).
pub fn run_view(
    data_dir: &Path,
    vm_id: &str,
    ctrl_sock: Option<&Path>,
    title: Option<&str>,
) -> Result<()> {
    let sock_path = resolve_ctrl_sock(data_dir, vm_id, ctrl_sock);
    let default_title = format!("nai — {vm_id}");
    nai_gpu::window::run_viewer_on_ctrl_sock(&sock_path, Some(title.unwrap_or(&default_title)))
}

/// Foreground VideoToolbox recorder — runs before Tokio starts for clean SIGINT/SIGTERM handling.
pub fn run_record_foreground(data_dir: &Path, args: &RecordArgs, out: OutputCtx) -> Result<()> {
    let vm_id = args
        .vm_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing <VM_ID>; usage: nai gui record <VM> <PATH.mp4>"))?;
    let output = args
        .path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing <PATH.mp4>; usage: nai gui record <VM> <PATH.mp4>"))?;

    if (args.width == 0) != (args.height == 0) {
        bail!("specify both --width and --height, or omit both to follow guest resolution");
    }
    let abs_output = absolutize_path(output)?;
    if let Some(parent) = abs_output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let codec = nai_gpu::recorder::VideoCodec::parse(&args.codec)?;
    let cfg = nai_gpu::recorder::RecorderConfig {
        output_path: abs_output.clone(),
        width: if args.width == 0 {
            None
        } else {
            Some(args.width)
        },
        height: if args.height == 0 {
            None
        } else {
            Some(args.height)
        },
        codec,
        max_fps: if args.fps == 0 { None } else { Some(args.fps) },
        bitrate_bps: if args.bitrate == 0 {
            None
        } else {
            Some(args.bitrate)
        },
        keyframe_interval_sec: 2,
        fragment_interval_sec: 2,
        realtime: true,
    };
    let sock_path = resolve_ctrl_sock(data_dir, vm_id, args.ctrl_sock.as_deref());
    let max_duration = args
        .duration
        .filter(|&s| s > 0)
        .map(std::time::Duration::from_secs);
    eprintln!(
        "Recording VM '{vm_id}' -> {} (codec={}, max_fps={}) — press Ctrl-C to stop...",
        abs_output.display(),
        codec.as_str(),
        if args.fps == 0 {
            "uncapped".to_string()
        } else {
            args.fps.to_string()
        }
    );
    let stats =
        nai_gpu::recorder::run_recorder_on_ctrl_sock(&sock_path, &cfg, None, max_duration, true)?;
    let file_bytes = std::fs::metadata(&abs_output).map(|m| m.len()).unwrap_or(0);
    let payload = json!({
        "output": abs_output,
        "file_bytes": file_bytes,
        "stats": stats,
    });
    if out.quiet {
        out.print_id(&abs_output.display().to_string());
    } else {
        out.print_value(&payload)?;
    }
    Ok(())
}

pub async fn handle(client: &NaiClient, sub: GuiCmd, out: OutputCtx) -> Result<()> {
    match sub {
        GuiCmd::Screenshot {
            vm_id,
            path,
            ctrl_sock,
        } => {
            let abs = absolutize_path(&path)?;
            let val = client
                .call_vmm(&vm_id, ctrl_sock.as_deref(), "screenshot", json!({ "path": abs }))
                .await?;
            if out.quiet {
                out.print_id(&abs.display().to_string());
            } else {
                out.print_value(&val)?;
            }
            Ok(())
        }
        GuiCmd::Display { vm_id, ctrl_sock } => {
            let val = client
                .call_vmm(&vm_id, ctrl_sock.as_deref(), "display_info", json!({}))
                .await?;
            out.print_value(&val)
        }
        GuiCmd::Resize {
            vm_id,
            width,
            height,
            hidpi,
            refresh_hz,
            ctrl_sock,
        } => {
            if (width.is_some() != height.is_some()) || (width.is_none() && hidpi.is_none()) {
                bail!(
                    "specify both --width and --height (logical points), and/or --hidpi <true|false>"
                );
            }
            let mut params = serde_json::Map::new();
            if let (Some(w), Some(h)) = (width, height) {
                params.insert("width".to_string(), json!(w));
                params.insert("height".to_string(), json!(h));
            }
            if let Some(hd) = hidpi {
                params.insert("hidpi".to_string(), json!(hd));
            }
            params.insert("refresh_hz".to_string(), json!(refresh_hz));
            let val = client
                .call_vmm(
                    &vm_id,
                    ctrl_sock.as_deref(),
                    "display_resize",
                    serde_json::Value::Object(params),
                )
                .await?;
            out.print_value(&val)
        }
        GuiCmd::Record(args) => match args.action {
            Some(RecordSubCmd::Stop { vm_id, ctrl_sock }) => {
                let val = client
                    .call_vmm(&vm_id, ctrl_sock.as_deref(), "record_stop", json!({}))
                    .await?;
                out.print_value(&val)
            }
            Some(RecordSubCmd::Status { vm_id, ctrl_sock }) => {
                let val = client
                    .call_vmm(&vm_id, ctrl_sock.as_deref(), "record_status", json!({}))
                    .await?;
                out.print_value(&val)
            }
            None => {
                // Detached mode (`-d`); foreground mode is handled before Tokio starts in `main.rs`.
                let vm_id = args.vm_id.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("missing <VM_ID>; usage: nai gui record -d <VM> <PATH.mp4>")
                })?;
                let output = args.path.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("missing <PATH.mp4>; usage: nai gui record -d <VM> <PATH.mp4>")
                })?;
                if (args.width == 0) != (args.height == 0) {
                    bail!(
                        "specify both --width and --height, or omit both to follow guest resolution"
                    );
                }
                let abs_output = absolutize_path(output)?;
                let mut params = json!({
                    "output": abs_output,
                    "codec": args.codec,
                    "fps": args.fps,
                    "bitrate_bps": args.bitrate,
                    "width": args.width,
                    "height": args.height,
                });
                if let Some(secs) = args.duration.filter(|&s| s > 0) {
                    params["max_duration_secs"] = json!(secs);
                }
                let val = client
                    .call_vmm(vm_id, args.ctrl_sock.as_deref(), "record_start", params)
                    .await?;
                if out.quiet {
                    out.print_id(&abs_output.display().to_string());
                } else {
                    out.print_value(&val)?;
                }
                Ok(())
            }
        },
        GuiCmd::Input {
            vm_id,
            ctrl_sock,
            action,
        } => {
            let cs = ctrl_sock.as_deref();
            let val = match action {
                InputCmd::Key { key, pressed } => {
                    let mut params = json!({ "key": key });
                    if let Some(p) = pressed {
                        params["pressed"] = json!(p);
                    }
                    client.call_vmm(&vm_id, cs, "input_key", params).await?
                }
                InputCmd::Text { text, delay_ms } => {
                    client
                        .call_vmm(
                            &vm_id,
                            cs,
                            "input_text",
                            json!({ "text": text, "delay_ms": delay_ms }),
                        )
                        .await?
                }
                InputCmd::Move { x, y } => {
                    client
                        .call_vmm(&vm_id, cs, "input_mouse_move", json!({ "x": x, "y": y }))
                        .await?
                }
                InputCmd::Click { x, y, button } => {
                    client
                        .call_vmm(
                            &vm_id,
                            cs,
                            "input_mouse_button",
                            json!({ "x": x, "y": y, "button": button }),
                        )
                        .await?
                }
                InputCmd::Scroll { dx, dy } => {
                    client
                        .call_vmm(
                            &vm_id,
                            cs,
                            "input_mouse_scroll",
                            json!({ "dx": dx, "dy": dy }),
                        )
                        .await?
                }
                InputCmd::ScrollPrecise {
                    dx_pixels,
                    dy_pixels,
                    phase,
                    momentum,
                    steps,
                } => {
                    let mut params = json!({
                        "dx_pixels": dx_pixels,
                        "dy_pixels": dy_pixels,
                        "steps": steps,
                    });
                    if let Some(p) = phase {
                        params["phase"] = json!(p);
                    }
                    if let Some(m) = momentum {
                        params["momentum"] = json!(m);
                    }
                    client
                        .call_vmm(&vm_id, cs, "input_scroll_precise", params)
                        .await?
                }
                InputCmd::Magnify {
                    magnification,
                    phase,
                } => {
                    let mut params = json!({ "magnification": magnification });
                    if let Some(p) = phase {
                        params["phase"] = json!(p);
                    }
                    client.call_vmm(&vm_id, cs, "input_magnify", params).await?
                }
                InputCmd::Rotate { degrees, phase } => {
                    let mut params = json!({ "rotation": degrees });
                    if let Some(p) = phase {
                        params["phase"] = json!(p);
                    }
                    client.call_vmm(&vm_id, cs, "input_rotate", params).await?
                }
                InputCmd::SmartMagnify => {
                    client
                        .call_vmm(&vm_id, cs, "input_smart_magnify", json!({}))
                        .await?
                }
                InputCmd::Swipe {
                    direction,
                    kind,
                    phase,
                    progress,
                } => {
                    let mut params = json!({
                        "direction": direction,
                        "kind": kind,
                        "progress": progress,
                    });
                    if let Some(p) = phase {
                        params["phase"] = json!(p);
                    }
                    client.call_vmm(&vm_id, cs, "input_swipe", params).await?
                }
            };
            out.print_value(&val)
        }
        GuiCmd::Camera {
            vm_id,
            ctrl_sock,
            action,
        } => {
            let cs = ctrl_sock.as_deref();
            let val = match action {
                CameraCmd::Status => client.call_vmm(&vm_id, cs, "camera_status", json!({})).await?,
                CameraCmd::Attach { source, label } => {
                    client
                        .call_vmm(
                            &vm_id,
                            cs,
                            "camera_attach",
                            json!({ "source": source, "label": label }),
                        )
                        .await?
                }
                CameraCmd::SetLabel { label } => {
                    client
                        .call_vmm(&vm_id, cs, "camera_set_label", json!({ "label": label }))
                        .await?
                }
                CameraCmd::Detach => client.call_vmm(&vm_id, cs, "camera_detach", json!({})).await?,
            };
            out.print_value(&val)
        }
    }
}
