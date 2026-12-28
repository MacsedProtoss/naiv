#[cfg(target_os = "macos")]
use crate::client::resolve_ctrl_sock;
use crate::client::{percent_encode, NaiClient};
use crate::output::OutputCtx;
use crate::parse::absolutize_path;
use anyhow::{bail, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct ViewArgs {
    /// Target VM ID (or explicit `.sock` path).
    pub vm_id: String,
    /// Optional native window title.
    #[arg(long)]
    pub title: Option<String>,
    /// Video codec for remote/WS display streaming (`hevc` or `h264`).
    #[arg(long, default_value = "hevc")]
    pub codec: String,
    /// Target frame rate cap for remote/WS display streaming (`1..=60`).
    #[arg(long, default_value_t = 60)]
    pub fps: u32,
    /// Client-side maximum bitrate in bits/sec for remote/WS streaming (clamped by node cap).
    #[arg(long = "max-bitrate", default_value_t = 10_000_000)]
    pub max_bitrate: u32,
    /// Force WebSocket VideoToolbox streaming even when viewing a local macOS VM (debug/test).
    #[arg(long)]
    pub stream: bool,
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
        /// Virtual UVC camera port index (`0..=7` on the single 8-port USB 3.0 xHCI Root Hub).
        #[arg(long, default_value_t = 0)]
        index: u64,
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
    /// Write a single-moov faststart MP4 (`shouldOptimizeForNetworkUse=YES`, no fMP4 fragments) playable everywhere without remuxing.
    #[arg(long, default_value_t = false)]
    pub faststart: bool,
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

// Absolute pointer range shared by the native and vPhone control RPCs.
const ABS_COORD_MAX: f64 = 32_767.0;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CoordinateSpace {
    Pixels,
    Normalized,
}

#[derive(Args, Debug)]
pub struct PointerPosition {
    x: f64,
    y: f64,
    /// Guest display pixels or normalized coordinates from 0 to 1 on each axis.
    #[arg(long, value_enum, default_value_t = CoordinateSpace::Pixels)]
    space: CoordinateSpace,
}

impl PointerPosition {
    fn params(self) -> Result<serde_json::Value> {
        let Self { x, y, space } = self;
        if !x.is_finite() || !y.is_finite() {
            bail!("coordinates must be finite");
        }
        match space {
            CoordinateSpace::Pixels => Ok(json!({ "x": x, "y": y, "space": "pixels" })),
            CoordinateSpace::Normalized => {
                if !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
                    bail!("normalized coordinates must be between 0 and 1");
                }
                Ok(json!({
                    "x_norm": (x * ABS_COORD_MAX).round() as u32,
                    "y_norm": (y * ABS_COORD_MAX).round() as u32,
                }))
            }
        }
    }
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
    /// Move the absolute pointer to (x, y).
    Move(PointerPosition),
    /// Click at (x, y).
    Click {
        #[command(flatten)]
        position: PointerPosition,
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
#[cfg(target_os = "macos")]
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

#[cfg(not(target_os = "macos"))]
pub fn run_view(
    _data_dir: &Path,
    _vm_id: &str,
    _ctrl_sock: Option<&Path>,
    _title: Option<&str>,
) -> Result<()> {
    bail!("`nai view` uses native macOS AppKit/Metal rendering and is only supported on macOS clients (use `nai gui screenshot` or `nai gui record -d` on Linux)")
}

/// Remote (or `--stream`) display viewer over `WS /v1/vms/{id}/display/stream` using Apple Silicon
/// VideoToolbox hardware decode -> global BGRA `IOSurface` -> existing `MetalWindow`.
/// Must be called on the OS main thread (macOS AppKit requirement).
#[cfg(target_os = "macos")]
pub fn run_view_remote(client: NaiClient, args: &ViewArgs) -> Result<()> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use futures_util::{SinkExt, StreamExt};
    use nai_gpu::streamer::VtScreenDecoder;
    use nai_gpu::window::{MetalWindow, WindowInputEvent};
    use nai_protocol::{
        unpack_display_binary_frame, DisplayInputEvent, DisplayStreamClientMsg,
        DisplayStreamServerMsg, StreamVideoCodec,
    };
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let codec = StreamVideoCodec::parse(&args.codec).map_err(|e| anyhow::anyhow!(e))?;
    let fps = args.fps.clamp(1, 60);
    let max_bitrate = args.max_bitrate.max(500_000);
    let vm_id = args.vm_id.clone();
    let title = args
        .title
        .clone()
        .unwrap_or_else(|| format!("nai remote — {vm_id} ({})", codec.as_str()));

    let (input_tx, mut input_rx) = tokio::sync::mpsc::unbounded_channel::<WindowInputEvent>();
    let window = MetalWindow::create(&title, 1280, 800, 1, move |ev| {
        let _ = input_tx.send(ev);
    })?;
    let handle = window.handle();
    let handle_bg = handle.clone();
    let err_slot = std::sync::Arc::new(std::sync::Mutex::new(None::<anyhow::Error>));
    let err_bg = std::sync::Arc::clone(&err_slot);

    let worker = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut g) = err_bg.lock() {
                    *g = Some(e.into());
                }
                handle_bg.close();
                return;
            }
        };

        let handle_close = handle_bg.clone();
        let res: Result<()> = rt.block_on(async move {
            let ws_path = format!("/v1/vms/{}/display/stream", percent_encode(&vm_id));
            let ws = client.open_ws(&ws_path).await?;
            let (mut ws_tx, mut ws_rx) = ws.split();

            let mut cur_box = [1920u32, 1200u32];
            let mut last_scale: u32 = 1;
            let init_cfg = DisplayStreamClientMsg::Config {
                codec,
                box_dims: cur_box,
                fps,
                bitrate: max_bitrate,
                key: true,
            };
            ws_tx
                .send(WsMsg::Text(serde_json::to_string(&init_cfg)?.into()))
                .await?;

            let decoder = std::sync::Arc::new(tokio::sync::Mutex::new(VtScreenDecoder::new()?));

            loop {
                tokio::select! {
                    ws_item = ws_rx.next() => {
                        let Some(item) = ws_item else { break };
                        match item? {
                            WsMsg::Binary(bin) => {
                                let (hdr, payload): (DisplayStreamServerMsg, &[u8]) =
                                    unpack_display_binary_frame(&bin)
                                        .map_err(|e| anyhow::anyhow!(e))?;
                                match hdr {
                                    DisplayStreamServerMsg::Frame {
                                        seq,
                                        codec: frame_codec,
                                        w,
                                        h,
                                        scale,
                                        pts_us,
                                        record,
                                        ..
                                    } => {
                                        last_scale = scale.clamp(1, 3);
                                        let rec_bytes = record
                                            .as_deref()
                                            .and_then(|s| B64.decode(s).ok());
                                        let pay_owned = payload.to_vec();
                                        let dec_arc = std::sync::Arc::clone(&decoder);
                                        let decoded = tokio::task::spawn_blocking(move || {
                                            let mut dec = dec_arc.blocking_lock();
                                            dec.decode(
                                                frame_codec,
                                                w,
                                                h,
                                                scale,
                                                rec_bytes.as_deref(),
                                                &pay_owned,
                                                pts_us,
                                            )
                                        })
                                        .await
                                        .unwrap_or_else(|e| Err(anyhow::anyhow!("decode join: {e}")));

                                        let ack = DisplayStreamClientMsg::Ack { seq, pts_us };
                                        let _ = ws_tx
                                            .send(WsMsg::Text(serde_json::to_string(&ack)?.into()))
                                            .await;

                                        match decoded {
                                            Ok(info) => handle_bg.update_frame(&info),
                                            Err(e) => {
                                                // Self-heal on decode glitch: request fresh IDR keyframe instead of killing window!
                                                eprintln!("[nai view] decode error (requesting keyframe): {e}");
                                                let recover = DisplayStreamClientMsg::Config {
                                                    codec,
                                                    box_dims: cur_box,
                                                    fps,
                                                    bitrate: max_bitrate,
                                                    key: true,
                                                };
                                                let _ = ws_tx
                                                    .send(WsMsg::Text(serde_json::to_string(&recover)?.into()))
                                                    .await;
                                            }
                                        }
                                    }
                                    DisplayStreamServerMsg::Cursor {
                                        visible,
                                        has_glyph,
                                        non_premultiplied,
                                        w,
                                        h,
                                        hot_x,
                                        hot_y,
                                        hash,
                                    } => {
                                        handle_bg.update_cursor_raw(
                                            visible,
                                            has_glyph,
                                            non_premultiplied,
                                            w,
                                            h,
                                            hot_x,
                                            hot_y,
                                            hash,
                                            payload,
                                        );
                                    }
                                    DisplayStreamServerMsg::Error { code, message } => {
                                        eprintln!("[nai view] server error ({code}): {message}");
                                    }
                                }
                            }
                            WsMsg::Text(txt) => {
                                if let Ok(DisplayStreamServerMsg::Error { code, message }) =
                                    serde_json::from_str(&txt)
                                {
                                    eprintln!("[nai view] server error ({code}): {message}");
                                }
                            }
                            WsMsg::Close(_) => break,
                            WsMsg::Ping(p) => {
                                let _ = ws_tx.send(WsMsg::Pong(p)).await;
                            }
                            _ => {}
                        }
                    }
                    ev = input_rx.recv() => {
                        let Some(ev) = ev else {
                            let _ = ws_tx.send(WsMsg::Close(None)).await;
                            break;
                        };
                        let msg = match ev {
                            WindowInputEvent::MouseMove { x_norm, y_norm } => {
                                Some(DisplayStreamClientMsg::Input(DisplayInputEvent::MouseMove {
                                    x: (x_norm as f64) / ABS_COORD_MAX,
                                    y: (y_norm as f64) / ABS_COORD_MAX,
                                }))
                            }
                            WindowInputEvent::MouseButton { button, pressed, x_norm, y_norm } => {
                                Some(DisplayStreamClientMsg::Input(DisplayInputEvent::MouseBtn {
                                    button,
                                    down: pressed,
                                    x: (x_norm as f64) / ABS_COORD_MAX,
                                    y: (y_norm as f64) / ABS_COORD_MAX,
                                }))
                            }
                            WindowInputEvent::MouseScroll { dx, dy } => {
                                Some(DisplayStreamClientMsg::Input(DisplayInputEvent::Scroll {
                                    dx: dx as f64,
                                    dy: dy as f64,
                                }))
                            }
                            WindowInputEvent::ScrollPrecise { dx_lines, dy_lines, .. } => {
                                Some(DisplayStreamClientMsg::Input(DisplayInputEvent::Scroll {
                                    dx: dx_lines,
                                    dy: dy_lines,
                                }))
                            }
                            WindowInputEvent::Key { macos_vk, pressed } => {
                                Some(DisplayStreamClientMsg::Input(DisplayInputEvent::Key {
                                    vk: macos_vk,
                                    down: pressed,
                                    mods: 0,
                                }))
                            }
                            WindowInputEvent::DisplayResize { width, height } => {
                                cur_box = [
                                    width.saturating_mul(last_scale).clamp(320, 3840),
                                    height.saturating_mul(last_scale).clamp(240, 2400),
                                ];
                                let cfg = DisplayStreamClientMsg::Config {
                                    codec,
                                    box_dims: cur_box,
                                    fps,
                                    bitrate: max_bitrate,
                                    key: false,
                                };
                                let _ = ws_tx
                                    .send(WsMsg::Text(serde_json::to_string(&cfg)?.into()))
                                    .await;
                                Some(DisplayStreamClientMsg::Input(DisplayInputEvent::Resize {
                                    w: width,
                                    h: height,
                                }))
                            }
                            _ => None,
                        };
                        if let Some(m) = msg {
                            if ws_tx
                                .send(WsMsg::Text(serde_json::to_string(&m)?.into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
            Ok(())
        });

        if let Err(e) = res {
            if let Ok(mut g) = err_bg.lock() {
                *g = Some(e);
            }
        }
        handle_close.close();
    });

    // Run AppKit event loop on OS main thread until window closes or stream ends.
    window.run();
    let _ = worker.join();
    if let Ok(mut g) = err_slot.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn run_view_remote(_client: NaiClient, _args: &ViewArgs) -> Result<()> {
    bail!("`nai view` uses native macOS AppKit/Metal rendering and is only supported on macOS clients (use `nai gui screenshot`, `nai gui record -d`, or a WebCodecs browser client on Linux)")
}

/// Foreground VideoToolbox recorder — runs before Tokio starts for clean SIGINT/SIGTERM handling.
#[cfg(target_os = "macos")]
pub fn run_record_foreground(data_dir: &Path, args: &RecordArgs, out: OutputCtx) -> Result<()> {
    let vm_id = args
        .vm_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing <VM_ID>; usage: nai gui record <VM> <PATH.mp4>"))?;
    let output = args.path.as_deref().ok_or_else(|| {
        anyhow::anyhow!("missing <PATH.mp4>; usage: nai gui record <VM> <PATH.mp4>")
    })?;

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
        faststart: args.faststart,
        realtime: true,
        enable_audio: true,
        audio_sample_rate: 48_000,
        audio_channels: 2,
        audio_bitrate_bps: 128_000,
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

#[cfg(not(target_os = "macos"))]
pub fn run_record_foreground(_data_dir: &Path, _args: &RecordArgs, _out: OutputCtx) -> Result<()> {
    bail!("foreground `nai gui record` requires local macOS VideoToolbox; pass `-d`/`--detach` to record on a remote macOS cluster node")
}

pub async fn handle(client: &NaiClient, sub: GuiCmd, out: OutputCtx) -> Result<()> {
    match sub {
        GuiCmd::Screenshot {
            vm_id,
            path,
            ctrl_sock: _,
        } => {
            let abs = absolutize_path(&path)?;
            if let Some(parent) = abs.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let url = format!("/v1/vms/{}/screenshot", percent_encode(&vm_id));
            let (_, png_bytes) = client.get_bytes(&url).await?;
            std::fs::write(&abs, &png_bytes)?;
            let val = json!({
                "vm_id": vm_id,
                "path": abs,
                "bytes": png_bytes.len(),
            });
            if out.quiet {
                out.print_id(&abs.display().to_string());
            } else {
                out.print_value(&val)?;
            }
            Ok(())
        }
        GuiCmd::Display {
            vm_id,
            ctrl_sock: _,
        } => {
            let url = format!("/v1/vms/{}/display", percent_encode(&vm_id));
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        GuiCmd::Resize {
            vm_id,
            width,
            height,
            hidpi,
            refresh_hz,
            ctrl_sock: _,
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
            let url = format!("/v1/vms/{}/display", percent_encode(&vm_id));
            let val = client
                .patch_json(&url, &serde_json::Value::Object(params))
                .await?;
            out.print_value(&val)
        }
        GuiCmd::Record(args) => match args.action {
            Some(RecordSubCmd::Stop {
                vm_id,
                ctrl_sock: _,
            }) => {
                let url = format!("/v1/vms/{}/recording", percent_encode(&vm_id));
                let val = client.delete_json(&url).await?;
                out.print_value(&val)
            }
            Some(RecordSubCmd::Status {
                vm_id,
                ctrl_sock: _,
            }) => {
                let url = format!("/v1/vms/{}/recording", percent_encode(&vm_id));
                let val = client.get_json(&url).await?;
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
                    "faststart": args.faststart,
                });
                if let Some(secs) = args.duration.filter(|&s| s > 0) {
                    params["max_duration_secs"] = json!(secs);
                }
                let url = format!("/v1/vms/{}/recording", percent_encode(vm_id));
                let val = client.post_json(&url, &params).await?;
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
            ctrl_sock: _,
            action,
        } => {
            let url = format!("/v1/vms/{}/input", percent_encode(&vm_id));
            let (method, params) = match action {
                InputCmd::Key { key, pressed } => {
                    let mut p = json!({ "key": key });
                    if let Some(pr) = pressed {
                        p["pressed"] = json!(pr);
                    }
                    ("input_key", p)
                }
                InputCmd::Text { text, delay_ms } => {
                    ("input_text", json!({ "text": text, "delay_ms": delay_ms }))
                }
                InputCmd::Move(position) => ("input_mouse_move", position.params()?),
                InputCmd::Click { position, button } => {
                    let mut params = position.params()?;
                    params["button"] = json!(button);
                    ("input_mouse_button", params)
                }
                InputCmd::Scroll { dx, dy } => {
                    ("input_mouse_scroll", json!({ "dx": dx, "dy": dy }))
                }
                InputCmd::ScrollPrecise {
                    dx_pixels,
                    dy_pixels,
                    phase,
                    momentum,
                    steps,
                } => {
                    let mut p = json!({
                        "dx_pixels": dx_pixels,
                        "dy_pixels": dy_pixels,
                        "steps": steps,
                    });
                    if let Some(ph) = phase {
                        p["phase"] = json!(ph);
                    }
                    if let Some(m) = momentum {
                        p["momentum"] = json!(m);
                    }
                    ("input_scroll_precise", p)
                }
                InputCmd::Magnify {
                    magnification,
                    phase,
                } => {
                    let mut p = json!({ "magnification": magnification });
                    if let Some(ph) = phase {
                        p["phase"] = json!(ph);
                    }
                    ("input_magnify", p)
                }
                InputCmd::Rotate { degrees, phase } => {
                    let mut p = json!({ "rotation": degrees });
                    if let Some(ph) = phase {
                        p["phase"] = json!(ph);
                    }
                    ("input_rotate", p)
                }
                InputCmd::SmartMagnify => ("input_smart_magnify", json!({})),
                InputCmd::Swipe {
                    direction,
                    kind,
                    phase,
                    progress,
                } => {
                    let mut p = json!({
                        "direction": direction,
                        "kind": kind,
                        "progress": progress,
                    });
                    if let Some(ph) = phase {
                        p["phase"] = json!(ph);
                    }
                    ("input_swipe", p)
                }
            };
            let val = client
                .post_json(&url, &json!({ "method": method, "params": params }))
                .await?;
            out.print_value(&val)
        }
        GuiCmd::Camera {
            vm_id,
            index,
            ctrl_sock: _,
            action,
        } => {
            let url = if index == 0 {
                format!("/v1/vms/{}/camera", percent_encode(&vm_id))
            } else {
                format!("/v1/vms/{}/camera?index={index}", percent_encode(&vm_id))
            };
            let val = match action {
                CameraCmd::Status => client.get_json(&url).await?,
                CameraCmd::Attach { source, label } => {
                    client
                        .put_json(
                            &url,
                            &json!({ "index": index, "source": source, "label": label }),
                        )
                        .await?
                }
                CameraCmd::SetLabel { label } => {
                    client
                        .put_json(&url, &json!({ "index": index, "label": label }))
                        .await?
                }
                CameraCmd::Detach => client.delete_json(&url).await?,
            };
            out.print_value(&val)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Input {
        #[command(subcommand)]
        action: InputCmd,
    }

    #[test]
    fn pointer_coordinates_default_to_pixels_and_encode_normalized_as_absolute() {
        for cmd in ["move", "click"] {
            let params = |args: &[&str]| {
                let input =
                    Input::try_parse_from(["input", cmd].into_iter().chain(args.iter().copied()))?;
                match input.action {
                    InputCmd::Move(pos) | InputCmd::Click { position: pos, .. } => pos.params(),
                    _ => unreachable!(),
                }
            };
            let pixels = json!({"x": 1.0, "y": 0.0, "space": "pixels"});
            assert_eq!(params(&["1", "0"]).unwrap(), pixels);
            assert_eq!(params(&["1", "0", "--space", "pixels"]).unwrap(), pixels);
            assert_eq!(
                params(&["0.5", "1", "--space", "normalized"]).unwrap(),
                json!({"x_norm": 16384, "y_norm": 32767})
            );
            assert!(params(&["0", "1.1", "--space", "normalized"]).is_err());
            assert!(params(&["NaN", "0"]).is_err());
        }
    }
}
