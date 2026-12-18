use crate::cmd::{parse_cli_mounts, parse_cli_ports};
use crate::{resolve_ctrl_sock, send_rpc};
use anyhow::{bail, Result};
use clap::Subcommand;
use nai_net::default_dial_sock_path;
use nai_protocol::{
    validate_mount_specs, BootMode, DiskBackendKind, MachineProfile, NetworkMode, VmConfig,
};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum VmCmd {
    List,
    Create {
        id: String,
        #[arg(long)]
        image: String,
        #[arg(long, default_value = "macos-headless")]
        profile: String,
        /// Virtual display width in logical points (default 1280).
        #[arg(long, default_value_t = 1280)]
        display_width: u32,
        /// Virtual display height in logical points (default 800).
        #[arg(long, default_value_t = 800)]
        display_height: u32,
        /// Enable 2x Retina HiDPI display scaling (`macos-gui` profile; disabled by default).
        #[arg(long, default_value_t = false)]
        hidpi: bool,
        #[arg(long, default_value_t = 4)]
        cpus: u32,
        #[arg(long, default_value_t = 4096)]
        ram_mb: u64,
        #[arg(long)]
        firmware: Option<PathBuf>,
        #[arg(long)]
        kernel: Option<PathBuf>,
        /// Optional kernel boot-args override (default memory optimizations are merged automatically).
        #[arg(long)]
        boot_args: Option<String>,
        #[arg(long, default_value = "overlaybd")]
        disk_backend: String,
        /// Docker-style volume mount: `-v /host/path:/guest/path[:ro|rw|cow|direct]`.
        /// Directories mount via `virtio-fs`; files (`.raw`, `.img`, `.obd`) attach via `virtio-blk`.
        #[arg(short = 'v', long = "volume")]
        volumes: Vec<String>,
        /// Docker-style structured mount: `--mount type=bind|disk,source=...,target=...,readonly,...`.
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Pre-allocate N extra unbound `virtio-fs` PCIe slots for COW-fork dynamic rebinding.
        #[arg(long = "mount-slots", default_value_t = 0)]
        mount_slots: u8,
        /// Docker-style port forward: `-p [host_ip:]host_port:guest_port` or `-p port`.
        #[arg(short = 'p', long = "publish")]
        ports: Vec<String>,
        /// Virtual USB UVC camera source (`test-pattern[:WxH[@fps]]` or `shm:/path/to/camera.shm`).
        #[arg(long)]
        camera: Option<String>,
        /// Optional per-VM text overlay stamped onto virtual camera NV12 frames.
        #[arg(long)]
        camera_label: Option<String>,
    },
    Start { vm_id: String },
    Stop { vm_id: String },
    /// Open a zero-copy native Metal window attached to a running VM's display + virtio-input.
    View {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
        #[arg(long)]
        title: Option<String>,
    },
    /// Query live VM runtime status (GPU stats, frame_seq, virtio-input readiness).
    Status {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Query zero-copy triple-buffered IOSurface display metadata.
    Display {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Resize a running VM's virtual display (logical points) and/or toggle 2x HiDPI scaling.
    /// Rejected while screen recording is active.
    Resize {
        vm_id: String,
        /// Target logical width in points (must be paired with `--height`).
        #[arg(long)]
        width: Option<u32>,
        /// Target logical height in points (must be paired with `--width`).
        #[arg(long)]
        height: Option<u32>,
        /// Optionally toggle 2x Retina HiDPI scaling (`true` or `false`).
        #[arg(long)]
        hidpi: Option<bool>,
        /// Display refresh rate in Hz (default 60).
        #[arg(long, default_value_t = 60)]
        refresh_hz: u32,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Capture a PNG screenshot of the guest display.
    Screenshot {
        vm_id: String,
        #[arg(long, short = 'o')]
        output: PathBuf,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Record a running VM's display in the foreground via zero-copy Apple Silicon VideoToolbox (Ctrl-C to stop).
    Record {
        vm_id: String,
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// Video codec: `hevc` (default) or `h264`.
        #[arg(long, default_value = "hevc")]
        codec: String,
        /// Maximum encoded FPS (`0` = uncapped VFR, default 30).
        #[arg(long, default_value_t = 30)]
        fps: u32,
        /// Target average bitrate in bits/sec (`0` = auto).
        #[arg(long, default_value_t = 0)]
        bitrate: u32,
        /// Output video width in pixels (`0` = follow guest display).
        #[arg(long, default_value_t = 0)]
        width: u32,
        /// Output video height in pixels (`0` = follow guest display).
        #[arg(long, default_value_t = 0)]
        height: u32,
        /// Optional maximum recording duration in seconds.
        #[arg(long)]
        duration: Option<u64>,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Start a detached background hardware screen recording for a running VM.
    RecordStart {
        vm_id: String,
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// Video codec: `hevc` (default) or `h264`.
        #[arg(long, default_value = "hevc")]
        codec: String,
        /// Maximum encoded FPS (`0` = uncapped VFR, default 30).
        #[arg(long, default_value_t = 30)]
        fps: u32,
        /// Target average bitrate in bits/sec (`0` = auto).
        #[arg(long, default_value_t = 0)]
        bitrate: u32,
        /// Output video width in pixels (`0` = follow guest display).
        #[arg(long, default_value_t = 0)]
        width: u32,
        /// Output video height in pixels (`0` = follow guest display).
        #[arg(long, default_value_t = 0)]
        height: u32,
        /// Optional maximum recording duration in seconds.
        #[arg(long)]
        duration: Option<u64>,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Gracefully stop a VM's active background recording and flush the MP4 cleanly.
    RecordStop {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Query a VM's active or most recent background recording status.
    RecordStatus {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Take a live memory + disk + GPU snapshot of a running VM.
    Snapshot {
        vm_id: String,
        snapshot_id: String,
        #[arg(long, default_value = "sealed")]
        mode: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Inject keyboard, text, mouse, or scroll events into a running VM via virtio-input.
    Input {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
        #[command(subcommand)]
        action: InputCmd,
    },
    /// List configured and live `virtio-fs` & `virtio-blk` mounts for a VM.
    Mounts {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Re-apply configured mounts inside the guest via `nai-agent`.
    MountSync { vm_id: String },
    /// Attach, detach, label, or inspect the virtual USB UVC camera on a running VM.
    Camera {
        vm_id: String,
        #[arg(long)]
        ctrl_sock: Option<PathBuf>,
        #[command(subcommand)]
        action: CameraCmd,
    },
    Fork {
        snapshot_id: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        cpus: Option<u32>,
        #[arg(long)]
        ram_mb: Option<u64>,
        /// Override or attach volume mounts into pre-allocated fork slots (`-v /host:/guest[:ro|rw]`).
        #[arg(short = 'v', long = "volume")]
        volumes: Vec<String>,
        /// Override or attach structured mounts on fork (`--mount type=bind|disk,...`).
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Docker-style port forward on fork: `-p [host_ip:]host_port:guest_port` or `-p port`.
        #[arg(short = 'p', long = "publish")]
        ports: Vec<String>,
        /// Virtual USB UVC camera source (`test-pattern[:WxH[@fps]]` or `shm:/path/to/camera.shm`).
        #[arg(long)]
        camera: Option<String>,
        /// Optional per-VM text overlay stamped onto virtual camera NV12 frames.
        #[arg(long)]
        camera_label: Option<String>,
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
    SetLabel {
        label: Option<String>,
    },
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
    /// Send native macOS trackpad smooth pixel scroll (`AppleVirtualPlatformHIDBridge` Virtual Trackpad).
    ScrollPrecise {
        #[arg(allow_hyphen_values = true)]
        dx_pixels: f64,
        #[arg(allow_hyphen_values = true)]
        dy_pixels: f64,
        /// Optional gesture phase (began|changed|ended|cancelled|may_begin|none). Omit for full gesture.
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

#[allow(clippy::too_many_arguments)]
pub fn run_record(
    data_dir: &Path,
    vm_id: &str,
    output: &Path,
    codec_str: &str,
    fps: u32,
    bitrate: u32,
    width: u32,
    height: u32,
    duration_secs: Option<u64>,
    ctrl_sock: Option<&Path>,
) -> Result<()> {
    if (width == 0) != (height == 0) {
        bail!("specify both --width and --height, or omit both to follow guest resolution");
    }
    let abs_output = absolutize_path(output)?;
    if let Some(parent) = abs_output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let codec = nai_gpu::recorder::VideoCodec::parse(codec_str)?;
    let cfg = nai_gpu::recorder::RecorderConfig {
        output_path: abs_output.clone(),
        width: if width == 0 { None } else { Some(width) },
        height: if height == 0 { None } else { Some(height) },
        codec,
        max_fps: if fps == 0 { None } else { Some(fps) },
        bitrate_bps: if bitrate == 0 { None } else { Some(bitrate) },
        keyframe_interval_sec: 2,
        fragment_interval_sec: 2,
        realtime: true,
    };
    let sock_path = resolve_ctrl_sock(data_dir, vm_id, ctrl_sock);
    let max_duration = duration_secs
        .filter(|&s| s > 0)
        .map(std::time::Duration::from_secs);
    eprintln!(
        "Recording VM '{vm_id}' -> {} (codec={}, max_fps={}) — press Ctrl-C to stop...",
        abs_output.display(),
        codec.as_str(),
        if fps == 0 {
            "uncapped".to_string()
        } else {
            fps.to_string()
        }
    );
    let stats =
        nai_gpu::recorder::run_recorder_on_ctrl_sock(&sock_path, &cfg, None, max_duration, true)?;
    let file_bytes = std::fs::metadata(&abs_output).map(|m| m.len()).unwrap_or(0);
    let out = json!({
        "output": abs_output,
        "file_bytes": file_bytes,
        "stats": stats,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn absolutize_path(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

pub async fn handle(sub: VmCmd, data_dir: &Path, sock: &Path) -> Result<()> {
    match sub {
        VmCmd::List => {
            let resp = send_rpc(sock, "list_vms", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Create {
            id,
            image,
            profile,
            display_width,
            display_height,
            hidpi,
            cpus,
            ram_mb,
            firmware,
            kernel,
            boot_args,
            disk_backend,
            volumes,
            mounts,
            mount_slots,
            ports,
            camera,
            camera_label,
        } => {
            let profile = match profile.as_str() {
                "macos-gui" | "gui" => MachineProfile::MacosGui,
                "macos-headless" | "headless" => MachineProfile::MacosHeadless,
                other => {
                    bail!("unknown --profile '{other}' (expected macos-headless or macos-gui)")
                }
            };
            let boot_mode = if let Some(k) = kernel {
                BootMode::DirectKernel {
                    kernel_path: k,
                    dtb_path: None,
                    initrd_path: None,
                    boot_args: boot_args.or_else(|| Some("console=ttyAMA0".into())),
                }
            } else {
                BootMode::Ambrosia {
                    firmware_path: firmware.unwrap_or_else(nai_protocol::default_firmware_path),
                    boot_args,
                    ecid: None,
                }
            };
            let disk_backend = match disk_backend.as_str() {
                "raw" | "raw-apfs" => DiskBackendKind::RawApfs,
                _ => DiskBackendKind::OverlayBd,
            };
            let parsed_mounts = parse_cli_mounts(&volumes, &mounts)?;
            let parsed_ports = parse_cli_ports(&ports)?;
            validate_mount_specs(profile, false, &parsed_mounts, mount_slots)
                .map_err(|e| anyhow::anyhow!(e))?;
            let run_dir = data_dir.join("run").join(&id);
            let cfg = VmConfig {
                vm_id: id.clone(),
                name: id.clone(),
                profile,
                boot_mode,
                cpus,
                memory_mib: ram_mb,
                disk_backend,
                root_disk: run_dir.join("root.raw"),
                aux_disk: None,
                overlaybd_lower_layers: vec![],
                overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                image_id: Some(image),
                snapshot_parent_id: None,
                restore_from: None,
                network_mode: NetworkMode::DynamicProxy,
                serial_log: Some(run_dir.join("serial.log")),
                control_sock: run_dir.join(format!("vm-{id}.ctrl.sock")),
                dial_sock: default_dial_sock_path(&run_dir, &id),
                vsock_sock: None,
                inherited_lease_fds: vec![],
                display_width: Some(display_width),
                display_height: Some(display_height),
                display_hidpi: hidpi,
                mounts: parsed_mounts,
                reserved_fs_slots: mount_slots,
                ports: parsed_ports,
                camera,
                camera_label,
            };
            let resp = send_rpc(sock, "create_vm", json!({ "config": cfg })).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Start { vm_id } => {
            let resp = send_rpc(sock, "start_vm", json!({ "vm_id": vm_id })).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Stop { vm_id } => {
            let resp = send_rpc(sock, "stop_vm", json!({ "vm_id": vm_id })).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::View { .. } => unreachable!("handled on main thread"),
        VmCmd::Status { vm_id, ctrl_sock } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = send_rpc(&ctrl, "status", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Display { vm_id, ctrl_sock } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = send_rpc(&ctrl, "display_info", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Resize {
            vm_id,
            width,
            height,
            hidpi,
            refresh_hz,
            ctrl_sock,
        } => {
            if (width.is_some() != height.is_some()) || (width.is_none() && hidpi.is_none()) {
                bail!("specify both --width and --height (logical points), and/or --hidpi <true|false>");
            }
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let mut params = serde_json::Map::new();
            if let (Some(w), Some(h)) = (width, height) {
                params.insert("width".to_string(), json!(w));
                params.insert("height".to_string(), json!(h));
            }
            if let Some(hd) = hidpi {
                params.insert("hidpi".to_string(), json!(hd));
            }
            params.insert("refresh_hz".to_string(), json!(refresh_hz));
            let resp = send_rpc(&ctrl, "display_resize", serde_json::Value::Object(params)).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Screenshot {
            vm_id,
            output,
            ctrl_sock,
        } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = send_rpc(&ctrl, "screenshot", json!({ "path": output })).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Record { .. } => unreachable!("handled directly before Tokio starts"),
        VmCmd::RecordStart {
            vm_id,
            output,
            codec,
            fps,
            bitrate,
            width,
            height,
            duration,
            ctrl_sock,
        } => {
            if (width == 0) != (height == 0) {
                bail!("specify both --width and --height, or omit both to follow guest resolution");
            }
            let abs_output = absolutize_path(&output)?;
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let mut params = json!({
                "output": abs_output,
                "codec": codec,
                "fps": fps,
                "bitrate_bps": bitrate,
                "width": width,
                "height": height,
            });
            if let Some(secs) = duration.filter(|&s| s > 0) {
                params["max_duration_secs"] = json!(secs);
            }
            let resp = send_rpc(&ctrl, "record_start", params).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::RecordStop { vm_id, ctrl_sock } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = send_rpc(&ctrl, "record_stop", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::RecordStatus { vm_id, ctrl_sock } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = send_rpc(&ctrl, "record_status", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Snapshot {
            vm_id,
            snapshot_id,
            mode,
            ctrl_sock,
        } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = send_rpc(
                &ctrl,
                "snapshot",
                json!({ "snapshot_id": snapshot_id, "mode": mode }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Input {
            vm_id,
            ctrl_sock,
            action,
        } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = match action {
                InputCmd::Key { key, pressed } => {
                    let mut params = json!({ "key": key });
                    if let Some(p) = pressed {
                        params["pressed"] = json!(p);
                    }
                    send_rpc(&ctrl, "input_key", params).await?
                }
                InputCmd::Text { text, delay_ms } => {
                    send_rpc(
                        &ctrl,
                        "input_text",
                        json!({ "text": text, "delay_ms": delay_ms }),
                    )
                    .await?
                }
                InputCmd::Move { x, y } => {
                    send_rpc(&ctrl, "input_mouse_move", json!({ "x": x, "y": y })).await?
                }
                InputCmd::Click { x, y, button } => {
                    send_rpc(
                        &ctrl,
                        "input_mouse_button",
                        json!({ "x": x, "y": y, "button": button }),
                    )
                    .await?
                }
                InputCmd::Scroll { dx, dy } => {
                    send_rpc(&ctrl, "input_mouse_scroll", json!({ "dx": dx, "dy": dy })).await?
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
                    send_rpc(&ctrl, "input_scroll_precise", params).await?
                }
                InputCmd::Magnify {
                    magnification,
                    phase,
                } => {
                    let mut params = json!({ "magnification": magnification });
                    if let Some(p) = phase {
                        params["phase"] = json!(p);
                    }
                    send_rpc(&ctrl, "input_magnify", params).await?
                }
                InputCmd::Rotate { degrees, phase } => {
                    let mut params = json!({ "rotation": degrees });
                    if let Some(p) = phase {
                        params["phase"] = json!(p);
                    }
                    send_rpc(&ctrl, "input_rotate", params).await?
                }
                InputCmd::SmartMagnify => {
                    send_rpc(&ctrl, "input_smart_magnify", json!({})).await?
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
                    send_rpc(&ctrl, "input_swipe", params).await?
                }
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Mounts { vm_id, ctrl_sock } => {
            let resp = if let Some(cs) = ctrl_sock {
                send_rpc(&cs, "mounts", json!({})).await?
            } else {
                send_rpc(sock, "list_mounts", json!({ "vm_id": vm_id })).await?
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::MountSync { vm_id } => {
            let resp = send_rpc(sock, "sync_mounts", json!({ "vm_id": vm_id })).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Camera {
            vm_id,
            ctrl_sock,
            action,
        } => {
            let ctrl = resolve_ctrl_sock(data_dir, &vm_id, ctrl_sock.as_deref());
            let resp = match action {
                CameraCmd::Status => send_rpc(&ctrl, "camera_status", json!({})).await?,
                CameraCmd::Attach { source, label } => {
                    send_rpc(
                        &ctrl,
                        "camera_attach",
                        json!({ "source": source, "label": label }),
                    )
                    .await?
                }
                CameraCmd::SetLabel { label } => {
                    send_rpc(&ctrl, "camera_set_label", json!({ "label": label })).await?
                }
                CameraCmd::Detach => send_rpc(&ctrl, "camera_detach", json!({})).await?,
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        VmCmd::Fork {
            snapshot_id,
            id,
            cpus,
            ram_mb,
            volumes,
            mounts,
            ports,
            camera,
            camera_label,
        } => {
            let parsed_mounts = parse_cli_mounts(&volumes, &mounts)?;
            let parsed_ports = parse_cli_ports(&ports)?;
            let resp = send_rpc(
                sock,
                "fork_vm",
                json!({
                    "snapshot_id": snapshot_id,
                    "vm_id": id,
                    "cpus": cpus,
                    "memory_mib": ram_mb,
                    "mounts": parsed_mounts,
                    "ports": parsed_ports,
                    "camera": camera,
                    "camera_label": camera_label,
                }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}
