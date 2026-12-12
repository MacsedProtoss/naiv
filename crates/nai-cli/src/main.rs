//! `nai`: Command-line interface for lightweight COW-forkable macOS VMs.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use nai_net::{default_dial_sock_path, run_local_tunnel};
use nai_protocol::{
    parse_mount_flag, parse_volume_flag, validate_mount_specs, BootMode, DiskBackendKind,
    MachineProfile, MountSpec, NetworkMode, RpcRequest, RpcResponse, VmConfig,
};
use nai_storage::create_empty_obd_disk;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser, Debug)]
#[command(
    name = "nai",
    version,
    about = "Lightweight COW-forkable macOS VM runtime (Hypervisor.framework + OverlayBD + Mach VM COW)"
)]
struct Cli {
    /// Persistent nai data directory (defaults to `~/.nai` or `$NAI_DATA_DIR`).
    #[arg(long, env = "NAI_DATA_DIR")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Check host readiness (Apple Silicon, Hypervisor.framework entitlement, OverlayBD, APFS, manager).
    Doctor,

    /// Manage base OS images (OverlayBD layers & IPSW imports).
    Image {
        #[command(subcommand)]
        sub: ImageCmd,
    },

    /// Manage VMs (create, start, stop, list, fork from snapshot).
    Vm {
        #[command(subcommand)]
        sub: VmCmd,
    },

    /// Manage COW memory + disk snapshots.
    Snapshot {
        #[command(subcommand)]
        sub: SnapshotCmd,
    },

    /// Create and manage host data disks (`raw` or OverlayBD `.obd`) for `virtio-blk`.
    Disk {
        #[command(subcommand)]
        sub: DiskCmd,
    },

    /// Open a local TCP tunnel to a guest port (no `.sock` exposed to client tools).
    Tunnel {
        vm_id: String,
        guest_port: u16,
        #[arg(short = 'L', long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
    },

    /// Run crash-safe garbage collection across unleased failed/deleted snapshots.
    Gc {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ImageCmd {
    /// List imported base images.
    List,
    /// Import an existing raw disk image into an OverlayBD base layer.
    ImportRaw {
        image_id: String,
        raw_path: PathBuf,
        #[arg(long, default_value = "zstd")]
        compression: String,
    },
    /// Install a macOS IPSW via `scripts/import-ipsw-vz.swift` and import into OverlayBD.
    ImportIpsw {
        image_id: String,
        ipsw_path: PathBuf,
        #[arg(long, default_value_t = 64)]
        disk_gb: u32,
    },
}

#[derive(Subcommand, Debug)]
enum VmCmd {
    List,
    Create {
        id: String,
        #[arg(long)]
        image: String,
        #[arg(long, default_value = "macos-headless")]
        profile: String,
        #[arg(long, default_value_t = 1280)]
        display_width: u32,
        #[arg(long, default_value_t = 800)]
        display_height: u32,
        #[arg(long, default_value_t = 4)]
        cpus: u32,
        #[arg(long, default_value_t = 4096)]
        ram_mb: u64,
        #[arg(long)]
        firmware: Option<PathBuf>,
        #[arg(long)]
        kernel: Option<PathBuf>,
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
    /// Capture a PNG screenshot of the guest display.
    Screenshot {
        vm_id: String,
        #[arg(long, short = 'o')]
        output: PathBuf,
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
    },
}

#[derive(Subcommand, Debug)]
enum DiskCmd {
    /// Create a new sparse raw disk (`.raw`/`.img`) or OverlayBD COW disk (`.obd`).
    Create {
        /// Output disk file path on the host.
        path: PathBuf,
        /// Disk capacity (e.g. `10G`, `512M`, `2048K`, or exact bytes).
        #[arg(long)]
        size: String,
        /// Disk format: `raw` (sparse APFS file) or `obd` (OverlayBD COW layer).
        #[arg(long, default_value = "raw")]
        format: String,
    },
}

#[derive(Subcommand, Debug)]
enum InputCmd {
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

#[derive(Subcommand, Debug)]
enum SnapshotCmd {
    List,
}

fn resolve_ctrl_sock(data_dir: &Path, vm_id: &str, ctrl_sock: Option<&Path>) -> PathBuf {
    if let Some(p) = ctrl_sock {
        return p.to_path_buf();
    }
    if vm_id.ends_with(".sock") || vm_id.contains('/') {
        return PathBuf::from(vm_id);
    }
    data_dir
        .join("run")
        .join(vm_id)
        .join(format!("vm-{vm_id}.ctrl.sock"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);

    // Run native AppKit/Metal window directly on the OS main thread before Tokio starts.
    if let Cmd::Vm {
        sub:
            VmCmd::View {
                ref vm_id,
                ref ctrl_sock,
                ref title,
            },
    } = cli.cmd
    {
        let sock_path = resolve_ctrl_sock(&data_dir, vm_id, ctrl_sock.as_deref());
        let default_title = format!("nai — {vm_id}");
        return nai_gpu::window::run_viewer_on_ctrl_sock(
            &sock_path,
            Some(title.as_deref().unwrap_or(&default_title)),
        );
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main(cli, data_dir))
}

async fn async_main(cli: Cli, data_dir: PathBuf) -> Result<()> {
    let sock = data_dir.join("manager.sock");

    match cli.cmd {
        Cmd::Doctor => run_doctor(&data_dir, &sock).await,
        Cmd::Image { sub } => match sub {
            ImageCmd::List => {
                let resp = send_rpc(&sock, "list_images", json!({})).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            ImageCmd::ImportRaw {
                image_id,
                raw_path,
                compression,
            } => {
                let resp = send_rpc(
                    &sock,
                    "import_raw_image",
                    json!({
                        "image_id": image_id,
                        "raw_path": raw_path,
                        "compression": compression,
                    }),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            ImageCmd::ImportIpsw {
                image_id,
                ipsw_path,
                disk_gb,
            } => {
                let staging = data_dir.join("staging").join(&image_id);
                std::fs::create_dir_all(&staging)?;
                let script = find_import_script()?;
                println!(
                    "Running Virtualization.framework IPSW installer ({}) -> {} ...",
                    script.display(),
                    staging.display()
                );
                let status = Command::new("swift")
                    .arg(&script)
                    .arg("--ipsw")
                    .arg(&ipsw_path)
                    .arg("--out")
                    .arg(&staging)
                    .arg("--disk-gb")
                    .arg(disk_gb.to_string())
                    .status()
                    .context("invoke swift import-ipsw-vz.swift")?;
                if !status.success() {
                    bail!("import-ipsw-vz.swift exited with {status}");
                }
                let raw_path = staging.join("Disk.img");
                let resp = send_rpc(
                    &sock,
                    "import_raw_image",
                    json!({
                        "image_id": image_id,
                        "raw_path": raw_path,
                        "compression": "zstd",
                    }),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
        },
        Cmd::Vm { sub } => match sub {
            VmCmd::List => {
                let resp = send_rpc(&sock, "list_vms", json!({})).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::Create {
                id,
                image,
                profile,
                display_width,
                display_height,
                cpus,
                ram_mb,
                firmware,
                kernel,
                disk_backend,
                volumes,
                mounts,
                mount_slots,
            } => {
                let profile = match profile.as_str() {
                    "macos-gui" | "gui" => MachineProfile::MacosGui,
                    "macos-headless" | "headless" => MachineProfile::MacosHeadless,
                    other => bail!("unknown --profile '{other}' (expected macos-headless or macos-gui)"),
                };
                let boot_mode = if let Some(k) = kernel {
                    BootMode::DirectKernel {
                        kernel_path: k,
                        dtb_path: None,
                        initrd_path: None,
                        boot_args: Some("console=ttyAMA0".into()),
                    }
                } else {
                    BootMode::Ambrosia {
                        firmware_path: firmware.unwrap_or_else(|| {
                            std::env::var_os("HOME")
                                .map(|h| PathBuf::from(h).join(".nai/firmware/ambrosia.bin"))
                                .unwrap_or_else(|| PathBuf::from("ambrosia.bin"))
                        }),
                        boot_args: None,
                        ecid: None,
                    }
                };
                let disk_backend = match disk_backend.as_str() {
                    "raw" | "raw-apfs" => DiskBackendKind::RawApfs,
                    _ => DiskBackendKind::OverlayBd,
                };
                let parsed_mounts = parse_cli_mounts(&volumes, &mounts)?;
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
                    mounts: parsed_mounts,
                    reserved_fs_slots: mount_slots,
                };
                let resp = send_rpc(&sock, "create_vm", json!({ "config": cfg })).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::Start { vm_id } => {
                let resp = send_rpc(&sock, "start_vm", json!({ "vm_id": vm_id })).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::Stop { vm_id } => {
                let resp = send_rpc(&sock, "stop_vm", json!({ "vm_id": vm_id })).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::View { .. } => unreachable!("handled on main thread"),
            VmCmd::Status { vm_id, ctrl_sock } => {
                let ctrl = resolve_ctrl_sock(&data_dir, &vm_id, ctrl_sock.as_deref());
                let resp = send_rpc(&ctrl, "status", json!({})).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::Display { vm_id, ctrl_sock } => {
                let ctrl = resolve_ctrl_sock(&data_dir, &vm_id, ctrl_sock.as_deref());
                let resp = send_rpc(&ctrl, "display_info", json!({})).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::Screenshot {
                vm_id,
                output,
                ctrl_sock,
            } => {
                let ctrl = resolve_ctrl_sock(&data_dir, &vm_id, ctrl_sock.as_deref());
                let resp = send_rpc(&ctrl, "screenshot", json!({ "path": output })).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::Snapshot {
                vm_id,
                snapshot_id,
                mode,
                ctrl_sock,
            } => {
                let ctrl = resolve_ctrl_sock(&data_dir, &vm_id, ctrl_sock.as_deref());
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
                let ctrl = resolve_ctrl_sock(&data_dir, &vm_id, ctrl_sock.as_deref());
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
                    send_rpc(&sock, "list_mounts", json!({ "vm_id": vm_id })).await?
                };
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
            VmCmd::MountSync { vm_id } => {
                let resp = send_rpc(&sock, "sync_mounts", json!({ "vm_id": vm_id })).await?;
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
            } => {
                let parsed_mounts = parse_cli_mounts(&volumes, &mounts)?;
                let resp = send_rpc(
                    &sock,
                    "fork_vm",
                    json!({
                        "snapshot_id": snapshot_id,
                        "vm_id": id,
                        "cpus": cpus,
                        "memory_mib": ram_mb,
                        "mounts": parsed_mounts,
                    }),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
        },
        Cmd::Snapshot { sub } => match sub {
            SnapshotCmd::List => {
                let resp = send_rpc(&sock, "list_snapshots", json!({})).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(())
            }
        },
        Cmd::Disk { sub } => match sub {
            DiskCmd::Create { path, size, format } => {
                let size_bytes = parse_byte_size(&size)?;
                if size_bytes == 0 || size_bytes % 512 != 0 {
                    bail!("disk size ({size_bytes} bytes) must be a non-zero multiple of 512 bytes");
                }
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                match format.as_str() {
                    "obd" | "overlaybd" => {
                        create_empty_obd_disk(&path, size_bytes)?;
                    }
                    "raw" | "img" => {
                        let f = std::fs::OpenOptions::new()
                            .create(true)
                            .truncate(true)
                            .write(true)
                            .open(&path)
                            .with_context(|| format!("create raw disk {}", path.display()))?;
                        f.set_len(size_bytes)?;
                    }
                    other => bail!("unsupported --format '{other}' (expected raw or obd)"),
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": path,
                        "size_bytes": size_bytes,
                        "format": format,
                    }))?
                );
                Ok(())
            }
        },
        Cmd::Tunnel {
            vm_id,
            guest_port,
            listen,
        } => {
            let run_dir = data_dir.join("run").join(&vm_id);
            let dial_sock = default_dial_sock_path(&run_dir, &vm_id);
            let (addr, handle) = run_local_tunnel(listen, dial_sock, guest_port).await?;
            println!("Tunnel listening on {addr} -> {vm_id}:{guest_port}");
            handle.await?;
            Ok(())
        }
        Cmd::Gc { dry_run } => {
            let resp = send_rpc(&sock, "gc_snapshots", json!({ "dry_run": dry_run })).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}

async fn run_doctor(data_dir: &Path, sock: &Path) -> Result<()> {
    println!("=== nai doctor ===");
    println!("Architecture     : {}", std::env::consts::ARCH);
    println!("OS               : {}", std::env::consts::OS);
    println!("Data directory   : {}", data_dir.display());
    println!("Page size        : 16384 bytes (Apple Silicon 16 KiB)");

    if let Ok(out) = Command::new("sw_vers").output() {
        let ver = String::from_utf8_lossy(&out.stdout).replace('\n', "  ");
        println!("macOS version    : {ver}");
    }
    if let Ok(out) = Command::new("sysctl").args(["-n", "kern.hv_support"]).output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        println!(
            "Hypervisor (HVF) : {}",
            if v == "1" { "supported (kern.hv_support=1)" } else { &v }
        );
    }
    if let Ok(out) = Command::new("csrutil").arg("status").output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        println!("Host SIP         : {v} (host SIP stays ON)");
    }

    // Check signed sibling nai-vmm
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let vmm = dir.join("nai-vmm");
            if vmm.exists() {
                let ent = Command::new("codesign")
                    .args(["-d", "--entitlements", ":-"])
                    .arg(&vmm)
                    .output();
                let has_hv = ent
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .contains("com.apple.security.hypervisor")
                    })
                    .unwrap_or(false);
                println!(
                    "nai-vmm binary   : {} (hypervisor entitlement: {})",
                    vmm.display(),
                    if has_hv { "OK" } else { "MISSING — run scripts/sign-vmm.sh" }
                );
            } else {
                println!("nai-vmm binary   : not found beside nai CLI");
            }
        }
    }

    match send_rpc(sock, "ping", json!({})).await {
        Ok(resp) if resp.error.is_none() => {
            if let Some(res) = resp.result {
                println!(
                    "nai-manager      : RUNNING (v{}, proxy={})",
                    res["version"].as_str().unwrap_or("?"),
                    res["proxy_addr"].as_str().unwrap_or("?"),
                );
            }
        }
        _ => {
            println!(
                "nai-manager      : NOT RUNNING (start with `nai-manager --data-dir {}`)",
                data_dir.display()
            );
        }
    }
    Ok(())
}

async fn send_rpc(sock: &Path, method: &str, params: Value) -> Result<RpcResponse> {
    let mut stream = UnixStream::connect(sock).await.with_context(|| {
        format!(
            "connect to nai-manager at {} (is `nai-manager` running?)",
            sock.display()
        )
    })?;
    let req = RpcRequest {
        id: 1,
        method: method.to_string(),
        params,
    };
    let mut bytes = serde_json::to_vec(&req)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: RpcResponse = serde_json::from_str(line.trim())?;
    Ok(resp)
}

fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join(".nai")
}

fn find_import_script() -> Result<PathBuf> {
    for cand in [
        PathBuf::from("scripts/import-ipsw-vz.swift"),
        PathBuf::from("../scripts/import-ipsw-vz.swift"),
    ] {
        if cand.exists() {
            return Ok(cand);
        }
    }
    bail!("could not locate scripts/import-ipsw-vz.swift")
}

fn parse_cli_mounts(volumes: &[String], mounts: &[String]) -> Result<Vec<MountSpec>> {
    let mut out = Vec::with_capacity(volumes.len() + mounts.len());
    for v in volumes {
        let spec = parse_volume_flag(v).map_err(|e| anyhow::anyhow!("invalid -v '{v}': {e}"))?;
        out.push(spec);
    }
    for m in mounts {
        let spec = parse_mount_flag(m).map_err(|e| anyhow::anyhow!("invalid --mount '{m}': {e}"))?;
        out.push(spec);
    }
    Ok(out)
}

fn parse_byte_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty size");
    }
    let upper = s.to_ascii_uppercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = upper.strip_suffix("TB").or_else(|| upper.strip_suffix('T')) {
        (n, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("GB").or_else(|| upper.strip_suffix('G')) {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("MB").or_else(|| upper.strip_suffix('M')) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix("KB").or_else(|| upper.strip_suffix('K')) {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };
    let num: u64 = num_str
        .trim()
        .parse()
        .with_context(|| format!("invalid disk size '{s}'"))?;
    num.checked_mul(mult)
        .with_context(|| format!("disk size overflow for '{s}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_byte_size_supports_units() {
        assert_eq!(parse_byte_size("512").unwrap(), 512);
        assert_eq!(parse_byte_size("10K").unwrap(), 10 * 1024);
        assert_eq!(parse_byte_size("256M").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_byte_size("20G").unwrap(), 20 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("1TB").unwrap(), 1024u64 * 1024 * 1024 * 1024);
        assert!(parse_byte_size("abc").is_err());
    }
}
