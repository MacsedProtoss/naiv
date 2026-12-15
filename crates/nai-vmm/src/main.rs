//! `nai-vmm`: Signed Apple Silicon Hypervisor.framework per-VM child process.
//!
//! Responsibilities:
//! - Holds `com.apple.security.hypervisor` entitlement (host SIP stays ON).
//! - Inherits ancestor-chain `flock(LOCK_SH)` FDs from `nai-manager` (never calls `LOCK_UN`).
//! - Composes COW RAM (`CanonicalMemory` via `MAP_PRIVATE` + `mach_vm_remap`) and COW storage
//!   (`OverlayBdBackend` or `RawApfsBackend`).
//! - Runs `VmUserspaceNat` exposing internal `vm-<id>.dial.sock` for `nai-manager` dynamic proxy.
//! - Exposes live `control_sock` JSON-RPC (`status`, `snapshot`, `shutdown`) with multi-vCPU pause barrier.
//! - Provides `--self-test-hvf` to execute a real ARM64 guest kernel + live COW fork verification.

mod attachments;
mod control_rpc;
mod selftest;

use anyhow::{Context, Result};
use clap::Parser;
use nai_machine::VmMachine;
use nai_net::VmUserspaceNat;
use nai_protocol::{BootMode, DiskBackendKind, VmConfig, FIRMWARE_BASE, RAM_BASE_GPA};
use nai_snapshot::{CanonicalMemory, SnapshotStore, VmStateBlob};
use nai_storage::{BlockBackend, OverlayBdBackend, RawApfsBackend};
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;

#[derive(Parser, Debug)]
#[command(name = "nai-vmm", about = "Hypervisor.framework child VMM for nai")]
struct Args {
    /// Path to JSON-serialized `VmConfig`.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Snapshot store root directory.
    #[arg(long)]
    snapshots_dir: Option<PathBuf>,

    /// VM runtime directory (holds `vm-<id>.dial.sock`, `serial.log`, writable disk upper).
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Path to raw/overlaybd root disk image or base layer.
    #[arg(long)]
    root_disk: Option<PathBuf>,

    /// Optional auxiliary disk image.
    #[arg(long)]
    aux_disk: Option<PathBuf>,

    /// Run an end-to-end real Apple Silicon HVF boot + live snapshot + dual COW fork self-test.
    #[arg(long)]
    self_test_hvf: bool,

    /// Import a raw disk image into a sealed read-only OverlayBD layer file and exit.
    #[arg(long)]
    import_raw: Option<PathBuf>,

    /// Optional base raw disk image for `--import-raw`: when provided, exports an incremental
    /// OverlayBD delta layer containing only blocks that differ from `--import-base`.
    #[arg(long)]
    import_base: Option<PathBuf>,

    /// Output OverlayBD layer path for `--import-raw`.
    #[arg(long)]
    import_out: Option<PathBuf>,

    /// OverlayBD zfile compression for `--import-raw` (`none`, `lz4`, or `zstd`).
    #[arg(long, default_value = "none")]
    import_compression: String,

    /// Open a detached zero-copy native Metal window attached to this VM's display.
    #[arg(long)]
    window: bool,

    /// Run strictly as a zero-copy native Metal viewer attached to an existing VM control socket.
    #[arg(long)]
    viewer_for: Option<PathBuf>,

    /// Optional custom window title for `--viewer-for`.
    #[arg(long)]
    viewer_title: Option<String>,

    /// Run as a shared-memory NV12 camera producer writing to this `NAICAM01` shm file.
    #[arg(long)]
    camera_producer: Option<PathBuf>,

    /// Frame width for `--camera-producer` (default 640).
    #[arg(long, default_value_t = 640)]
    camera_width: u32,

    /// Frame height for `--camera-producer` (default 480).
    #[arg(long, default_value_t = 480)]
    camera_height: u32,

    /// Target FPS for `--camera-producer` (default 30).
    #[arg(long, default_value_t = 30)]
    camera_fps: u32,

    /// Read raw NV12 frames from stdin in `--camera-producer` mode (e.g. piped from `ffmpeg`).
    /// When false, generates an animated SMPTE color-bar test pattern (only while readers > 0).
    #[arg(long)]
    camera_stdin: bool,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    // Run native AppKit/Metal viewer directly on the OS main thread before initializing Tokio.
    if let Some(ctrl_sock) = args.viewer_for {
        return nai_gpu::window::run_viewer_on_ctrl_sock(&ctrl_sock, args.viewer_title.as_deref());
    }

    if let Some(shm_path) = args.camera_producer {
        return run_camera_producer(
            &shm_path,
            args.camera_width,
            args.camera_height,
            args.camera_fps,
            args.camera_stdin,
        );
    }

    // Keep inherited ancestor `flock(LOCK_SH)` FDs open in `nai-vmm`, while preventing
    // spawned helper children (`--viewer-for`, `--recorder-for`) from inheriting them.
    set_cloexec_on_inherited_fds();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main(args))
}

async fn async_main(args: Args) -> Result<()> {

    if let Some(raw_path) = args.import_raw {
        let out_path = args
            .import_out
            .context("--import-out is required with --import-raw")?;
        let t0 = std::time::Instant::now();
        if let Some(base_path) = args.import_base {
            let stats = nai_storage::import_raw_diff_to_layer(
                &raw_path,
                &base_path,
                &out_path,
                &args.import_compression,
            )?;
            let out_len = std::fs::metadata(&out_path)?.len();
            println!(
                "imported diff {} (base={}) -> {} (virtual={} bytes, written={} bytes, zeroed={} bytes, skipped={} bytes, layer={} bytes, elapsed={:.2}s)",
                raw_path.display(),
                base_path.display(),
                out_path.display(),
                stats.virtual_size,
                stats.written_bytes,
                stats.zeroed_bytes,
                stats.skipped_bytes,
                out_len,
                t0.elapsed().as_secs_f64()
            );
        } else {
            let vsz =
                nai_storage::import_raw_to_layer(&raw_path, &out_path, &args.import_compression)?;
            let out_len = std::fs::metadata(&out_path)?.len();
            println!(
                "imported {} -> {} (virtual={} bytes, layer={} bytes, elapsed={:.2}s)",
                raw_path.display(),
                out_path.display(),
                vsz,
                out_len,
                t0.elapsed().as_secs_f64()
            );
        }
        return Ok(());
    }

    if args.self_test_hvf {
        return selftest::run_real_hvf_cow_fork_selftest().await;
    }

    let config_path = args.config.context("--config is required")?;
    let mut config: VmConfig = serde_json::from_slice(&std::fs::read(&config_path)?)?;
    let run_dir = args.run_dir.context("--run-dir is required")?;
    let snapshots_dir = args
        .snapshots_dir
        .unwrap_or_else(|| run_dir.join("snapshots"));
    std::fs::create_dir_all(&run_dir)?;

    let store = Arc::new(SnapshotStore::new(&snapshots_dir)?);

    // 1. Compose RAM (fresh or multi-layer COW via mach_vm_remap)
    let ram_bytes = config.memory_mib * 1024 * 1024;
    let (ram, restored_vmstate, parent_manifest, has_parent) =
        if let Some(ref snap_id) = config.snapshot_parent_id {
            let chain = store.resolve_ancestor_chain(snap_id)?;
            let tip = chain.last().cloned();
            let ram = store.compose_memory(RAM_BASE_GPA, &chain)?;
            let vmstate_path = store.snapshot_dir(snap_id).join("vmstate.bin");
            (ram, Some(vmstate_path), tip, true)
        } else {
            (
                CanonicalMemory::allocate(RAM_BASE_GPA, ram_bytes)?,
                None,
                None,
                false,
            )
        };

    // 2. Open COW block backend (OverlayBD or RawAPFS)
    let root_disk: Arc<dyn BlockBackend> = match config.disk_backend {
        DiskBackendKind::OverlayBd => {
            let mut lowers: Vec<PathBuf> = if !config.overlaybd_lower_layers.is_empty() {
                config.overlaybd_lower_layers.clone()
            } else if let Some(ref base) = args.root_disk {
                vec![base.clone()]
            } else if !config.root_disk.as_os_str().is_empty() && config.root_disk.exists() {
                vec![config.root_disk.clone()]
            } else {
                vec![]
            };
            let mut base_lowers = lowers.clone();
            if let Some(ref snap_id) = config.snapshot_parent_id {
                let chain = store.resolve_ancestor_chain(snap_id)?;
                if lowers.is_empty() {
                    if let Some(root_m) = chain.first() {
                        for p in &root_m.disk_artifact.base_lower_layers {
                            if p.exists() && !lowers.contains(p) {
                                lowers.push(p.clone());
                            }
                        }
                        base_lowers = lowers.clone();
                    }
                }
                for m in &chain {
                    let delta = store.snapshot_dir(&m.snapshot_id).join("disk.obd");
                    if delta.exists() && !lowers.contains(&delta) {
                        lowers.push(delta);
                    }
                }
            }
            // Persist resolved base lower layers into config so snapshots taken from
            // this VM record their base image layers for future `nai-manager` forks.
            config.overlaybd_lower_layers = base_lowers;
            let upper = run_dir.join("root-upper");
            let cap = if let Some(ref pm) = parent_manifest {
                pm.disk_artifact.virtual_size
            } else if let Some(first_layer) = lowers.first() {
                OverlayBdBackend::probe_layer_virtual_size(first_layer)?
            } else {
                64 * 1024 * 1024 * 1024u64
            };
            tracing::info!(
                layers = lowers.len(),
                virtual_size = cap,
                "opening OverlayBD root disk stack"
            );
            Arc::new(OverlayBdBackend::create_and_open(
                &upper, &lowers, cap, 512, "none", None,
            )?)
        }
        DiskBackendKind::RawApfs => {
            let snap_disk = config.snapshot_parent_id.as_ref().and_then(|sid| {
                let p = store.snapshot_dir(sid).join("disk.raw");
                p.exists().then_some(p)
            });
            let src = snap_disk
                .or(args.root_disk)
                .or_else(|| Some(config.root_disk.clone()))
                .context("--root-disk required for raw-apfs")?;
            let dst = run_dir.join("root.raw");
            if !dst.exists() {
                Arc::new(RawApfsBackend::clone_from(&src, &dst)?)
            } else {
                Arc::new(RawApfsBackend::open(&dst, false)?)
            }
        }
    };

    let snap_aux = config.snapshot_parent_id.as_ref().and_then(|sid| {
        parent_manifest
            .as_ref()
            .and_then(|m| m.aux_file.as_ref())
            .map(|f| store.snapshot_dir(sid).join(f))
            .filter(|p| p.exists())
    });
    let aux_src = snap_aux.or(args.aux_disk).or_else(|| config.aux_disk.clone());
    let aux_dst = run_dir.join("aux.raw");
    let aux_disk: Option<Arc<dyn BlockBackend>> = if let Some(ref aux_path) = aux_src {
        if !aux_dst.exists() {
            Some(Arc::new(RawApfsBackend::clone_from(aux_path, &aux_dst)?))
        } else {
            Some(Arc::new(RawApfsBackend::open(&aux_dst, false)?))
        }
    } else {
        None
    };
    if aux_disk.is_some() {
        config.aux_disk = Some(aux_dst);
    }

    // 3. Start per-VM smoltcp userspace NAT + internal `vm-<id>.dial.sock`
    let dial_sock = if config.dial_sock.as_os_str().is_empty() {
        run_dir.join(format!("vm-{}.dial.sock", config.vm_id))
    } else {
        config.dial_sock.clone()
    };
    let nat = VmUserspaceNat::new(&dial_sock);
    let _nat_task = nat.spawn()?;
    let port_forwards = nai_net::spawn_port_forwards(dial_sock.clone(), &config.ports).await?;
    for pf in &port_forwards {
        tracing::info!(
            vm_id = %config.vm_id,
            host = %pf.local_addr,
            guest = %format!("{}:{}", pf.mapping.guest_host, pf.mapping.guest_port),
            via_agent = pf.mapping.via_agent,
            "port forward listening"
        );
    }
    let _port_forwards = port_forwards;

    // 4. Open serial log
    let serial_path = config
        .serial_log
        .clone()
        .unwrap_or_else(|| run_dir.join("serial.log"));
    let serial_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&serial_path)?;

    // 5. Load restored vmstate before building VmMachine so ParavirtualizedGraphics
    // can initialize + restore PGDevice/PGIOSurfaceHostDevice atomically in one step.
    let restored_blob = if let Some(ref vmstate_path) = restored_vmstate {
        Some(VmStateBlob::read_from_file(vmstate_path)?)
    } else {
        None
    };

    // 5b. Open extra data disks & resolve virtio-fs slots (preserving exact parent PCIe order on restore)
    let attachments = attachments::build_machine_attachments(
        &config,
        &run_dir,
        &store,
        parent_manifest.as_ref(),
    )?;

    // Build VmMachine
    let machine = Arc::new(VmMachine::build(
        config.clone(),
        ram,
        root_disk,
        aux_disk,
        nat.clone(),
        Some(Box::new(serial_file)),
        has_parent,
        restored_blob.as_ref().and_then(|b| b.devices.gpu.as_ref()),
        attachments,
    )?);

    // Always populate firmware & config block (Ambrosia/macOS expects config block readable)
    let _ = machine.load_boot_payload();

    if let Some(ref blob) = restored_blob {
        machine.restore_devices_from_blob(blob);
    }

    // Attach initial virtual USB UVC camera if configured (including on COW fork).
    if let (Some(ref xhci), Some(ref cam_spec_str)) = (&machine.xhci, &config.camera) {
        let spec = nai_devices::CameraSourceSpec::parse(cam_spec_str)
            .with_context(|| format!("parse config.camera '{cam_spec_str}'"))?;
        xhci.attach_camera(spec, config.camera_label.as_deref())
            .with_context(|| format!("attach initial camera '{cam_spec_str}'"))?;
    }

    let entry_pc = match config.boot_mode {
        BootMode::Ambrosia { .. } => FIRMWARE_BASE,
        BootMode::DirectKernel { .. } => RAM_BASE_GPA,
    };

    // 6. Background RX pump delivering host->guest Ethernet frames from smoltcp into virtio-net
    let rx_machine = Arc::clone(&machine);
    let _rx_pump = std::thread::Builder::new()
        .name("nai-net-rx-pump".to_string())
        .spawn(move || {
            while !rx_machine.shutdown_flag.load(Ordering::Relaxed) {
                let delivered = rx_machine.pump_net_rx();
                if delivered == 0 {
                    std::thread::sleep(Duration::from_micros(500));
                }
            }
        })?;

    // 6b. Background UVC camera frame pump (zero-overhead when unattached/idle)
    let _cam_pump = if machine.xhci.is_some() {
        let cam_machine = Arc::clone(&machine);
        Some(
            std::thread::Builder::new()
                .name("nai-camera-pump".to_string())
                .spawn(move || {
                    while !cam_machine.shutdown_flag.load(Ordering::Relaxed) {
                        let delivered = cam_machine.pump_camera();
                        if delivered > 0 {
                            continue;
                        }
                        let streaming = cam_machine
                            .xhci
                            .as_ref()
                            .map(|x| x.camera_status().streaming)
                            .unwrap_or(false);
                        if streaming {
                            std::thread::sleep(Duration::from_millis(2));
                        } else {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                })?,
        )
    } else {
        None
    };

    // 7. Live Control Socket (`status`, `snapshot`, `shutdown`)
    let control_sock = if config.control_sock.as_os_str().is_empty() {
        run_dir.join(format!("vm-{}.ctrl.sock", config.vm_id))
    } else {
        config.control_sock.clone()
    };
    let _ = std::fs::remove_file(&control_sock);
    let ctrl_listener = UnixListener::bind(&control_sock)
        .with_context(|| format!("bind control_sock {}", control_sock.display()))?;
    let ctrl_machine = Arc::clone(&machine);
    let ctrl_store = Arc::clone(&store);
    let ctrl_run_dir = run_dir.clone();
    tokio::spawn(async move {
        control_rpc::serve_control_sock(ctrl_listener, ctrl_machine, ctrl_store, ctrl_run_dir)
            .await;
    });

    // Optional detached zero-copy Metal window (keeps `nai-vmm` strictly headless-capable).
    let mut viewer_child = if args.window && machine.gpu.is_some() {
        let exe = std::env::current_exe().context("resolve nai-vmm executable path")?;
        let title = format!("nai — {}", config.vm_id);
        let child = std::process::Command::new(exe)
            .arg("--viewer-for")
            .arg(&control_sock)
            .arg("--viewer-title")
            .arg(&title)
            .spawn()
            .context("spawn zero-copy Metal viewer process")?;
        tracing::info!(pid = child.id(), "spawned detached zero-copy Metal viewer");
        Some(child)
    } else {
        None
    };

    tracing::info!(
        vm_id = %config.vm_id,
        cpus = config.cpus,
        ram_mib = config.memory_mib,
        dial_sock = %dial_sock.display(),
        control_sock = %control_sock.display(),
        serial_log = %serial_path.display(),
        "nai-vmm entering live multi-vCPU HVF loop"
    );

    let run_machine = Arc::clone(&machine);
    let run_res =
        tokio::task::spawn_blocking(move || run_machine.run_live(entry_pc, restored_blob)).await?;
    let _ = std::fs::remove_file(&control_sock);
    let _ = std::fs::remove_file(&dial_sock);
    if let Some(ref mut child) = viewer_child {
        let _ = child.kill();
        let _ = child.wait();
    }
    run_res?;

    tracing::info!(vm_id = %config.vm_id, "nai-vmm exited cleanly");
    Ok(())
}

fn run_camera_producer(
    shm_path: &std::path::Path,
    width: u32,
    height: u32,
    fps: u32,
    from_stdin: bool,
) -> Result<()> {
    use std::io::Read;
    let writer = nai_devices::ShmCameraWriter::create(shm_path, width, height, fps, 3)?;
    let frame_size = nai_devices::nv12_frame_size(width, height);
    let interval = Duration::from_secs_f64(1.0 / (fps.max(1) as f64));
    let start = std::time::Instant::now();
    tracing::info!(
        path = %shm_path.display(),
        width,
        height,
        fps,
        from_stdin,
        "nai camera producer started"
    );

    if from_stdin {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock();
        let mut buf = vec![0u8; frame_size];
        loop {
            match handle.read_exact(&mut buf) {
                Ok(()) => {
                    let pts_ns = start.elapsed().as_nanos() as u64;
                    writer.write_frame(&buf, pts_ns)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
        }
    } else {
        let mut pattern = nai_devices::TestPatternSource::new(width, height, fps);
        // Publish frame 1 immediately so newly-attaching readers see a valid initial frame.
        let (_, frame0) = pattern.next_frame();
        writer.write_frame(frame0, 0)?;

        let mut next_tick = std::time::Instant::now() + interval;
        loop {
            if writer.active_readers() > 0 {
                let (_, frame) = pattern.next_frame();
                let pts_ns = start.elapsed().as_nanos() as u64;
                writer.write_frame(frame, pts_ns)?;
            }
            let now = std::time::Instant::now();
            if next_tick > now {
                std::thread::sleep(next_tick - now);
                next_tick += interval;
            } else {
                next_tick = now + interval;
            }
        }
    }
    Ok(())
}
