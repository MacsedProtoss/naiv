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

use anyhow::{bail, Context, Result};
use clap::Parser;
use nai_devices::{
    ascii_char_to_evdev, key_name_to_evdev, macos_vk_to_evdev, pixels_to_abs, GesturePhase,
    GuestMemory, MouseButton, ScrollMomentum, SwipeDirection, SwipeKind,
};
use nai_machine::{MachineAttachments, MountSlotAttach, VmMachine};
use nai_net::VmUserspaceNat;
use nai_protocol::{
    BootMode, DiskBackendKind, DiskMountMode, DiskMountSpec, FsCacheMode, FsXattrMode,
    MountSlotKind, MountSpec, NetworkMode, RpcRequest, RpcResponse, SnapshotCommitMode,
    SnapshotManifest, VmConfig, FIRMWARE_BASE, PL011_BASE, RAM_BASE_GPA,
};
use nai_snapshot::{CanonicalMemory, SnapshotStore, VmStateBlob, PAGE_SIZE};
use nai_storage::{open_data_disk, BlockBackend, OverlayBdBackend, RawApfsBackend};
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

    /// Output OverlayBD layer path for `--import-raw`.
    #[arg(long)]
    import_out: Option<PathBuf>,

    /// Open a detached zero-copy native Metal window attached to this VM's display.
    #[arg(long)]
    window: bool,

    /// Run strictly as a zero-copy native Metal viewer attached to an existing VM control socket.
    #[arg(long)]
    viewer_for: Option<PathBuf>,

    /// Optional custom window title for `--viewer-for`.
    #[arg(long)]
    viewer_title: Option<String>,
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
        let vsz = nai_storage::import_raw_to_layer(&raw_path, &out_path, "none")?;
        let out_len = std::fs::metadata(&out_path)?.len();
        println!(
            "imported {} -> {} (virtual={} bytes, layer={} bytes, elapsed={:.2}s)",
            raw_path.display(),
            out_path.display(),
            vsz,
            out_len,
            t0.elapsed().as_secs_f64()
        );
        return Ok(());
    }

    if args.self_test_hvf {
        return run_real_hvf_cow_fork_selftest().await;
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
    let attachments = build_machine_attachments(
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
        serve_control_sock(ctrl_listener, ctrl_machine, ctrl_store, ctrl_run_dir).await;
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

fn build_machine_attachments(
    config: &VmConfig,
    run_dir: &std::path::Path,
    store: &SnapshotStore,
    parent_manifest: Option<&SnapshotManifest>,
) -> Result<MachineAttachments> {
    let mut slots = Vec::new();

    if let Some(pm) = parent_manifest.filter(|m| !m.mount_slots.is_empty()) {
        // Restore path: walk `parent_manifest.mount_slots` in EXACT slot order so every
        // restored PCIe device keeps its identical `dev_index`, BAR0 address, and MSI-X table.
        let ancestor_chain = config
            .snapshot_parent_id
            .as_deref()
            .and_then(|sid| store.resolve_ancestor_chain(sid).ok())
            .unwrap_or_default();

        for slot in &pm.mount_slots {
            match slot.kind {
                MountSlotKind::VirtioFs => {
                    let matched_bind = config.mounts.iter().find_map(|m| match m {
                        MountSpec::Bind(b) if b.tag == slot.tag_or_id => Some(b),
                        _ => None,
                    });
                    if let Some(b) = matched_bind {
                        slots.push(MountSlotAttach::VirtioFs {
                            tag: slot.tag_or_id.clone(),
                            guest_path: Some(b.guest_path.clone()),
                            host_path: Some(b.host_path.clone()),
                            read_only: b.read_only,
                            reserved: slot.reserved,
                            uid: b.uid,
                            gid: b.gid,
                            cache: b.effective_cache_mode(),
                            xattr: b.xattr,
                        });
                    } else {
                        slots.push(MountSlotAttach::VirtioFs {
                            tag: slot.tag_or_id.clone(),
                            guest_path: None,
                            host_path: None,
                            read_only: true,
                            reserved: true,
                            uid: None,
                            gid: None,
                            cache: FsCacheMode::Auto,
                            xattr: FsXattrMode::NoQuarantine,
                        });
                    }
                }
                MountSlotKind::VirtioBlk => {
                    let matched_disk = config.mounts.iter().find_map(|m| match m {
                        MountSpec::Disk(d) if d.id == slot.tag_or_id => Some(d.clone()),
                        _ => None,
                    });
                    let spec = if let Some(d) = matched_disk {
                        d
                    } else if let Some(ref host_path) = slot.host_path {
                        DiskMountSpec {
                            id: slot.tag_or_id.clone(),
                            source_path: host_path.clone(),
                            guest_path: slot.guest_path.clone(),
                            backend: slot.backend,
                            mode: if slot.read_only {
                                DiskMountMode::ReadOnly
                            } else {
                                // Default to COW when inheriting a writable disk across fork
                                DiskMountMode::Cow
                            },
                            snapshot: slot.snapshot_disk,
                            fs_type: slot.fs_type.clone(),
                            overlaybd_lower_layers: Vec::new(),
                        }
                    } else {
                        bail!(
                            "snapshot mount slot dev={} ('{}') is a VirtioBlk with no matching disk spec",
                            slot.dev_index,
                            slot.tag_or_id
                        );
                    };

                    // Collect snapshotted layers for this disk across the ancestor chain
                    let mut snap_layers: Vec<PathBuf> = Vec::new();
                    for anc in &ancestor_chain {
                        if let Some(art) = anc.data_disks.iter().find(|a| a.id == spec.id) {
                            let p = store
                                .snapshot_dir(&anc.snapshot_id)
                                .join(&art.disk_artifact.relative_path);
                            if p.exists() && !snap_layers.contains(&p) {
                                snap_layers.push(p);
                            }
                        }
                    }

                    let disk_run_dir = run_dir.join("data-disks").join(&spec.id);
                    let backend = open_data_disk(&spec, &disk_run_dir, &snap_layers)
                        .with_context(|| format!("open restored data disk '{}'", spec.id))?;
                    slots.push(MountSlotAttach::DataDisk { spec, backend });
                }
            }
        }
    } else {
        // Fresh boot (or legacy snapshot with no mount_slots): validate and attach configured mounts
        nai_protocol::validate_mount_specs(
            config.profile,
            config.aux_disk.is_some(),
            &config.mounts,
            config.reserved_fs_slots,
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        let mut used_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        for mount in &config.mounts {
            match mount {
                MountSpec::Disk(d) => {
                    let disk_run_dir = run_dir.join("data-disks").join(&d.id);
                    let backend = open_data_disk(d, &disk_run_dir, &[])
                        .with_context(|| format!("open data disk '{}'", d.id))?;
                    slots.push(MountSlotAttach::DataDisk {
                        spec: d.clone(),
                        backend,
                    });
                }
                MountSpec::Bind(b) => {
                    used_tags.insert(b.tag.clone());
                    slots.push(MountSlotAttach::VirtioFs {
                        tag: b.tag.clone(),
                        guest_path: Some(b.guest_path.clone()),
                        host_path: Some(b.host_path.clone()),
                        read_only: b.read_only,
                        reserved: false,
                        uid: b.uid,
                        gid: b.gid,
                        cache: b.effective_cache_mode(),
                        xattr: b.xattr,
                    });
                }
            }
        }

        // Pre-allocate `--mount-slots` unbound virtio-fs slots for future COW-fork rebinding
        let mut slot_num = 0usize;
        for _ in 0..config.reserved_fs_slots {
            let tag = loop {
                let candidate = format!("nai-slot-{slot_num}");
                slot_num += 1;
                if used_tags.insert(candidate.clone()) {
                    break candidate;
                }
            };
            slots.push(MountSlotAttach::VirtioFs {
                tag,
                guest_path: None,
                host_path: None,
                read_only: true,
                reserved: true,
                uid: None,
                gid: None,
                cache: FsCacheMode::Auto,
                xattr: FsXattrMode::NoQuarantine,
            });
        }
    }

    Ok(MachineAttachments { slots })
}

async fn serve_control_sock(
    listener: UnixListener,
    machine: Arc<VmMachine>,
    store: Arc<SnapshotStore>,
    run_dir: PathBuf,
) {
    while !machine.shutdown_flag.load(Ordering::Relaxed) {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let machine = Arc::clone(&machine);
        let store = Arc::clone(&store);
        let run_dir = run_dir.clone();
        tokio::spawn(async move {
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: RpcRequest = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let resp = RpcResponse::err(0, -32700, format!("parse error: {e}"));
                        let _ = wr
                            .write_all(
                                format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes(),
                            )
                            .await;
                        continue;
                    }
                };
                if req.method == "display_subscribe" {
                    let Some(ref gpu) = machine.gpu else {
                        let resp = RpcResponse::err(
                            req.id,
                            -32000,
                            "VM has no active ParavirtualizedGraphics display",
                        );
                        let _ = wr
                            .write_all(
                                format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes(),
                            )
                            .await;
                        continue;
                    };
                    let _viewer_guard = gpu.attach_viewer();
                    let mut frame_rx = gpu.subscribe_frames();
                    let mut cursor_rx = gpu.subscribe_cursor();
                    let mut last_sent_glyph_hash: u64 = 0;

                    if let Ok(info) = gpu.display_info() {
                        let msg = serde_json::json!({ "event": "frame", "frame": info });
                        if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    {
                        let initial_cursor = cursor_rx.borrow_and_update().clone();
                        if initial_cursor.seq > 0 || initial_cursor.has_glyph {
                            if initial_cursor.has_glyph {
                                last_sent_glyph_hash = initial_cursor.glyph_hash;
                            }
                            let msg = serde_json::json!({ "event": "cursor", "cursor": initial_cursor });
                            if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    }
                    loop {
                        tokio::select! {
                            changed = frame_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                let info = *frame_rx.borrow();
                                let msg = serde_json::json!({ "event": "frame", "frame": info });
                                if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            changed = cursor_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                let mut cursor = cursor_rx.borrow().clone();
                                if cursor.has_glyph && cursor.glyph_hash == last_sent_glyph_hash {
                                    cursor.rgba_b64.clear();
                                } else if cursor.has_glyph && !cursor.rgba_b64.is_empty() {
                                    last_sent_glyph_hash = cursor.glyph_hash;
                                }
                                let msg = serde_json::json!({ "event": "cursor", "cursor": cursor });
                                if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            client_line = lines.next_line() => {
                                match client_line {
                                    Ok(None) | Err(_) => break,
                                    Ok(Some(_)) => {}
                                }
                            }
                        }
                    }
                    break;
                }
                let resp = handle_control_rpc(req, &machine, &store, &run_dir).await;
                let _ = wr
                    .write_all(format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes())
                    .await;
            }
        });
    }
}

fn parse_mouse_button(val: Option<&serde_json::Value>) -> MouseButton {
    match val {
        Some(v) if v.is_u64() => match v.as_u64().unwrap_or(0) {
            1 => MouseButton::Right,
            2 => MouseButton::Middle,
            3 => MouseButton::Side,
            4 => MouseButton::Extra,
            _ => MouseButton::Left,
        },
        Some(v) if v.is_string() => match v.as_str().unwrap_or("left").to_ascii_lowercase().as_str()
        {
            "right" | "r" | "secondary" | "2" => MouseButton::Right,
            "middle" | "m" | "3" => MouseButton::Middle,
            "side" | "back" | "4" => MouseButton::Side,
            "extra" | "forward" | "5" => MouseButton::Extra,
            _ => MouseButton::Left,
        },
        _ => MouseButton::Left,
    }
}

fn resolve_abs_coords(
    params: &serde_json::Value,
    machine: &VmMachine,
) -> Option<(u32, u32)> {
    if let (Some(xn), Some(yn)) = (
        params.get("x_norm").and_then(|v| v.as_u64()),
        params.get("y_norm").and_then(|v| v.as_u64()),
    ) {
        return Some((
            xn.min(nai_devices::ABS_COORD_MAX as u64) as u32,
            yn.min(nai_devices::ABS_COORD_MAX as u64) as u32,
        ));
    }
    if let (Some(x), Some(y)) = (
        params.get("x").and_then(|v| v.as_f64()),
        params.get("y").and_then(|v| v.as_f64()),
    ) {
        let (w, h) = machine
            .gpu_stats()
            .filter(|s| s.width > 0 && s.height > 0)
            .map(|s| (s.width, s.height))
            .unwrap_or((
                machine.config.display_width.unwrap_or(1280),
                machine.config.display_height.unwrap_or(800),
            ));
        return Some(pixels_to_abs(x, y, w, h));
    }
    None
}

async fn handle_control_rpc(
    req: RpcRequest,
    machine: &Arc<VmMachine>,
    store: &Arc<SnapshotStore>,
    run_dir: &std::path::Path,
) -> RpcResponse {
    match req.method.as_str() {
        "status" => {
            let gpu = machine.gpu_stats().map(|s| {
                serde_json::json!({
                    "width": s.width,
                    "height": s.height,
                    "guest_present_count": s.guest_present_count,
                    "host_present_count": s.host_present_count,
                    "gfx_irq_count": s.gfx_irq_count,
                    "iosfc_irq_count": s.iosfc_irq_count,
                    "frame_seq": s.frame_seq,
                    "epoch": s.epoch,
                })
            });
            RpcResponse::ok(
                req.id,
                serde_json::json!({
                    "vm_id": machine.config.vm_id,
                    "profile": machine.config.profile,
                    "cpus": machine.config.cpus,
                    "memory_mib": machine.config.memory_mib,
                    "running": !machine.shutdown_flag.load(Ordering::Relaxed),
                    "panicked": machine.pvpanic.has_panicked(),
                    "gpu": gpu,
                    "input": {
                        "keyboard": machine.input_kbd.is_some(),
                        "trackpad": machine.input_trackpad().is_some(),
                        "pointer": machine.input_ptr.is_some(),
                    },
                }),
            )
        }
        "display_info" => {
            let Some(ref gpu) = machine.gpu else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no active ParavirtualizedGraphics display",
                );
            };
            match gpu.display_info() {
                Ok(info) => RpcResponse::ok(req.id, serde_json::to_value(info).unwrap()),
                Err(e) => RpcResponse::err(req.id, -32000, format!("display_info failed: {e:#}")),
            }
        }
        "display_resize" => {
            let Some(ref gpu) = machine.gpu else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no active ParavirtualizedGraphics display",
                );
            };
            let Some(width) = req.params.get("width").and_then(|v| v.as_u64()) else {
                return RpcResponse::err(req.id, -32602, "missing 'width' parameter");
            };
            let Some(height) = req.params.get("height").and_then(|v| v.as_u64()) else {
                return RpcResponse::err(req.id, -32602, "missing 'height' parameter");
            };
            let refresh_hz = req
                .params
                .get("refresh_hz")
                .and_then(|v| v.as_u64())
                .unwrap_or(60) as u32;
            match gpu.set_display_mode(width as u32, height as u32, refresh_hz) {
                Ok(()) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "width": width,
                        "height": height,
                        "refresh_hz": refresh_hz,
                    }),
                ),
                Err(e) => {
                    RpcResponse::err(req.id, -32000, format!("display_resize failed: {e:#}"))
                }
            }
        }
        "input_key" => {
            let Some(ref kbd) = machine.input_kbd else {
                return RpcResponse::err(req.id, -32000, "virtio-input keyboard not attached");
            };
            let pressed_opt = req.params.get("pressed").and_then(|v| v.as_bool());
            if let Some(vk) = req.params.get("macos_vk").and_then(|v| v.as_u64()) {
                let Some(code) = macos_vk_to_evdev(vk as u16) else {
                    return RpcResponse::ok(
                        req.id,
                        serde_json::json!({ "ok": true, "ignored": true, "macos_vk": vk }),
                    );
                };
                let sent = match pressed_opt {
                    Some(p) => kbd.send_key(code, p),
                    None => kbd.send_key_tap(code),
                };
                return RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "code": code, "sent": sent }),
                );
            }
            if let Some(code) = req.params.get("code").and_then(|v| v.as_u64()) {
                let code = code as u16;
                let sent = match pressed_opt {
                    Some(p) => kbd.send_key(code, p),
                    None => kbd.send_key_tap(code),
                };
                return RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "code": code, "sent": sent }),
                );
            }
            if let Some(key_str) = req.params.get("key").and_then(|v| v.as_str()) {
                if key_str.contains('+') && pressed_opt.is_none() {
                    let mut codes = Vec::new();
                    for part in key_str.split('+') {
                        let Some(c) = key_name_to_evdev(part.trim()) else {
                            return RpcResponse::err(
                                req.id,
                                -32602,
                                format!("unknown key name in combo: {part:?}"),
                            );
                        };
                        codes.push(c);
                    }
                    let sent = if let Some((&last, mods)) = codes.split_last() {
                        kbd.send_key_combo(mods, last)
                    } else {
                        0
                    };
                    return RpcResponse::ok(
                        req.id,
                        serde_json::json!({ "ok": true, "codes": codes, "sent": sent }),
                    );
                }
                let Some(code) = key_name_to_evdev(key_str) else {
                    return RpcResponse::err(
                        req.id,
                        -32602,
                        format!("unknown key name: {key_str:?}"),
                    );
                };
                let sent = match pressed_opt {
                    Some(p) => kbd.send_key(code, p),
                    None => kbd.send_key_tap(code),
                };
                return RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "code": code, "sent": sent }),
                );
            }
            RpcResponse::err(
                req.id,
                -32602,
                "input_key requires one of: code, key, or macos_vk",
            )
        }
        "input_text" => {
            let Some(ref kbd) = machine.input_kbd else {
                return RpcResponse::err(req.id, -32000, "virtio-input keyboard not attached");
            };
            let text = req
                .params
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let delay_ms = req
                .params
                .get("delay_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(15);
            let kbd = kbd.clone();
            let typed = tokio::task::spawn_blocking(move || {
                let mut count = 0usize;
                for ch in text.chars() {
                    if let Some((code, shift)) = ascii_char_to_evdev(ch) {
                        if shift {
                            kbd.send_key(42 /* KEY_LEFTSHIFT */, true);
                        }
                        kbd.send_key(code, true);
                        if delay_ms > 0 {
                            std::thread::sleep(Duration::from_millis(delay_ms / 2));
                        }
                        kbd.send_key(code, false);
                        if shift {
                            kbd.send_key(42 /* KEY_LEFTSHIFT */, false);
                        }
                        if delay_ms > 0 {
                            std::thread::sleep(Duration::from_millis(delay_ms));
                        }
                        count += 1;
                    }
                }
                count
            })
            .await
            .unwrap_or(0);
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "typed": typed }))
        }
        "input_mouse_move" => {
            let Some(ref ptr) = machine.input_ptr else {
                return RpcResponse::err(req.id, -32000, "virtio-input pointer not attached");
            };
            let Some((x_norm, y_norm)) = resolve_abs_coords(&req.params, machine) else {
                return RpcResponse::err(
                    req.id,
                    -32602,
                    "input_mouse_move requires (x, y) or (x_norm, y_norm)",
                );
            };
            ptr.send_mouse_abs(x_norm, y_norm);
            RpcResponse::ok(
                req.id,
                serde_json::json!({ "ok": true, "x_norm": x_norm, "y_norm": y_norm }),
            )
        }
        "input_mouse_button" => {
            let Some(ref ptr) = machine.input_ptr else {
                return RpcResponse::err(req.id, -32000, "virtio-input pointer not attached");
            };
            let btn = parse_mouse_button(req.params.get("button"));
            let coords = resolve_abs_coords(&req.params, machine);
            let pressed_opt = req.params.get("pressed").and_then(|v| v.as_bool());
            match pressed_opt {
                Some(pressed) => {
                    ptr.send_mouse_button(btn, pressed, coords);
                }
                None => {
                    // Full click: move (if coords given), press, short settle, release.
                    let ptr = ptr.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some((xn, yn)) = coords {
                            ptr.send_mouse_abs(xn, yn);
                            std::thread::sleep(Duration::from_millis(12));
                        }
                        ptr.send_mouse_button(btn, true, coords);
                        std::thread::sleep(Duration::from_millis(25));
                        ptr.send_mouse_button(btn, false, coords);
                    })
                    .await;
                }
            }
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true }))
        }
        "input_mouse_scroll" => {
            let Some(ref ptr) = machine.input_ptr else {
                return RpcResponse::err(req.id, -32000, "virtio-input pointer not attached");
            };
            let dx = req
                .params
                .get("dx")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let dy = req
                .params
                .get("dy")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            ptr.send_mouse_scroll(dx, dy);
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "dx": dx, "dy": dy }))
        }
        "input_scroll_precise" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let dx_px = req
                .params
                .get("dx_pixels")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let dy_px = req
                .params
                .get("dy_pixels")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let dx_lines = req
                .params
                .get("dx_lines")
                .and_then(|v| v.as_f64())
                .unwrap_or(dx_px / 10.0);
            let dy_lines = req
                .params
                .get("dy_lines")
                .and_then(|v| v.as_f64())
                .unwrap_or(dy_px / 10.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            let momentum = req
                .params
                .get("momentum")
                .and_then(|v| {
                    v.as_u64()
                        .map(|n| ScrollMomentum::from_u8(n as u8))
                        .or_else(|| v.as_str().and_then(ScrollMomentum::from_name))
                })
                .unwrap_or(ScrollMomentum::None);

            if let Some(phase) = phase_opt {
                tp.send_scroll_precise(dx_lines, dy_lines, dx_px, dy_px, phase, momentum);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "dx_pixels": dx_px,
                        "dy_pixels": dy_px,
                        "phase": phase.as_str(),
                        "momentum": momentum.as_str(),
                    }),
                )
            } else {
                let steps = req
                    .params
                    .get("steps")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(4)
                    .clamp(1, 60) as usize;
                let tp = tp.clone();
                let sx_px = dx_px / (steps as f64);
                let sy_px = dy_px / (steps as f64);
                let sx_ln = dx_lines / (steps as f64);
                let sy_ln = dy_lines / (steps as f64);
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_scroll_precise(0.0, 0.0, 0.0, 0.0, GesturePhase::MayBegin, ScrollMomentum::None);
                    std::thread::sleep(Duration::from_millis(8));
                    tp.send_scroll_precise(sx_ln, sy_ln, sx_px, sy_px, GesturePhase::Began, ScrollMomentum::None);
                    for _ in 1..steps {
                        std::thread::sleep(Duration::from_millis(12));
                        tp.send_scroll_precise(sx_ln, sy_ln, sx_px, sy_px, GesturePhase::Changed, ScrollMomentum::None);
                    }
                    std::thread::sleep(Duration::from_millis(8));
                    tp.send_scroll_precise(0.0, 0.0, 0.0, 0.0, GesturePhase::Ended, ScrollMomentum::None);
                })
                .await;
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "dx_pixels": dx_px, "dy_pixels": dy_px, "steps": steps }),
                )
            }
        }
        "input_magnify" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let mag = req
                .params
                .get("magnification")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            if let Some(phase) = phase_opt {
                tp.send_magnify(mag, phase);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "magnification": mag, "phase": phase.as_str() }),
                )
            } else {
                let tp = tp.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_magnify(0.0, GesturePhase::Began);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_magnify(mag, GesturePhase::Changed);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_magnify(0.0, GesturePhase::Ended);
                })
                .await;
                RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "magnification": mag }))
            }
        }
        "input_rotate" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let rot = req
                .params
                .get("rotation")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            if let Some(phase) = phase_opt {
                tp.send_rotate(rot, phase);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "rotation": rot, "phase": phase.as_str() }),
                )
            } else {
                let tp = tp.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_rotate(0.0, GesturePhase::Began);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_rotate(rot, GesturePhase::Changed);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_rotate(0.0, GesturePhase::Ended);
                })
                .await;
                RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "rotation": rot }))
            }
        }
        "input_smart_magnify" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            tp.send_smart_magnify();
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true }))
        }
        "input_swipe" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let kind = req
                .params
                .get("kind")
                .and_then(|v| {
                    v.as_u64()
                        .and_then(|n| SwipeKind::from_u8(n as u8))
                        .or_else(|| v.as_str().and_then(SwipeKind::from_name))
                })
                .unwrap_or(SwipeKind::Navigation);
            let Some(direction) = req.params.get("direction").and_then(|v| {
                v.as_u64()
                    .and_then(|n| SwipeDirection::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(SwipeDirection::from_name))
            }) else {
                return RpcResponse::err(
                    req.id,
                    -32602,
                    "input_swipe requires direction (up|down|left|right or 1|2|4|8)",
                );
            };
            let progress = req
                .params
                .get("progress")
                .and_then(|v| v.as_f64())
                .unwrap_or(1.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            if let Some(phase) = phase_opt {
                tp.send_swipe(kind, direction, phase, progress);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "kind": kind.as_str(),
                        "direction": direction.as_str(),
                        "phase": phase.as_str(),
                        "progress": progress,
                    }),
                )
            } else {
                let tp = tp.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_swipe(kind, direction, GesturePhase::Began, 0.0);
                    std::thread::sleep(Duration::from_millis(16));
                    tp.send_swipe(kind, direction, GesturePhase::Changed, progress * 0.5);
                    std::thread::sleep(Duration::from_millis(16));
                    tp.send_swipe(kind, direction, GesturePhase::Ended, progress);
                })
                .await;
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "kind": kind.as_str(),
                        "direction": direction.as_str(),
                        "progress": progress,
                    }),
                )
            }
        }
        "screenshot" => {
            let out_path = req
                .params
                .get("path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
                .unwrap_or_else(|| run_dir.join("screenshot.png"));
            let m = Arc::clone(machine);
            let out_for_task = out_path.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<(u32, u32, u64, Option<nai_gpu::GpuDisplayStats>)> {
                if let Some(parent) = out_for_task.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                let (w, h) = m.capture_screenshot_png(&out_for_task)?;
                let bytes = std::fs::metadata(&out_for_task)?.len();
                Ok((w, h, bytes, m.gpu_stats()))
            })
            .await;
            match res {
                Ok(Ok((w, h, bytes, stats))) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "path": out_path,
                        "bytes": bytes,
                        "width": w,
                        "height": h,
                        "guest_present_count": stats.map(|s| s.guest_present_count).unwrap_or(0),
                        "host_present_count": stats.map(|s| s.host_present_count).unwrap_or(0),
                    }),
                ),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("screenshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("screenshot join failed: {e}")),
            }
        }
        "snapshot" => {
            let snap_id = req
                .params
                .get("snapshot_id")
                .and_then(|v| v.as_str())
                .unwrap_or("snap-live")
                .to_string();
            let parent_id = req
                .params
                .get("parent_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| machine.config.snapshot_parent_id.clone());
            let mode = match req.params.get("mode").and_then(|v| v.as_str()) {
                Some("committed") => SnapshotCommitMode::Committed,
                _ => SnapshotCommitMode::Sealed,
            };
            let m = Arc::clone(machine);
            let s = Arc::clone(store);
            let res = tokio::task::spawn_blocking(move || {
                tracing::info!(snapshot_id = %snap_id, "pausing all vCPUs for live snapshot");
                m.control.pause_all();
                let saved = m.save_snapshot(&s, &snap_id, parent_id, mode);
                m.control.resume_all();
                tracing::info!(snapshot_id = %snap_id, ok = saved.is_ok(), "resumed all vCPUs after live snapshot");
                saved
            })
            .await;
            match res {
                Ok(Ok(manifest)) => RpcResponse::ok(req.id, serde_json::to_value(manifest).unwrap()),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("snapshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("snapshot join failed: {e}")),
            }
        }
        "mounts" => {
            let fs_list: Vec<serde_json::Value> = machine
                .virtio_fs
                .iter()
                .map(|fs| {
                    serde_json::json!({
                        "kind": "virtio-fs",
                        "slot_index": fs.slot_index,
                        "pci_dev_index": fs.pci_dev_index,
                        "tag": fs.tag,
                        "host_path": fs.host_path,
                        "guest_path": fs.guest_path,
                        "read_only": fs.read_only,
                        "bound": fs.host_path.is_some(),
                    })
                })
                .collect();
            let disk_list: Vec<serde_json::Value> = machine
                .data_disks
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "kind": "virtio-blk",
                        "slot_index": d.slot_index,
                        "pci_dev_index": d.pci_dev_index,
                        "id": d.spec.id,
                        "serial": d.serial,
                        "source_path": d.spec.source_path,
                        "guest_path": d.spec.guest_path,
                        "mode": d.spec.mode,
                        "read_only": d.spec.mode == DiskMountMode::ReadOnly || d.backend.is_read_only(),
                        "snapshot": d.spec.snapshot,
                        "capacity_bytes": d.backend.capacity_bytes(),
                    })
                })
                .collect();
            RpcResponse::ok(
                req.id,
                serde_json::json!({
                    "virtio_fs": fs_list,
                    "data_disks": disk_list,
                }),
            )
        }
        "uart_input" => {
            let text = req
                .params
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            machine.uart.push_rx(text.as_bytes());
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "len": text.len() }))
        }
        "shutdown" => {
            machine.control.request_shutdown();
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true }))
        }
        other => RpcResponse::err(req.id, -32601, format!("unknown control method: {other}")),
    }
}

/// Real Apple Silicon Hypervisor.framework + Mach VM COW + OverlayBD COW end-to-end self-test!
async fn run_real_hvf_cow_fork_selftest() -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("nai-hvf-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let store = SnapshotStore::new(tmp.join("snapshots"))?;
    let ram_size: u64 = 4 * 1024 * 1024;
    let disk_cap: u64 = 4 * 1024 * 1024;

    let mut code: Vec<u32> = Vec::new();
    code.push(0xd2a4_002a);
    code.push(0xd2c0_002b);
    code.push(0xf2a0_002b);
    for &ch in b"BOOT:" {
        code.push(0x5280_0009 | ((ch as u32) << 5));
        code.push(0xb900_0149);
    }
    code.push(0x5286_6889);
    code.push(0x72a2_2449);
    code.push(0xb900_0169);
    code.push(0xd400_0002 | (0x4e41u32 << 5));
    code.push(0xb900_0141);
    code.push(0xf900_0162);
    code.push(0xd280_0100);
    code.push(0xf2b0_8000);
    code.push(0xd400_0002);

    let code_bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    let kernel_path = tmp.join("test-kernel.bin");
    std::fs::write(&kernel_path, &code_bytes)?;

    let make_cfg = |id: &str, parent: Option<String>| VmConfig {
        vm_id: id.to_string(),
        name: id.to_string(),
        profile: nai_protocol::MachineProfile::MacosHeadless,
        boot_mode: BootMode::DirectKernel {
            kernel_path: kernel_path.clone(),
            dtb_path: None,
            initrd_path: None,
            boot_args: None,
        },
        cpus: 1,
        memory_mib: ram_size / (1024 * 1024),
        disk_backend: DiskBackendKind::OverlayBd,
        root_disk: tmp.join("root.raw"),
        aux_disk: None,
        overlaybd_lower_layers: vec![],
        overlaybd_upper_dir: None,
        image_id: Some("selftest".to_string()),
        snapshot_parent_id: parent,
        restore_from: None,
        network_mode: NetworkMode::DynamicProxy,
        serial_log: None,
        control_sock: tmp.join(format!("{id}.ctrl.sock")),
        dial_sock: tmp.join(format!("{id}.dial.sock")),
        vsock_sock: None,
        inherited_lease_fds: vec![],
        display_width: Some(1280),
        display_height: Some(800),
        mounts: vec![],
        reserved_fs_slots: 0,
    };

    let t0 = std::time::Instant::now();
    {
        let base_ram = CanonicalMemory::allocate(RAM_BASE_GPA, ram_size)?;
        let base_disk: Arc<dyn BlockBackend> = Arc::new(OverlayBdBackend::create_and_open(
            &tmp.join("base-upper"),
            &[],
            disk_cap,
            512,
            "none",
            None,
        )?);
        base_disk.write_at(0, b"BASE_DISK_MARKER")?;
        base_disk.flush()?;

        let nat = VmUserspaceNat::new(tmp.join("base.dial.sock"));
        let vm = VmMachine::build(
            make_cfg("vm-base", None),
            base_ram,
            base_disk,
            None,
            nat,
            None,
            false,
            None,
            MachineAttachments::default(),
        )?;
        vm.load_boot_payload()?;
        let _state = vm.run_vcpu0_until_stop(RAM_BASE_GPA, None, 1000)?;
        let out = String::from_utf8_lossy(&vm.uart.captured_output()).to_string();
        if out != "BOOT:" {
            bail!("unexpected base UART output: {out:?}");
        }
        let mut marker = [0u8; 4];
        vm.memory
            .ram
            .read_bytes(RAM_BASE_GPA + 0x10000, &mut marker)?;
        if u32::from_le_bytes(marker) != 0x1122_3344 {
            bail!("unexpected base RAM marker: {marker:x?}");
        }
        vm.save_snapshot(&store, "snap-base", None, SnapshotCommitMode::Committed)?;
    }
    let boot_snap_ms = t0.elapsed().as_millis();

    let t_fork_a = std::time::Instant::now();
    let delta_bytes_a;
    {
        let (chain, _leases) = store.acquire_chain_leases("snap-base")?;
        let ram = store.compose_memory(RAM_BASE_GPA, &chain)?;
        let base_obd = store.snapshot_dir("snap-base").join("disk.obd");
        let disk: Arc<dyn BlockBackend> = Arc::new(OverlayBdBackend::create_and_open(
            &tmp.join("fork-a-upper"),
            std::slice::from_ref(&base_obd),
            disk_cap,
            512,
            "none",
            None,
        )?);
        let nat = VmUserspaceNat::new(tmp.join("fork-a.dial.sock"));
        let vm = VmMachine::build(
            make_cfg("fork-a", Some("snap-base".into())),
            ram,
            disk.clone(),
            None,
            nat,
            None,
            true,
            None,
            MachineAttachments::default(),
        )?;
        let blob = vm.restore_vmstate(&store.snapshot_dir("snap-base").join("vmstate.bin"))?;
        let mut vcpu0 = blob.vcpus[0].clone();
        vcpu0.gprs[1] = b'A' as u64;
        vcpu0.gprs[2] = 0xaaaa_aaaa_aaaa_aaaa;
        vm.run_vcpu0_until_stop(0, Some(&vcpu0), 1000)?;

        let out = String::from_utf8_lossy(&vm.uart.captured_output()).to_string();
        if out != "A" {
            bail!("fork-a expected UART 'A', got {out:?}");
        }
        let mut m = [0u8; 8];
        vm.memory.ram.read_bytes(RAM_BASE_GPA + 0x10000, &mut m)?;
        if u64::from_le_bytes(m) != 0xaaaa_aaaa_aaaa_aaaa {
            bail!("fork-a RAM write mismatch");
        }
        disk.write_at(4096, b"FORK_A_ONLY")?;
        disk.flush()?;

        vm.save_snapshot(
            &store,
            "snap-fork-a",
            Some("snap-base".into()),
            SnapshotCommitMode::Sealed,
        )?;
        let ranges = nai_snapshot::RamRangeTable::read_from_file(
            &store.snapshot_dir("snap-fork-a").join("ram.ranges"),
        )?;
        delta_bytes_a = ranges.total_delta_bytes();
        if delta_bytes_a == 0 || delta_bytes_a >= ram_size / 2 {
            bail!("expected compact !EXTERNAL delta, got {delta_bytes_a} / {ram_size}");
        }
    }
    let fork_a_ms = t_fork_a.elapsed().as_millis();

    let t_fork_b = std::time::Instant::now();
    {
        let (chain, _leases) = store.acquire_chain_leases("snap-base")?;
        let ram = store.compose_memory(RAM_BASE_GPA, &chain)?;
        let base_obd = store.snapshot_dir("snap-base").join("disk.obd");
        let disk: Arc<dyn BlockBackend> = Arc::new(OverlayBdBackend::create_and_open(
            &tmp.join("fork-b-upper"),
            std::slice::from_ref(&base_obd),
            disk_cap,
            512,
            "none",
            None,
        )?);

        let mut orig_ram = [0u8; 4];
        ram.read_bytes(RAM_BASE_GPA + 0x10000, &mut orig_ram)?;
        if u32::from_le_bytes(orig_ram) != 0x1122_3344 {
            bail!("COW RAM isolation broken: fork-b saw {orig_ram:x?}");
        }
        let mut orig_disk = [0u8; 16];
        disk.read_at(0, &mut orig_disk)?;
        if &orig_disk != b"BASE_DISK_MARKER" {
            bail!("base disk marker missing in fork-b");
        }
        let mut fork_a_sector = [0u8; 11];
        disk.read_at(4096, &mut fork_a_sector)?;
        if &fork_a_sector != &[0u8; 11] {
            bail!("COW disk isolation broken: fork-b saw fork-a data!");
        }

        let nat = VmUserspaceNat::new(tmp.join("fork-b.dial.sock"));
        let vm = VmMachine::build(
            make_cfg("fork-b", Some("snap-base".into())),
            ram,
            disk,
            None,
            nat,
            None,
            true,
            None,
            MachineAttachments::default(),
        )?;
        let blob = vm.restore_vmstate(&store.snapshot_dir("snap-base").join("vmstate.bin"))?;
        let mut vcpu0 = blob.vcpus[0].clone();
        vcpu0.gprs[1] = b'B' as u64;
        vcpu0.gprs[2] = 0xbbbb_bbbb_bbbb_bbbb;
        vm.run_vcpu0_until_stop(0, Some(&vcpu0), 1000)?;
        let out = String::from_utf8_lossy(&vm.uart.captured_output()).to_string();
        if out != "B" {
            bail!("fork-b expected UART 'B', got {out:?}");
        }
    }
    let fork_b_ms = t_fork_b.elapsed().as_millis();

    {
        let chain = store.resolve_ancestor_chain("snap-fork-a")?;
        let ram2 = store.compose_memory(RAM_BASE_GPA, &chain)?;
        let mut val = [0u8; 8];
        ram2.read_bytes(RAM_BASE_GPA + 0x10000, &mut val)?;
        if u64::from_le_bytes(val) != 0xaaaa_aaaa_aaaa_aaaa {
            bail!("2-level COW memory chain did not preserve fork-a delta!");
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
    println!(
        "NAI_HVF_SELFTEST_OK: base_boot_snap={}ms fork_a={}ms fork_b={}ms delta_pages={} ({} KiB / {} KiB)",
        boot_snap_ms,
        fork_a_ms,
        fork_b_ms,
        delta_bytes_a / PAGE_SIZE,
        delta_bytes_a / 1024,
        ram_size / 1024,
    );
    let _ = PL011_BASE;
    Ok(())
}
