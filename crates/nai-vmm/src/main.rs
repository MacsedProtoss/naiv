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
mod recorder_supervisor;
mod selftest;

use anyhow::{Context, Result};
use clap::Parser;
use nai_machine::{Machine, NaiVirt, VmMachine, Vmapple};
use nai_net::VmUserspaceNat;
use nai_protocol::{DiskBackendKind, LaunchConfig, MachineConfig, VmNetworkRoutingSnapshot};
use nai_snapshot::{CanonicalMemory, SnapshotStore, VmStateBlob};
use nai_storage::{is_remote_layer_uri, BlockBackend, OverlayBdBackend, RawApfsBackend};
use std::fs::OpenOptions;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;

#[derive(Parser, Debug)]
#[command(name = "nai-vmm", about = "Hypervisor.framework child VMM for nai")]
struct Args {
    /// Path to JSON-serialized `LaunchConfig`.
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

    /// Optional Unix socket path of a node-level `nai-storaged` daemon for shared
    /// read-only OverlayBD layer caching across concurrent VMs (env: `NAI_STORAGED_SOCK`).
    #[arg(long, env = "NAI_STORAGED_SOCK")]
    storage_sock: Option<PathBuf>,

    /// Optional per-image lazy cache block size hint (bytes) forwarded to `nai-storaged`.
    #[arg(long)]
    storage_block_size: Option<u64>,

    /// Optional local path (or URL) to `startup-manifest.json` forwarded to `nai-storaged`.
    #[arg(long)]
    startup_manifest: Option<PathBuf>,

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

    /// Run strictly as an out-of-process zero-copy VideoToolbox screen recorder attached to an
    /// existing VM control socket (pair with `--record <output.mp4>`).
    #[arg(long)]
    recorder_for: Option<PathBuf>,

    /// Output `.mp4` / `.mov` path for screen recording (works both with `--recorder-for` and
    /// when launching a GUI VM directly).
    #[arg(long)]
    record: Option<PathBuf>,

    /// Maximum recording frame rate for `--record` / `--recorder-for` (`0` = uncapped VFR, default 30).
    #[arg(long, default_value_t = 30)]
    record_fps: u32,

    /// Video codec for `--record` / `--recorder-for` (`hevc` or `h264`, default `hevc`).
    #[arg(long, default_value = "hevc")]
    record_codec: String,

    /// Target average bitrate in bits/sec for `--record` / `--recorder-for` (`0` = auto).
    #[arg(long, default_value_t = 0)]
    record_bitrate: u32,

    /// Output video width in pixels (`0` = follow first guest frame).
    #[arg(long, default_value_t = 0)]
    record_width: u32,

    /// Output video height in pixels (`0` = follow first guest frame).
    #[arg(long, default_value_t = 0)]
    record_height: u32,

    /// Optional maximum recording duration in seconds for `--record` / `--recorder-for`.
    #[arg(long)]
    record_max_duration: Option<u64>,

    /// Emit single-moov faststart MP4 (`shouldOptimizeForNetworkUse=YES`, no fMP4 fragments).
    #[arg(long, default_value_t = false)]
    record_faststart: bool,

    /// Internal: write final `RecorderStats` JSON to this path when `--recorder-for` finishes.
    #[arg(long, hide = true)]
    record_stats_json: Option<PathBuf>,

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
    // Raise RLIMIT_NOFILE above macOS default (256) so virtio-fs mounts (e.g. Electron .app
    // bundles opening hundreds of resources) never starve overlaybd upper-layer flush/open.
    #[cfg(unix)]
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            let target: libc::rlim_t = 65536;
            let desired = if rl.rlim_max == libc::RLIM_INFINITY {
                target
            } else {
                target.min(rl.rlim_max)
            };
            if rl.rlim_cur < desired {
                rl.rlim_cur = desired;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
        }
    }
    tracing_subscriber::fmt()
        .with_ansi(
            std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
        )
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

    // Run standalone zero-copy Apple Silicon VideoToolbox hardware recorder (no Tokio needed).
    if let Some(ctrl_sock) = args.recorder_for {
        return run_standalone_recorder(
            &ctrl_sock,
            args.record.as_deref(),
            &args.record_codec,
            args.record_fps,
            args.record_bitrate,
            args.record_width,
            args.record_height,
            args.record_max_duration,
            args.record_faststart,
            args.record_stats_json.as_deref(),
        );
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

    let config_path = args.config.as_ref().context("--config is required")?;
    let config: LaunchConfig = serde_json::from_slice(&std::fs::read(config_path)?)?;
    match config.vm.machine.machine_type() {
        nai_protocol::MachineType::Vphone600apV1 => {
            anyhow::bail!("use nai-vmm-vphone for vphone guests")
        }
        nai_protocol::MachineType::NaiVirtArm64V1 => launch::<NaiVirt>(args, config).await,
        nai_protocol::MachineType::VmappleV1 => launch::<Vmapple>(args, config).await,
    }
}

async fn launch<M: Machine>(args: Args, mut config: LaunchConfig) -> Result<()> {
    config.validate_bindings().map_err(anyhow::Error::msg)?;
    let has_nic = !config.vm.network_interfaces.is_empty();
    let run_dir = args.run_dir.context("--run-dir is required")?;
    let snapshots_dir = args
        .snapshots_dir
        .unwrap_or_else(|| run_dir.join("snapshots"));
    std::fs::create_dir_all(&run_dir)?;

    let store = Arc::new(SnapshotStore::new(&snapshots_dir)?);

    // 1. Compose RAM (fresh or multi-layer COW via mach_vm_remap)
    let ram_bytes = config.vm.memory_mib * 1024 * 1024;
    let chain = config
        .disk_parent
        .as_deref()
        .map(|id| store.resolve_ancestor_chain(id))
        .transpose()?
        .unwrap_or_default();
    let parent_manifest = chain.last();
    anyhow::ensure!(
        !config.restore || parent_manifest.is_some(),
        "restore requires a snapshot"
    );
    if let Some(m) = parent_manifest {
        anyhow::ensure!(
            m.disk_artifact.backend == config.vm.storage.root.disk_backend
                && m.machine_type == M::KIND,
            "snapshot disk or machine mismatch"
        );
    }
    let (ram, restored_vmstate) = if let Some(snap_id) = config.restore_from() {
        anyhow::ensure!(
            chain.iter().all(|s| s.machine_type == M::KIND),
            "snapshot machine mismatch"
        );
        anyhow::ensure!(
            chain
                .iter()
                .all(|m| m.cpus == config.vm.cpus && m.memory_bytes == ram_bytes),
            "snapshot CPU or memory size differs from launch configuration"
        );
        anyhow::ensure!(
            chain
                .iter()
                .all(|m| m.network_interfaces == config.vm.network_interfaces),
            "snapshot NIC mismatch"
        );
        let ram = store.compose_memory(M::LAYOUT.ram_base, &chain)?;
        let vmstate_path = store.snapshot_dir(snap_id).join("vmstate.bin");
        (ram, Some(vmstate_path))
    } else {
        (
            CanonicalMemory::allocate(M::LAYOUT.ram_base, ram_bytes)?,
            None,
        )
    };

    // 1b. Reconcile Split-Mapping DAX window with parent snapshot metadata (transparent restore).
    if let Some(tip) = parent_manifest.filter(|_| config.restore) {
        anyhow::ensure!(
            tip.devices == config.vm.devices,
            "snapshot devices differ from launch devices"
        );
        match tip.dax {
            Some(ref snap_dax) => {
                if config.runtime.dax_mode == nai_protocol::DaxMode::Disabled {
                    anyhow::bail!(
                        "snapshot '{}' requires Split-Mapping DAX ({}) and cannot be restored with dax_mode=disabled",
                        tip.snapshot_id,
                        snap_dax.path.display()
                    );
                }
                let resolved = config
                    .runtime.dax_file
                    .clone()
                    .filter(|p| p.is_file())
                    .or_else(|| snap_dax.path.is_file().then(|| snap_dax.path.clone()))
                    .or_else(|| {
                        let data_root = snapshots_dir.parent().unwrap_or(&run_dir);
                        nai_protocol::resolve_cached_dax_file(
                            data_root,
                            snap_dax.dyld_uuid.as_deref(),
                            snap_dax.os_build.as_deref(),
                        )
                    })
                    .with_context(|| {
                        format!(
                            "snapshot '{}' requires Split-Mapping DAX backing file '{}' (dyld_uuid={:?}, os_build={:?}), which was not found on this host",
                            tip.snapshot_id,
                            snap_dax.path.display(),
                            snap_dax.dyld_uuid,
                            snap_dax.os_build
                        )
                    })?;
                let actual_size = (std::fs::metadata(&resolved)?.len() / nai_snapshot::PAGE_SIZE)
                    * nai_snapshot::PAGE_SIZE;
                anyhow::ensure!(
                    actual_size == snap_dax.size,
                    "Split-Mapping DAX file '{}' size mismatch for snapshot '{}': expected {} bytes, got {} bytes",
                    resolved.display(),
                    tip.snapshot_id,
                    snap_dax.size,
                    actual_size
                );
                tracing::info!(
                    snapshot_id = %tip.snapshot_id,
                    dax_file = %resolved.display(),
                    gpa = snap_dax.gpa,
                    size = snap_dax.size,
                    "auto-attached Split-Mapping DAX from snapshot manifest"
                );
                config.runtime.dax_file = Some(resolved);
            }
            None => {
                // Snapshot booted without Split-Mapping DAX; do not map an unused 5+ GiB DAX VMA.
                config.runtime.dax_mode = nai_protocol::DaxMode::Disabled;
                config.runtime.dax_file = None;
            }
        }
    }

    // 2. Open COW block backend (OverlayBD or RawAPFS)
    let root_disk: Arc<dyn BlockBackend> = match config.vm.storage.root.disk_backend {
        DiskBackendKind::OverlayBd => {
            let mut resolved_lowers: Vec<PathBuf> =
                if !config.vm.storage.root.overlaybd_lower_layers.is_empty() {
                    config.vm.storage.root.overlaybd_lower_layers.clone()
                } else if let Some(ref base) = args.root_disk {
                    vec![base.clone()]
                } else if !config.vm.storage.root.root_disk.as_os_str().is_empty()
                    && (config
                        .vm
                        .storage
                        .root
                        .root_disk
                        .to_str()
                        .is_some_and(is_remote_layer_uri)
                        || config.vm.storage.root.root_disk.exists())
                {
                    vec![config.vm.storage.root.root_disk.clone()]
                } else {
                    vec![]
                };
            let mut base_lowers = resolved_lowers.clone();
            if !chain.is_empty() {
                if resolved_lowers.is_empty() {
                    if let Some(root_m) = chain.first() {
                        for p in &root_m.disk_artifact.base_lower_layers {
                            let is_remote = p.to_str().is_some_and(is_remote_layer_uri);
                            anyhow::ensure!(
                                is_remote || p.exists(),
                                "missing base layer {}",
                                p.display()
                            );
                            if !resolved_lowers.contains(p) {
                                resolved_lowers.push(p.clone());
                            }
                        }
                        base_lowers = resolved_lowers.clone();
                    }
                }
                for m in &chain {
                    let delta = store.snapshot_dir(&m.snapshot_id).join("disk.obd");
                    anyhow::ensure!(
                        delta.is_file(),
                        "missing snapshot layer {}",
                        delta.display()
                    );
                    if !resolved_lowers.contains(&delta) {
                        resolved_lowers.push(delta);
                    }
                }
            }
            // Persist resolved base lower layers into config so snapshots taken from
            // this VM record their base image layers for future `nai-manager` forks.
            config.vm.storage.root.overlaybd_lower_layers = base_lowers;

            let remote_layers: Vec<String> = if resolved_lowers
                .iter()
                .any(|p| p.to_str().is_some_and(is_remote_layer_uri))
            {
                resolved_lowers
                    .iter()
                    .filter_map(|p| p.to_str().map(str::to_string))
                    .collect()
            } else {
                Vec::new()
            };

            if !remote_layers.is_empty() {
                let upper = run_dir.join("root-upper");
                let cache_dir = snapshots_dir
                    .parent()
                    .unwrap_or(&run_dir)
                    .join("remote-cache");
                let default_sock = snapshots_dir
                    .parent()
                    .unwrap_or(&run_dir)
                    .join("storaged.sock");
                let candidate_sock = args
                    .storage_sock
                    .clone()
                    .or_else(|| default_sock.exists().then_some(default_sock));
                let require_daemon = std::env::var("NAI_STORAGED_REQUIRED")
                    .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
                    .unwrap_or(false);

                let daemon_backend = match candidate_sock {
                    Some(ref sock) => {
                        tracing::info!(
                            socket = %sock.display(),
                            remote_layers = ?remote_layers,
                            "connecting remote OverlayBD root disk stack to node-level nai-storaged"
                        );
                        match OverlayBdBackend::open_remote_via_daemon_with_options(
                            sock,
                            &remote_layers,
                            Some(&upper),
                            false,
                            512,
                            None,
                            Some(&config.vm_id),
                            args.storage_block_size,
                            args.startup_manifest.as_deref().and_then(|p| p.to_str()),
                        ) {
                            Ok(backend) => Some(Arc::new(backend)),
                            Err(err) if require_daemon => {
                                return Err(err.context(format!(
                                    "NAI_STORAGED_REQUIRED=1 and nai-storaged at `{}` failed",
                                    sock.display()
                                )));
                            }
                            Err(err) => {
                                tracing::warn!(
                                    socket = %sock.display(),
                                    error = %err,
                                    "nai-storaged unavailable; falling back to in-process remote OverlayBD cache"
                                );
                                None
                            }
                        }
                    }
                    None if require_daemon => {
                        anyhow::bail!(
                            "NAI_STORAGED_REQUIRED=1 but no --storage-sock / NAI_STORAGED_SOCK was found"
                        );
                    }
                    None => None,
                };

                if let Some(backend) = daemon_backend {
                    backend
                } else {
                    tracing::info!(
                        remote_layers = ?remote_layers,
                        cache_dir = %cache_dir.display(),
                        "opening lazy remote OverlayBD root disk stack (oci/s3/http)"
                    );
                    Arc::new(OverlayBdBackend::open_remote(
                        &remote_layers,
                        &cache_dir,
                        Some(&upper),
                        false,
                        512,
                        None,
                    )?)
                }
            } else {
                let lowers = resolved_lowers;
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
        }
        DiskBackendKind::RawApfs => {
            let snap_disk = config
                .disk_parent
                .as_ref()
                .map(|sid| store.snapshot_dir(sid).join("disk.raw"));
            let src = snap_disk
                .or(args.root_disk)
                .or_else(|| Some(config.vm.storage.root.root_disk.clone()))
                .context("--root-disk required for raw-apfs")?;
            let dst = run_dir.join("root.raw");
            if !dst.exists() {
                Arc::new(RawApfsBackend::clone_from(&src, &dst)?)
            } else {
                Arc::new(RawApfsBackend::open(&dst, false)?)
            }
        }
    };

    // Optional cold-boot Startup Manifest recording (`nai image warm` / `nai image init`).
    // Starts at millisecond 0 so Ambrosia early Preboot / TrustCache reads are included too.
    let startup_recorder: Option<Arc<nai_storage::StartupTraceRecorder>> = if config
        .labels
        .get("nai.record_startup_manifest")
        .map(String::as_str)
        == Some("1")
    {
        let rec = Arc::new(nai_storage::StartupTraceRecorder::new(
            root_disk.capacity_bytes(),
        ));
        let layer_digests: Vec<String> = config
            .labels
            .get("nai.record_startup_manifest.layers")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        rec.start(Some(262_144), layer_digests);
        tracing::info!(
            vm_id = %config.vm_id,
            virtual_size = root_disk.capacity_bytes(),
            "Startup Manifest cold-boot block trace recording armed"
        );
        Some(rec)
    } else {
        None
    };
    let root_disk: Arc<dyn BlockBackend> = if let Some(ref rec) = startup_recorder {
        Arc::new(nai_storage::TracingBlockBackend::new(
            root_disk,
            Arc::clone(rec),
        ))
    } else {
        root_disk
    };

    let snap_aux = config.restore_from().and_then(|sid| {
        parent_manifest
            .as_ref()
            .and_then(|m| m.aux_file.as_ref())
            .map(|f| store.snapshot_dir(sid).join(f))
    });
    let aux_src = snap_aux
        .or(args.aux_disk)
        .or_else(|| config.vm.machine.aux_disk().cloned());
    if aux_src.is_some() && M::KIND != nai_protocol::MachineType::VmappleV1 {
        anyhow::bail!("auxiliary storage requires Vmapple");
    }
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
        match &mut config.vm.machine {
            MachineConfig::VmappleV1 { assets, .. } => assets.aux_disk = Some(aux_dst),
            _ => anyhow::bail!("aux disk requires Vmapple"),
        }
    }

    // 3. Load restored vmstate before spawning NAT/dial.sock or building VmMachine so
    //    (a) `SmoltcpEngine` starts from the persisted `nat_next_ephemeral_port` before any
    //        inbound `dial.sock` client can race in on port 40000 (`TIME_WAIT` collision), and
    //    (b) `ParavirtualizedGraphics` can restore PGDevice/PGIOSurfaceHostDevice atomically.
    let mut restored_blob = if let Some(ref vmstate_path) = restored_vmstate {
        Some(VmStateBlob::read_from_file(vmstate_path)?)
    } else {
        None
    };

    // 4. Start per-VM event-driven `smoltcp 0.14` userspace network engine + `vm-<id>.dial.sock`
    let dial_sock = if config.runtime.dial_sock.as_os_str().is_empty() {
        run_dir.join(format!("vm-{}.dial.sock", config.vm_id))
    } else {
        config.runtime.dial_sock.clone()
    };
    let (nat, _nat_task, _dial_sock_guard) = start_userspace_nat(
        &dial_sock,
        config.initial_network_snapshot(),
        // Consume the cursor before accepting dials. Restoring devices later
        // must not rewind the cursor after the reactor has allocated ports.
        restored_blob
            .as_mut()
            .and_then(|b| b.nat_next_ephemeral_port.take()),
        has_nic,
    )?;
    let port_forwards =
        nai_net::spawn_port_forwards(dial_sock.clone(), &config.runtime.ports).await?;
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

    // 5. Open serial log
    let serial_path = config
        .runtime
        .serial_log
        .clone()
        .unwrap_or_else(|| run_dir.join("serial.log"));
    let serial_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&serial_path)?;

    // 5b. Open extra data disks & resolve virtio-fs slots (preserving exact parent PCIe order on restore)
    let data_cache_dir = run_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&run_dir)
        .join("registryfs-cache");
    let data_default_sock = run_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&run_dir)
        .join("storaged.sock");
    let data_storaged_sock = args
        .storage_sock
        .clone()
        .or_else(|| data_default_sock.exists().then_some(data_default_sock));
    let attachments = attachments::build_machine_attachments(
        &config,
        &run_dir,
        &store,
        &chain,
        data_storaged_sock.as_deref(),
        &data_cache_dir,
    )?;

    // Build VmMachine
    let machine = Arc::new(VmMachine::<M>::build(
        config.clone(),
        ram,
        root_disk,
        aux_disk,
        nat.clone(),
        Some(Box::new(serial_file)),
        restored_blob.as_ref().map(|b| &b.devices),
        attachments,
    )?);

    // Wire `dial.sock` external activity (`exec`, `cp`, `proxy`, port-forwards) into proactive deflate.
    {
        let reclaim = Arc::clone(&machine.reclaim);
        nat.set_on_dial_activity(Arc::new(move || {
            reclaim.note_activity();
        }));
    }

    // Attach lock-free shared-memory PCM ring (`audio.shm`) for host A/V recording.
    let audio_shm_path = run_dir.join("audio.shm");
    if let Some(snd) = machine.snd_backend.as_ref().filter(|s| s.has_output()) {
        snd.attach_audio_shm(&audio_shm_path)
            .context("create playback ring")?;
    } else if audio_shm_path.exists() {
        // A reused runtime directory must not enable a stale recording track.
        std::fs::remove_file(&audio_shm_path).context("remove stale playback ring")?;
    }

    // Restored registers replace the reset PC before any guest instruction executes.
    let handover = if let Some(blob) = &restored_blob {
        machine.restore_regions(
            &store.snapshot_dir(
                config
                    .restore_from()
                    .map(String::as_str)
                    .context("missing parent")?,
            ),
        )?;
        machine.restore_devices_from_blob(blob)?;
        nai_machine::BootHandover {
            entry_pc: M::RESET_PC,
            x0: 0,
        }
    } else {
        M::boot(&machine).context("load boot payload")?
    };
    // Attach initial virtual USB UVC camera if configured (including on COW fork).
    if let (Some(ref xhci), Some(ref cam_spec_str)) = (&machine.xhci, &config.runtime.camera) {
        let spec = nai_devices::CameraSourceSpec::parse(cam_spec_str)
            .with_context(|| format!("parse config.camera '{cam_spec_str}'"))?;
        xhci.attach_camera(spec, config.runtime.camera_label.as_deref())
            .with_context(|| format!("attach initial camera '{cam_spec_str}'"))?;
    }

    // 6. Background event-driven RX pump delivering host->guest Ethernet frames into virtio-net
    let _rx_pump = if has_nic {
        let rx_machine = Arc::clone(&machine);
        let rx_nat = Arc::clone(&nat);
        Some(
            std::thread::Builder::new()
                .name("nai-net-rx-pump".to_string())
                .spawn(move || {
                    use nai_devices::NetFrameChannel;
                    while !rx_machine.shutdown_flag.load(Ordering::Relaxed) {
                        let delivered = rx_machine.pump_net_rx();
                        if delivered == 0 {
                            rx_nat.wait_for_guest(Duration::from_millis(50));
                        }
                    }
                })?,
        )
    } else {
        None
    };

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
                            .map(|x| x.is_any_streaming())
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

    // 6c. Background ActiveBalloonController closed-loop task (3 s tick; 0 agent wakeups when idle/unballooned)
    {
        let rec_machine = Arc::clone(&machine);
        let rec_dial_sock = dial_sock.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if rec_machine.shutdown_flag.load(Ordering::Relaxed) {
                    break;
                }
                if rec_machine.control.is_paused() {
                    continue;
                }
                if rec_machine.reclaim.active_mode() != nai_protocol::MemoryReclaimMode::Balloon {
                    continue;
                }
                let polled_agent = has_nic && rec_machine.reclaim.needs_agent_poll();
                let agent_stats = if polled_agent {
                    control_rpc::query_agent_mem_stats_quiet(&rec_dial_sock).await
                } else {
                    None
                };
                let blk_ops = rec_machine.root_blk_backend.io_ops();
                let net_frames = rec_machine
                    .net_backend
                    .as_ref()
                    .map_or(0, |net| net.io_frames());
                let gpu_frames = rec_machine
                    .display_stats()
                    .map(|s| s.guest_present_count)
                    .unwrap_or(0);
                rec_machine.reclaim.evaluate_tick(
                    polled_agent,
                    agent_stats.as_ref(),
                    blk_ops,
                    net_frames,
                    gpu_frames,
                );
            }
        });
    }

    // 7. Live Control Socket (`status`, `snapshot`, `shutdown`)
    let control_sock = if config.runtime.control_sock.as_os_str().is_empty() {
        run_dir.join(format!("vm-{}.ctrl.sock", config.vm_id))
    } else {
        config.runtime.control_sock.clone()
    };
    let _ = std::fs::remove_file(&control_sock);
    let ctrl_listener = UnixListener::bind(&control_sock)
        .with_context(|| format!("bind control_sock {}", control_sock.display()))?;
    let ctrl_machine = Arc::clone(&machine);
    let ctrl_store = Arc::clone(&store);
    let ctrl_run_dir = run_dir.clone();
    let recorder_supervisor = Arc::new(recorder_supervisor::RecorderSupervisor::new(
        control_sock.clone(),
        run_dir.clone(),
    ));
    let ctrl_recorder = Arc::clone(&recorder_supervisor);
    let ctrl_startup_recorder = startup_recorder.clone();
    let ctrl_nat = Arc::clone(&nat);
    tokio::spawn(async move {
        control_rpc::serve_control_sock(
            ctrl_listener,
            ctrl_machine,
            ctrl_store,
            ctrl_run_dir,
            ctrl_recorder,
            ctrl_startup_recorder,
            ctrl_nat,
        )
        .await;
    });

    // 6c. Background linear-FB presenter for DirectKernel GUI (zero overhead when idle or once
    //     guest `IOVirtIOGPU` takes over scanout via `RESOURCE_FLUSH`).
    let _display_pump = if matches!(
        machine.display,
        Some(nai_machine::DisplayBackend::DirectKernel(_))
    ) {
        let disp_machine = Arc::clone(&machine);
        Some(
            std::thread::Builder::new()
                .name("nai-display-fb-pump".to_string())
                .spawn(move || {
                    while !disp_machine.shutdown_flag.load(Ordering::Relaxed) {
                        if disp_machine.pump_display() {
                            std::thread::sleep(Duration::from_millis(33));
                        } else {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                })?,
        )
    } else {
        None
    };

    // Optional detached zero-copy Metal window (keeps `nai-vmm` strictly headless-capable).
    let mut viewer_child = if args.window && machine.display.is_some() {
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

    // Optional automatic background hardware screen recording (`--record <out.mp4>`).
    if let Some(record_out) = args.record.clone() {
        if machine.display.is_some() {
            let codec = nai_gpu::recorder::VideoCodec::parse(&args.record_codec)?;
            let max_fps = if args.record_fps == 0 {
                None
            } else {
                Some(args.record_fps)
            };
            let params = recorder_supervisor::StartRecordingParams {
                output: record_out,
                codec,
                max_fps,
                bitrate_bps: args.record_bitrate,
                width: args.record_width,
                height: args.record_height,
                max_duration_secs: args.record_max_duration,
                faststart: args.record_faststart,
            };
            let sup = Arc::clone(&recorder_supervisor);
            tokio::task::spawn_blocking(move || sup.start(params))
                .await?
                .context("start initial VM hardware screen recording")?;
        } else {
            tracing::warn!(
                output = %record_out.display(),
                "--record ignored: VM has no active ParavirtualizedGraphics display"
            );
        }
    }

    tracing::info!(
        vm_id = %config.vm_id,
        cpus = config.vm.cpus,
        ram_mib = config.vm.memory_mib,
        dial_sock = %dial_sock.display(),
        control_sock = %control_sock.display(),
        serial_log = %serial_path.display(),
        "nai-vmm entering live multi-vCPU HVF loop"
    );

    let run_machine = Arc::clone(&machine);
    let run_res = tokio::task::spawn_blocking(move || {
        run_machine.run_live_in(handover, restored_blob, Some(&run_dir), || {
            nai_protocol::wait_for_manager()?;
            Ok(())
        })
    })
    .await?;
    // Durably flush root and writable data disks (F_FULLFSYNC) before exit so offline layer
    // sealing after PSCI_SYSTEM_OFF sees 100% of guest unmount/journal writes.
    {
        let flush_machine = Arc::clone(&machine);
        let _ = tokio::task::spawn_blocking(move || {
            if !flush_machine.root_disk.is_read_only() {
                if let Err(e) = flush_machine.root_disk.flush() {
                    tracing::warn!(error = %e, "root disk flush on VMM exit failed");
                }
            }
            if let Some(ref aux) = flush_machine.aux_disk {
                if !aux.is_read_only() {
                    if let Err(e) = aux.flush() {
                        tracing::warn!(error = %e, "aux disk flush on VMM exit failed");
                    }
                }
            }
            for d in &flush_machine.data_disks {
                if !d.backend.is_read_only() {
                    if let Err(e) = d.backend.flush() {
                        tracing::warn!(disk_id = %d.spec.id, error = %e, "data disk flush on VMM exit failed");
                    }
                }
            }
        })
        .await;
    }
    // Flush any active detached hardware recorder gracefully before tearing down `control_sock`.
    {
        let sup = Arc::clone(&recorder_supervisor);
        match tokio::task::spawn_blocking(move || sup.stop(Duration::from_secs(5))).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "hardware recorder shutdown did not finish cleanly");
            }
            Err(e) => {
                tracing::warn!(error = %e, "hardware recorder shutdown join error");
            }
        }
    }
    {
        use nai_devices::NetFrameChannel;
        nat.notify_shutdown();
    }
    let _ = std::fs::remove_file(&control_sock);
    if let Some(ref mut child) = viewer_child {
        let _ = child.kill();
        let _ = child.wait();
    }
    run_res?;

    tracing::info!(vm_id = %config.vm_id, "nai-vmm exited cleanly");
    Ok(())
}

fn set_cloexec_on_inherited_fds() {
    let Ok(entries) = std::fs::read_dir("/dev/fd") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<libc::c_int>().ok())
        else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_standalone_recorder(
    ctrl_sock: &std::path::Path,
    output: Option<&std::path::Path>,
    codec_str: &str,
    fps: u32,
    bitrate_bps: u32,
    width: u32,
    height: u32,
    max_duration_secs: Option<u64>,
    faststart: bool,
    stats_json_path: Option<&std::path::Path>,
) -> Result<()> {
    let output_path = output.context("--record <output.mp4> is required with --recorder-for")?;
    if (width == 0) != (height == 0) {
        anyhow::bail!(
            "specify both --record-width and --record-height, or omit both to follow guest resolution"
        );
    }
    let codec = nai_gpu::recorder::VideoCodec::parse(codec_str)?;
    let cfg = nai_gpu::recorder::RecorderConfig {
        output_path: output_path.to_path_buf(),
        codec,
        width: if width == 0 { None } else { Some(width) },
        height: if height == 0 { None } else { Some(height) },
        max_fps: if fps == 0 { None } else { Some(fps) },
        bitrate_bps: if bitrate_bps == 0 {
            None
        } else {
            Some(bitrate_bps)
        },
        keyframe_interval_sec: 2,
        fragment_interval_sec: 2,
        faststart,
        realtime: true,
        enable_audio: true,
        audio_sample_rate: 48_000,
        audio_channels: 2,
        audio_bitrate_bps: 128_000,
    };
    let max_duration = max_duration_secs
        .filter(|&s| s > 0)
        .map(Duration::from_secs);

    tracing::info!(
        ctrl_sock = %ctrl_sock.display(),
        output = %output_path.display(),
        codec = codec.as_str(),
        max_fps = ?cfg.max_fps,
        bitrate_bps,
        width,
        height,
        "nai-vmm hardware screen recorder started"
    );

    let stats =
        nai_gpu::recorder::run_recorder_on_ctrl_sock(ctrl_sock, &cfg, None, max_duration, true)?;

    if let Some(stats_path) = stats_json_path {
        let tmp = stats_path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(&stats)?;
        std::fs::write(&tmp, body)?;
        let _ = std::fs::rename(&tmp, stats_path);
    }

    let file_bytes = std::fs::metadata(output_path).map(|m| m.len()).unwrap_or(0);
    tracing::info!(
        output = %output_path.display(),
        codec = %stats.codec,
        width = stats.width,
        height = stats.height,
        frames_submitted = stats.frames_submitted,
        frames_encoded = stats.frames_encoded,
        frames_dropped_backpressure = stats.frames_dropped_backpressure,
        frames_dropped_encoder = stats.frames_dropped_encoder,
        frames_dropped_writer = stats.frames_dropped_writer,
        duration_ms = stats.duration_ms,
        file_bytes,
        hardware_accelerated = stats.hardware_accelerated,
        "nai-vmm hardware screen recorder finished cleanly"
    );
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

/// RAII guard that removes a bound Unix socket path on normal shutdown or early startup failure
/// (e.g. `hv_vm_create` returning `HV_DENIED`) so stale dead sockets never linger.
struct SocketCleanupGuard(PathBuf);

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Compile the initial network policy snapshot, optionally bind `dial_sock` when the VM has a NIC,
/// and arm `SocketCleanupGuard` only after `nat.spawn()` succeeds so pre-bind errors never unlink
/// an existing listener's socket path.
fn start_userspace_nat(
    dial_sock: &Path,
    snapshot: VmNetworkRoutingSnapshot,
    restored_next_ephemeral_port: Option<u16>,
    has_nic: bool,
) -> Result<(
    Arc<VmUserspaceNat>,
    Option<tokio::task::JoinHandle<()>>,
    Option<SocketCleanupGuard>,
)> {
    let nat = VmUserspaceNat::with_snapshot(dial_sock, snapshot)?;
    if let Some(port) = restored_next_ephemeral_port {
        use nai_devices::NetFrameChannel;
        nat.restore_ephemeral_port(port);
    }
    let nat_task = has_nic.then(|| nat.spawn()).transpose()?;
    let dial_sock_guard = nat_task
        .as_ref()
        .map(|_| SocketCleanupGuard(dial_sock.to_path_buf()));
    Ok((nat, nat_task, dial_sock_guard))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};

    #[tokio::test]
    async fn nat_startup_skips_saved_ports_only_on_restore() {
        use nai_devices::NetFrameChannel;
        for (saved, expected) in [(None, 40000), (Some(40000), 40064), (Some(60000), 40063)] {
            let (nat, _, _) = start_userspace_nat(
                Path::new("unused.dial.sock"),
                VmNetworkRoutingSnapshot::default(),
                saved,
                false,
            )
            .unwrap();
            assert_eq!(nat.next_ephemeral_port(), Some(expected));
        }
    }

    #[tokio::test]
    async fn pre_bind_policy_failure_leaves_existing_listener_reachable() {
        let sock_path = std::env::temp_dir().join(format!(
            "nai-vmm-pre-bind-test-{}.dial.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);

        let existing_listener = StdUnixListener::bind(&sock_path).unwrap();
        existing_listener.set_nonblocking(true).unwrap();

        let mut invalid_snapshot = VmNetworkRoutingSnapshot::default();
        invalid_snapshot
            .always_denied_cidrs
            .push("not-a-valid-cidr".to_string());

        let err = start_userspace_nat(&sock_path, invalid_snapshot, None, true)
            .err()
            .expect("invalid CIDR must fail before bind");
        assert!(
            !err.to_string().is_empty(),
            "expected policy compilation error"
        );
        assert!(
            sock_path.exists(),
            "pre-bind failure must not unlink existing listener socket"
        );
        let _client = StdUnixStream::connect(&sock_path)
            .expect("existing listener must remain reachable after pre-bind failure");
        let _accepted = existing_listener
            .accept()
            .expect("existing listener must accept connection");

        drop(existing_listener);
        let _ = std::fs::remove_file(&sock_path);
    }

    #[tokio::test]
    async fn post_bind_startup_failure_removes_vmm_dial_socket() {
        let sock_path = std::env::temp_dir().join(format!(
            "nai-vmm-post-bind-test-{}.dial.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);

        let startup = || -> Result<()> {
            let (nat, _nat_task, _dial_sock_guard) =
                start_userspace_nat(&sock_path, VmNetworkRoutingSnapshot::default(), None, true)?;
            assert!(
                sock_path.exists(),
                "dial.sock must exist after successful nat.spawn()"
            );
            {
                use nai_devices::NetFrameChannel;
                nat.notify_shutdown();
            }
            anyhow::bail!("simulated hv_vm_create HV_DENIED failure");
        };

        let err = startup().unwrap_err();
        assert!(err.to_string().contains("HV_DENIED"));
        assert!(
            !sock_path.exists(),
            "stale dial.sock must be removed on post-bind startup failure"
        );
    }
}
