//! `nai-manager` `LaunchConfig` (`--config`) configuration loader,
//! automatic `aux.img` firmware bundle extractor, `config.plist` defaults reader,
//! and macOS `SUN_LEN`-safe (`<= 104` bytes) Unix Domain Socket binder.

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use nai_protocol::{
    Devices, LaunchConfig, MachineConfig, MachineType, NetworkInterface, PortMapping,
    ResolvedImage, SnapshotManifest,
};
use nai_snapshot::{SnapshotLeaseSet, SnapshotStore};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::UnixListener;

/// Maximum safe `sockaddr_un.sun_path` byte length on macOS (`SUN_LEN` is 104 including NUL).
pub const MACOS_SAFE_SUN_PATH_LEN: usize = 98;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "nai-vmm-vphone",
    about = "Apple Silicon iOS / iPadOS per-VM Hypervisor.framework child VMM for naiv"
)]
pub struct CliArgs {
    /// Path to JSON-serialized `nai_protocol::LaunchConfig` written by `nai-manager`.
    #[arg(long)]
    pub config: PathBuf,

    /// `SnapshotStore` root directory (defaults to `<run_dir>/snapshots` if omitted).
    #[arg(long)]
    pub snapshots_dir: Option<PathBuf>,

    /// Per-instance writable runtime directory (`vsock.sock`, `control.sock`, `dial.sock`, `nvram.bin`, `SEPStorage`, `obd_upper`).
    #[arg(long)]
    pub run_dir: PathBuf,

    /// Optional root disk layer or OCI URI passed by `nai-manager`.
    #[arg(long)]
    pub root_disk: Option<PathBuf>,

    /// Optional `aux.img` (`zstd` tar archive or unpacked directory) passed by `nai-manager`.
    #[arg(long)]
    pub aux_disk: Option<PathBuf>,

    /// Optional `nai-storaged` Unix socket for shared RO OverlayBD caching (`NAI_STORAGED_SOCK`).
    #[arg(
        long = "storage-sock",
        visible_alias = "storaged-sock",
        env = "NAI_STORAGED_SOCK"
    )]
    pub storage_sock: Option<PathBuf>,

    /// Optional cache block size for nai-storaged, in bytes.
    #[arg(long)]
    pub storage_block_size: Option<u32>,

    /// Optional `AENVMF01` startup manifest path passed to `nai-storaged` for deterministic prefetch.
    #[arg(long, env = "NAI_STARTUP_MANIFEST")]
    pub startup_manifest: Option<PathBuf>,

    /// Open an interactive host Metal display window attached to this VM.
    #[arg(long, default_value_t = false)]
    pub window: bool,
}

#[derive(Debug, Default, Clone)]
pub struct TemplateDefaults {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub ppi: Option<u32>,
    pub scale: Option<u32>,
    pub ecid: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ResolvedRuntimeConfig {
    pub vm_id: String,
    pub machine_type: MachineType,
    pub machine: MachineConfig,
    pub devices: Devices,
    pub network_interfaces: Vec<NetworkInterface>,
    pub image: Option<ResolvedImage>,
    pub labels: BTreeMap<String, String>,
    pub network: nai_protocol::VmNetworkRoutingSnapshot,
    pub reclaim: nai_protocol::MemoryReclaimConfig,
    pub template_dir: PathBuf,
    pub aux_source: Option<PathBuf>,
    pub run_dir: PathBuf,
    pub layers: Vec<String>,
    pub base_lower_layers: Vec<PathBuf>,
    pub disk_parent_id: Option<String>,
    pub restore_snapshot_id: Option<String>,
    pub restore_chain: Vec<SnapshotManifest>,
    pub obd_upper_dir: PathBuf,
    pub export_aux_on_exit: bool,
    pub vsock_sock_requested: PathBuf,
    pub control_sock_requested: PathBuf,
    pub dial_sock_requested: PathBuf,
    pub storaged_sock: Option<PathBuf>,
    pub storage_block_size: Option<u32>,
    pub startup_manifest: Option<PathBuf>,
    pub ports: Vec<PortMapping>,
    pub cpus: u32,
    pub memory_mb: u64,
    pub width: u32,
    pub height: u32,
    pub ppi: u32,
    pub scale: u32,
    pub mac_address: String,
    pub boot_args: Option<String>,
    pub ecid: u64,
    pub headless: bool,
}

pub fn parse_ecid_str(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn plist_u64(val: &plist::Value) -> Option<u64> {
    val.as_unsigned_integer()
        .or_else(|| val.as_signed_integer().and_then(|v| u64::try_from(v).ok()))
}

pub fn read_template_defaults(template_dir: &Path) -> TemplateDefaults {
    let mut out = TemplateDefaults::default();
    if let Ok(raw_ecid) = std::fs::read_to_string(template_dir.join("ecid")) {
        out.ecid = parse_ecid_str(&raw_ecid);
    }

    let plist_path = template_dir.join("config.plist");
    if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&plist_path) {
        let screen = dict
            .get("screenConfig")
            .and_then(plist::Value::as_dictionary);
        out.width = screen
            .and_then(|s| s.get("width"))
            .or_else(|| dict.get("screenWidth"))
            .and_then(plist_u64)
            .map(|x| x as u32);
        out.height = screen
            .and_then(|s| s.get("height"))
            .or_else(|| dict.get("screenHeight"))
            .and_then(plist_u64)
            .map(|x| x as u32);
        out.ppi = screen
            .and_then(|s| s.get("pixelsPerInch"))
            .or_else(|| dict.get("screenPPI"))
            .and_then(plist_u64)
            .map(|x| x as u32);
        out.scale = screen
            .and_then(|s| s.get("scale"))
            .or_else(|| dict.get("screenScale"))
            .and_then(plist_u64)
            .map(|x| x as u32);
        if out.ecid.is_none() {
            out.ecid = dict
                .get("ecid")
                .and_then(|v| plist_u64(v).or_else(|| v.as_string().and_then(parse_ecid_str)))
                .or_else(|| {
                    let data = dict.get("machineIdentifier")?.as_data()?;
                    let mid = plist::from_bytes::<plist::Dictionary>(data).ok()?;
                    mid.get("ECID").and_then(plist_u64)
                });
        }
    }
    out
}

fn unpack_aux_archive(archive_path: &Path, dst: &Path) -> Result<()> {
    let file = std::fs::File::open(archive_path)
        .with_context(|| format!("open aux archive {}", archive_path.display()))?;
    let mut reader = BufReader::new(file);
    let head = reader
        .fill_buf()
        .with_context(|| format!("peek aux archive {}", archive_path.display()))?;
    if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        let decoder = zstd::stream::read::Decoder::new(reader)
            .with_context(|| format!("init zstd decoder for {}", archive_path.display()))?;
        tar::Archive::new(decoder)
            .unpack(dst)
            .with_context(|| format!("unpack zstd aux archive {}", archive_path.display()))?;
    } else {
        tar::Archive::new(reader)
            .unpack(dst)
            .with_context(|| format!("unpack tar aux archive {}", archive_path.display()))?;
    }
    Ok(())
}

/// Unpacks an OCI `aux.img` (`tar` or `zstd`-compressed `tar` containing `hv-fw/`, `OpenSEP.bin`, etc.)
/// into a cached directory keyed by `(ino, size, mtime)` so concurrent VMs share the extracted assets safely.
pub fn ensure_unpacked_aux_bundle(
    aux_path: &Path,
    fallback_cache_parent: &Path,
) -> Result<PathBuf> {
    if aux_path.is_dir() {
        return Ok(aux_path.to_path_buf());
    }
    ensure!(
        aux_path.is_file(),
        "aux_disk path does not exist: {}",
        aux_path.display()
    );
    let canon = std::fs::canonicalize(aux_path).unwrap_or_else(|_| aux_path.to_path_buf());
    let meta =
        std::fs::metadata(&canon).with_context(|| format!("stat aux_disk {}", canon.display()))?;
    let cache_key = format!(
        ".nai-aux-{:x}-{:x}-{:x}-{:x}",
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime() as u64
    );
    let cache_base = fallback_cache_parent
        .parent()
        .unwrap_or(fallback_cache_parent)
        .join(".aux-cache");
    let target_dir = cache_base.join(&cache_key);
    let ready_marker = target_dir.join(".nai-unpacked.ok");
    if ready_marker.is_file() && target_dir.join("hv-fw").is_dir() {
        return Ok(target_dir);
    }

    std::fs::create_dir_all(&cache_base)?;
    let _ = std::fs::set_permissions(&cache_base, std::fs::Permissions::from_mode(0o700));
    let staging = cache_base.join(format!(
        ".{cache_key}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&staging)?;

    if let Err(e) = unpack_aux_archive(&canon, &staging) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    std::fs::write(staging.join(".nai-unpacked.ok"), b"ok\n")?;
    match std::fs::rename(&staging, &target_dir) {
        Ok(()) => Ok(target_dir),
        Err(_) if ready_marker.is_file() => {
            let _ = std::fs::remove_dir_all(&staging);
            Ok(target_dir)
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err(e).with_context(|| format!("publish unpacked aux dir {}", target_dir.display()))
        }
    }
}

fn append_regular_tree_no_symlinks<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    archive_rel: &Path,
    host_path: &Path,
) -> Result<()> {
    let meta = std::fs::symlink_metadata(host_path)
        .with_context(|| format!("stat {}", host_path.display()))?;
    let ft = meta.file_type();
    ensure!(
        !ft.is_symlink(),
        "refusing to archive symlink in aux bundle: {}",
        host_path.display()
    );
    if ft.is_dir() {
        builder
            .append_dir(archive_rel, host_path)
            .with_context(|| format!("append dir {}", host_path.display()))?;
        let mut entries: Vec<_> = std::fs::read_dir(host_path)
            .with_context(|| format!("read dir {}", host_path.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("iter dir {}", host_path.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for child in entries {
            let child_name = child.file_name();
            append_regular_tree_no_symlinks(
                builder,
                &archive_rel.join(&child_name),
                &child.path(),
            )?;
        }
    } else if ft.is_file() {
        let mut f = std::fs::File::open(host_path)
            .with_context(|| format!("open {}", host_path.display()))?;
        builder
            .append_file(archive_rel, &mut f)
            .with_context(|| format!("append file {}", host_path.display()))?;
    } else {
        bail!(
            "refusing to archive special file in aux bundle: {}",
            host_path.display()
        );
    }
    Ok(())
}

/// Atomically export an updated zstd-compressed tar `aux.raw` bundle into `run_dir/aux.raw`
/// (`aux.raw.tmp.*` -> `tar::Builder::into_inner()` -> `zstd::Encoder::finish()` -> `sync_all()`
/// -> `rename("aux.raw")`), substituting `run_dir/{nvram.bin,SEPStorage}` and rejecting symlinks
/// or special files anywhere in the exported tree.
pub fn export_updated_aux_bundle(template_dir: &Path, run_dir: &Path) -> Result<PathBuf> {
    let tpl_meta = std::fs::symlink_metadata(template_dir)
        .with_context(|| format!("stat template_dir {}", template_dir.display()))?;
    ensure!(
        tpl_meta.file_type().is_dir(),
        "template_dir is not a real directory: {}",
        template_dir.display()
    );
    let run_meta = std::fs::symlink_metadata(run_dir)
        .with_context(|| format!("stat run_dir {}", run_dir.display()))?;
    ensure!(
        run_meta.file_type().is_dir(),
        "run_dir is not a real directory: {}",
        run_dir.display()
    );

    let aux_out = run_dir.join("aux.raw");
    let aux_tmp = run_dir.join(format!(
        ".aux.raw.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_res = (|| -> Result<()> {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&aux_tmp)
            .with_context(|| format!("create {}", aux_tmp.display()))?;
        let zstd_enc = zstd::stream::write::Encoder::new(f, 3)
            .with_context(|| format!("init zstd encoder for {}", aux_tmp.display()))?;
        let mut builder = tar::Builder::new(zstd_enc);
        builder.follow_symlinks(false);

        let mut entries: Vec<_> = std::fs::read_dir(template_dir)
            .with_context(|| format!("read template_dir {}", template_dir.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("iter template_dir {}", template_dir.display()))?;
        entries.sort_by_key(|e| e.file_name());

        const MUTABLE_STATE_FILES: [&str; 2] = ["nvram.bin", "SEPStorage"];

        // 1. Archive static firmware files/directories from `template_dir`, skipping mutable state
        // files (`nvram.bin`, `SEPStorage`) which are handled separately below.
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.')
                || name_str == "aux.img"
                || name_str == "aux.raw"
                || name_str == "Disk.obd"
                || name_str.ends_with(".obd")
                || MUTABLE_STATE_FILES.contains(&name_str.as_ref())
            {
                continue;
            }
            let tpl_entry_path = entry.path();
            append_regular_tree_no_symlinks(&mut builder, Path::new(&name), &tpl_entry_path)?;
        }

        // 2. Archive mutable firmware state files (`nvram.bin`, `SEPStorage`), preferring newly
        // generated or updated copies in `run_dir` even when absent from `template_dir`.
        for state_name in MUTABLE_STATE_FILES {
            let run_candidate = run_dir.join(state_name);
            let tpl_candidate = template_dir.join(state_name);
            let chosen = match std::fs::symlink_metadata(&run_candidate) {
                Ok(m) => {
                    ensure!(
                        !m.file_type().is_symlink() && m.file_type().is_file(),
                        "invalid runtime firmware state file {}",
                        run_candidate.display()
                    );
                    Some(run_candidate)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::symlink_metadata(&tpl_candidate) {
                        Ok(m) => {
                            ensure!(
                                !m.file_type().is_symlink() && m.file_type().is_file(),
                                "invalid template firmware state file {}",
                                tpl_candidate.display()
                            );
                            Some(tpl_candidate)
                        }
                        Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e2) => {
                            return Err(e2)
                                .with_context(|| format!("stat {}", tpl_candidate.display()));
                        }
                    }
                }
                Err(e) => {
                    return Err(e).with_context(|| format!("stat {}", run_candidate.display()));
                }
            };
            if let Some(src_path) = chosen {
                append_regular_tree_no_symlinks(&mut builder, Path::new(state_name), &src_path)?;
            }
        }

        let zstd_enc = builder
            .into_inner()
            .context("finalize tar archive for aux.raw")?;
        let out_file = zstd_enc
            .finish()
            .context("finalize zstd stream for aux.raw")?;
        out_file
            .sync_all()
            .with_context(|| format!("fsync {}", aux_tmp.display()))?;
        std::fs::rename(&aux_tmp, &aux_out).with_context(|| {
            format!(
                "atomic rename {} -> {}",
                aux_tmp.display(),
                aux_out.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&aux_tmp);
    }
    write_res?;
    Ok(aux_out)
}

impl ResolvedRuntimeConfig {
    pub fn from_cli(args: CliArgs) -> Result<Self> {
        let (cfg, _store, _leases) = Self::resolve_with_store(args)?;
        Ok(cfg)
    }

    pub fn resolve_with_store(
        args: CliArgs,
    ) -> Result<(Self, Arc<SnapshotStore>, Option<SnapshotLeaseSet>)> {
        std::fs::create_dir_all(&args.run_dir)?;
        let snapshots_dir = args
            .snapshots_dir
            .clone()
            .unwrap_or_else(|| args.run_dir.join("snapshots"));
        let snapshot_store = Arc::new(SnapshotStore::new(&snapshots_dir)?);

        let raw_cfg = std::fs::read(&args.config)
            .with_context(|| format!("read --config {}", args.config.display()))?;
        let mut vm_cfg: LaunchConfig = serde_json::from_slice(&raw_cfg)
            .with_context(|| format!("parse LaunchConfig JSON {}", args.config.display()))?;

        let disk_parent_id = vm_cfg.disk_parent.clone().filter(|s| !s.trim().is_empty());
        // Always acquire our own shared ancestor-chain leases regardless of what open FDs
        // were inherited across `exec` (inherited manager leases only bridge the spawn window).
        let (disk_chain, held_leases) = if let Some(ref snap_id) = disk_parent_id {
            let (chain, leases) = snapshot_store.acquire_chain_leases(snap_id)?;
            (chain, Some(leases))
        } else {
            (Vec::new(), None)
        };
        let parent_manifest = disk_chain.last();

        let MachineConfig::Vphone600apV1 {
            aux_disk,
            template_dir,
            ecid,
            boot_args,
            screen_ppi,
            screen_scale,
        } = &mut vm_cfg.vm.machine
        else {
            bail!("expected vphone600ap-v1");
        };
        if let Some(aux) = args.aux_disk {
            ensure!(
                aux_disk.as_ref().is_none_or(|path| path == &aux),
                "--aux-disk conflicts with machine template"
            );
            *aux_disk = Some(aux);
        }
        if aux_disk.is_none() && template_dir.is_none() {
            for m in disk_chain.iter().rev() {
                if let Some(ref rel) = m.aux_file {
                    let cand = snapshot_store.snapshot_dir(&m.snapshot_id).join(rel);
                    if cand.exists() {
                        *aux_disk = Some(cand);
                        break;
                    }
                }
            }
        }
        let (boot_ecid, boot_args_cfg, boot_ppi, boot_scale) =
            (*ecid, boot_args.clone(), *screen_ppi, *screen_scale);
        let aux_source = aux_disk.clone();
        let template = template_dir.clone();
        vm_cfg.validate_bindings().map_err(anyhow::Error::msg)?;
        if let Some(m) = parent_manifest {
            ensure!(
                m.machine_type == MachineType::Vphone600apV1,
                "snapshot '{}' machine_type {:?} != vphone600ap-v1",
                m.snapshot_id,
                m.machine_type
            );
            if vm_cfg.restore {
                ensure!(
                    m.cpus == vm_cfg.vm.cpus
                        && m.memory_bytes == vm_cfg.vm.memory_mib * 1024 * 1024,
                    "snapshot CPU or memory size differs from launch configuration"
                );
                ensure!(
                    m.devices == vm_cfg.vm.devices,
                    "snapshot devices differ from launch configuration"
                );
                ensure!(
                    m.network_interfaces == vm_cfg.vm.network_interfaces,
                    "snapshot NIC differs from launch configuration"
                );
            }
        }

        let network = vm_cfg.initial_network_snapshot();
        let template_dir = match template {
            Some(path) => path,
            None => ensure_unpacked_aux_bundle(
                vm_cfg
                    .vm
                    .machine
                    .aux_disk()
                    .context("missing aux template")?,
                &args.run_dir,
            )?,
        };
        let tpl_defaults = read_template_defaults(&template_dir);

        let mut layers: Vec<String> = vm_cfg
            .vm
            .storage
            .root
            .overlaybd_lower_layers
            .iter()
            .map(|p| p.display().to_string())
            .collect();

        if layers.is_empty() {
            if let Some(root_m) = disk_chain.first() {
                for p in &root_m.disk_artifact.base_lower_layers {
                    layers.push(p.display().to_string());
                }
            }
        }
        if layers.is_empty() {
            let tpl_disk_obd = template_dir.join("Disk.obd");
            let base_obd = template_dir.join("base.obd");
            if vm_cfg.image.is_none() && tpl_disk_obd.is_file() {
                layers = parse_disk_obd_pointer(&tpl_disk_obd)?;
            } else if vm_cfg.image.is_none() && base_obd.is_file() {
                layers = vec![base_obd.display().to_string()];
            } else if let Some(ref rd) = args
                .root_disk
                .or_else(|| vm_cfg.image.as_ref().map(|i| i.root_path.clone()))
                .or_else(|| Some(vm_cfg.vm.storage.root.root_disk.clone()))
            {
                let s = rd.display().to_string();
                if s.contains("://") || rd.is_file() {
                    layers = vec![s];
                }
            }
        }
        let base_lower_layers: Vec<PathBuf> = layers.iter().map(PathBuf::from).collect();
        for m in &disk_chain {
            let delta = snapshot_store
                .snapshot_dir(&m.snapshot_id)
                .join(&m.disk_artifact.relative_path);
            ensure!(
                delta.is_file(),
                "missing snapshot disk layer {}",
                delta.display()
            );
            let s = delta.display().to_string();
            if !layers.contains(&s) {
                layers.push(s);
            }
        }

        let export_aux_on_exit = vm_cfg
            .labels
            .get("nai.export_aux_on_exit")
            .is_some_and(|v| v == "true");
        let obd_upper_dir = vm_cfg
            .vm
            .storage
            .root
            .overlaybd_upper_dir
            .clone()
            .unwrap_or_else(|| args.run_dir.join("obd_upper"));

        let vsock_sock_requested = vm_cfg
            .runtime
            .vsock_sock
            .clone()
            .unwrap_or_else(|| args.run_dir.join("vsock.sock"));
        let control_sock_requested = vm_cfg.runtime.control_sock.clone();
        let dial_sock_requested = vm_cfg.runtime.dial_sock.clone();

        let storaged_sock = args.storage_sock.filter(|p| !p.as_os_str().is_empty());
        let storage_block_size = args.storage_block_size.or_else(|| {
            vm_cfg
                .image
                .as_ref()
                .and_then(|i| i.storage_block_size)
                .and_then(|b| u32::try_from(b).ok())
        });
        if let Some(bs) = storage_block_size {
            ensure!(
                bs >= 512 && bs.is_power_of_two(),
                "invalid --storage-block-size {bs}: must be a power of two >= 512"
            );
        }
        let startup_manifest = args
            .startup_manifest
            .or_else(|| {
                vm_cfg
                    .image
                    .as_ref()
                    .and_then(|i| i.startup_manifest_path.clone())
                    .filter(|p| p.is_file())
            })
            .filter(|p| !p.as_os_str().is_empty());

        let cpus = vm_cfg.vm.cpus;
        let memory_mb = vm_cfg.vm.memory_mib;
        let display = vm_cfg.vm.devices.get(nai_protocol::Device::Display);
        let width = display
            .and_then(|d| d.width)
            .or(tpl_defaults.width)
            .unwrap_or(1398);
        let height = display
            .and_then(|d| d.height)
            .or(tpl_defaults.height)
            .unwrap_or(2034);
        let ppi = boot_ppi.or(tpl_defaults.ppi).unwrap_or(460);
        let scale = display
            .and_then(|d| d.scale)
            .or(boot_scale)
            .or(tpl_defaults.scale)
            .unwrap_or(3);
        ensure!(
            (1..=4).contains(&scale) && width > 0 && height > 0 && ppi > 0,
            "invalid vPhone display geometry"
        );
        let mac_address = vm_cfg.vm.network_interfaces[0]
            .mac()
            .map(|b| format!("{b:02x}"))
            .join(":");
        if let (Some(image), Some(template)) = (boot_ecid, tpl_defaults.ecid) {
            ensure!(
                image == template,
                "vPhone template ECID does not match image"
            );
        }
        let ecid = boot_ecid.or(tpl_defaults.ecid).unwrap_or(0);
        let restore_snapshot_id = vm_cfg.restore_from().cloned();
        let restore_chain = if restore_snapshot_id.is_some() {
            disk_chain
        } else {
            Vec::new()
        };

        Ok((
            Self {
                vm_id: vm_cfg.vm_id,
                machine_type: MachineType::Vphone600apV1,
                machine: vm_cfg.vm.machine,
                devices: vm_cfg.vm.devices,
                network_interfaces: vm_cfg.vm.network_interfaces,
                image: vm_cfg.image,
                labels: vm_cfg.labels,
                network,
                reclaim: vm_cfg.runtime.memory_reclaim,
                template_dir,
                aux_source,
                run_dir: args.run_dir,
                layers,
                base_lower_layers,
                disk_parent_id,
                restore_snapshot_id,
                restore_chain,
                obd_upper_dir,
                export_aux_on_exit,
                vsock_sock_requested,
                control_sock_requested,
                dial_sock_requested,
                storaged_sock,
                storage_block_size,
                startup_manifest,
                ports: vm_cfg.runtime.ports,
                cpus,
                memory_mb,
                width,
                height,
                ppi,
                scale,
                mac_address,
                boot_args: boot_args_cfg,
                ecid,
                headless: !args.window,
            },
            snapshot_store,
            held_leases,
        ))
    }
}

/// Initialize each writable file once. A failed clone must not publish a
/// partially copied file, and a restart must not replace guest writes.
pub fn initialize_private_state(template: &Path, run_dir: &Path) -> Result<()> {
    initialize_private_state_with_snapshot(template, None, run_dir)
}

/// Initialize each writable file once, preferring `snapshot_platform_dir` (`nvram.base` /
/// `sep_storage.base`) when seeding a snapshot fork.
pub fn initialize_private_state_with_snapshot(
    template: &Path,
    snapshot_platform_dir: Option<&Path>,
    run_dir: &Path,
) -> Result<()> {
    for (dest_name, snap_name) in [
        ("nvram.bin", "nvram.base"),
        ("SEPStorage", "sep_storage.base"),
    ] {
        let dest = run_dir.join(dest_name);
        if dest.try_exists()? {
            continue;
        }
        let snap_candidate = snapshot_platform_dir.map(|p| p.join(snap_name));
        let source = if let Some(ref s) = snap_candidate {
            if s.try_exists()? {
                s.clone()
            } else {
                template.join(dest_name)
            }
        } else {
            template.join(dest_name)
        };
        if !source.try_exists()? {
            continue;
        }
        let staged = run_dir.join(format!(".{dest_name}.{}", uuid::Uuid::new_v4()));
        let result = (|| -> Result<()> {
            nai_storage::apfs_clonefile(&source.canonicalize()?, &staged)?;
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
            std::fs::hard_link(&staged, &dest)?;
            Ok(())
        })();
        let _ = std::fs::remove_file(staged);
        result.with_context(|| format!("initialize {}", dest.display()))?;
    }
    Ok(())
}

pub fn parse_disk_obd_pointer(path: &Path) -> Result<Vec<String>> {
    let raw_ptr = std::fs::read_to_string(path)
        .with_context(|| format!("read Disk.obd pointer {}", path.display()))?;
    let trimmed = raw_ptr.trim();
    let sep: &[char] = if trimmed.contains([',', '\n']) || trimmed.contains("://") {
        &[',', '\n']
    } else {
        &[':']
    };
    Ok(trimmed
        .split(sep)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// Resolves a requested Unix Domain Socket path so it never exceeds macOS `sockaddr_un.sun_path` (`104` bytes).
pub fn prepare_sun_safe_path(
    requested: &Path,
    short_dir: &Path,
    short_name: &str,
) -> Result<PathBuf> {
    if let Some(parent) = requested.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(requested);
    if requested.as_os_str().len() < MACOS_SAFE_SUN_PATH_LEN {
        return Ok(requested.to_path_buf());
    }
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(short_dir)?;
    }
    let actual = short_dir.join(short_name);
    let _ = std::fs::remove_file(&actual);
    std::os::unix::fs::symlink(&actual, requested).with_context(|| {
        format!(
            "symlink long UDS path {} -> {}",
            requested.display(),
            actual.display()
        )
    })?;
    Ok(actual)
}

/// Binds a `tokio::net::UnixListener` safely (respecting macOS `SUN_LEN`, setting permissions
/// `mode`, and publishing any long-path symlink only AFTER the listener is bound and chmodded).
pub fn bind_unix_listener_safe(
    requested: &Path,
    short_dir: &Path,
    short_name: &str,
    mode: u32,
) -> Result<(UnixListener, PathBuf)> {
    if let Some(parent) = requested.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let actual = if requested.as_os_str().len() < MACOS_SAFE_SUN_PATH_LEN {
        let _ = std::fs::remove_file(requested);
        requested.to_path_buf()
    } else {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(short_dir)?;
        let p = short_dir.join(short_name);
        let _ = std::fs::remove_file(&p);
        p
    };
    let listener = UnixListener::bind(&actual)
        .with_context(|| format!("bind UnixListener {}", actual.display()))?;
    std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(mode))?;
    if actual != requested {
        let _ = std::fs::remove_file(requested);
        std::os::unix::fs::symlink(&actual, requested).with_context(|| {
            format!(
                "symlink long UDS path {} -> {}",
                requested.display(),
                actual.display()
            )
        })?;
    }
    Ok((listener, actual))
}
