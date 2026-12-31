//! Control-plane integration of `nai-build` into `nai-manager`:
//! - `POST /v1/build/contexts`: tar stream context upload (or local `X-Nai-Local-Context-Path`)
//! - `POST /v1/build`: SSE-streaming Stage-DAG builds with instant disconnect cancellation
//! - `DELETE /v1/builds/{id}`: explicit build cancellation
//! - `POST /v1/builder/prune`: lease-aware & image-reference-aware build cache pruning
//! - `ManagerBaseImageResolver` (local `images.json` + zero-pull lazy OCI fallback)
//! - `ManagerVmProvider` (Warm Builder Snapshot forks, cold hybrid boot, OverlayBD cache volumes)

use crate::state::ManagerState;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use nai_build::{
    AgentEndpoint, BaseImageResolver, BuildCache, BuildJob, BuildOrchestrator, LiveBindMount,
    LiveBuildVm, ResolvedBaseImage, SessionBindBacking, SessionBindMount, SessionDiskMount,
    SessionStartReq, Stage1VmExecutor, VmRuntimeProvider,
};
use nai_oci::{pull_oci_image, push_oci_image, PullArgs, PushArgs};
use nai_protocol::{
    BindMountSpec, BuildContextUploadResp, BuildEvent, BuildRequest, BuilderPruneRequest,
    DiskBackendKind, DiskMountMode, DiskMountSpec, LaunchConfig, MachineConfig, MountSpec,
    NetworkMode, NAI_AGENT_GUEST_PORT,
};
use nai_storage::BlockBackend;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Default APFS-formatted OverlayBD cache volume size (4 GiB; override with `NAI_BUILD_CACHE_VOLUME_MIB`).
const DEFAULT_CACHE_VOLUME_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Automatically flatten a cache volume's incremental delta chain once layer count exceeds this limit.
const DEFAULT_CACHE_VOLUME_COMPACT_THRESHOLD: usize = 16;

fn cache_volume_compact_threshold() -> usize {
    std::env::var("NAI_CACHE_VOLUME_COMPACT_THRESHOLD")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 2)
        .unwrap_or(DEFAULT_CACHE_VOLUME_COMPACT_THRESHOLD)
}

fn effective_cache_volume_bytes() -> u64 {
    std::env::var("NAI_BUILD_CACHE_VOLUME_MIB")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&mib| mib >= 128)
        .map(|mib| mib * 1024 * 1024)
        .unwrap_or(DEFAULT_CACHE_VOLUME_BYTES)
}

// =============================================================================
// BaseImageResolver backed by ManagerState + lazy nai-oci pull
// =============================================================================

pub(crate) struct ManagerBaseImageResolver {
    state: Arc<ManagerState>,
    pull_always: bool,
}

impl ManagerBaseImageResolver {
    pub(crate) fn new(state: Arc<ManagerState>, pull_always: bool) -> Self {
        Self { state, pull_always }
    }
}

#[async_trait]
impl BaseImageResolver for ManagerBaseImageResolver {
    async fn resolve_base_image(&self, reference: &str) -> Result<ResolvedBaseImage> {
        // 1. Check local images.json first unless `--pull` forces refresh.
        if !self.pull_always {
            let local = {
                let images = self.state.images.lock();
                images.get(reference).cloned().or_else(|| {
                    images
                        .values()
                        .find(|r| r.oci_reference.as_deref() == Some(reference))
                        .cloned()
                })
            };
            if let Some(rec) = local {
                return Ok(image_record_to_resolved_base(rec));
            }
        }

        // 2. If `reference` is a local `macos:*` base tag (no registry host/repo slash) that isn't
        // registered locally yet, fail fast with a copy-pasteable `naiv image init` hint instead of
        // attempting an invalid remote pull.
        if let Some(hint_cmd) = suggest_image_init_command(reference) {
            if !reference.contains('/') {
                anyhow::bail!(
                    "base image '{reference}' not found locally. Initialize it first with:\n  {hint_cmd}"
                );
            }
        }

        // 3. Fallback: lazy OCI manifest pull (zero rootfs blob download; rootfs stays External!).
        let pulled = pull_oci_image(
            &self.state.data_dir,
            PullArgs {
                reference: reference.to_string(),
                local_name: None,
                username: None,
                password: None,
                lazy: true,
            },
        )
        .await
        .with_context(|| match suggest_image_init_command(reference) {
            Some(cmd) => format!(
                "resolve FROM base image '{reference}' (not found locally or in registry; initialize with: `{cmd}`)"
            ),
            None => format!("resolve FROM base image '{reference}'"),
        })?;

        let _ = self.state.upsert_image(pulled.clone());
        Ok(image_record_to_resolved_base(pulled))
    }
}

/// Format an exact copy-pasteable `naiv image init` or `naiv build` command for uninitialized `macos:*` tags.
pub(crate) fn suggest_image_init_command(reference: &str) -> Option<String> {
    let tag_part = reference.strip_prefix("macos:")?;
    for (suffix, target) in [
        ("-headless", "headless"),
        ("-apfs-builder", "apfs-builder"),
        ("-gui-base", "gui-base"),
        ("-desktop-minimal", "desktop-minimal"),
        ("-gui", "desktop-minimal"),
    ] {
        if let Some(ver) = tag_part.strip_suffix(suffix) {
            return Some(format!(
                "naiv build -f images/macos/layered.Dockerfile --target {target} --build-arg BASE_IMAGE=macos:{ver}-base -t {reference} images/macos"
            ));
        }
    }
    if let Some(ver) = tag_part.strip_suffix("-base") {
        Some(format!("naiv image init macos:{ver}"))
    } else {
        Some(format!("naiv image init macos:{tag_part}"))
    }
}

fn image_record_to_resolved_base(rec: nai_protocol::ImageRecord) -> ResolvedBaseImage {
    let layer_refs = rec.effective_layer_refs();
    // Deterministic base digest for CacheKey root: prefer manifest oci_digest, else hash layer digests/paths.
    let base_digest = rec.oci_digest.clone().unwrap_or_else(|| {
        let mut hasher = Sha256::new();
        hasher.update(rec.name.as_bytes());
        for l in &layer_refs {
            hasher.update(b"\0");
            if let Some(d) = l.digest() {
                hasher.update(d.as_bytes());
            } else {
                hasher.update(l.storage_spec().as_bytes());
            }
        }
        format!("sha256:{}", hex::encode(hasher.finalize()))
    });

    let os_version = rec.lineage.os_version.clone().or_else(|| {
        rec.runtime_config
            .labels
            .get(nai_oci::NAI_ANNOTATION_OS_VERSION)
            .cloned()
    });

    ResolvedBaseImage {
        base_digest,
        image_kind: rec.kind,
        rootfs_fs: rec.rootfs_fs,
        machine_type: rec.machine_type,
        devices: rec.devices.clone(),
        os_version,
        lineage: rec.lineage,
        kernel_path: rec.kernel_path,
        virtual_size: rec.virtual_size,
        layer_refs,
        aux_path: rec.aux_path,
        aux_digest: rec.aux_digest,
        storage_block_size: rec.storage_block_size,
        storage_prefetch: rec.storage_prefetch,
        startup_manifest_path: rec.startup_manifest_path,
        startup_manifest_digest: rec.startup_manifest_digest,
        boot_args: rec.boot_args,
        ecid: rec.ecid,
        runtime_config: rec.runtime_config,
        recommend: rec.recommend,
        warm_snapshot_id: rec.warm_snapshot_id,
    }
}

// =============================================================================
// VmRuntimeProvider backed by ManagerState + nai-vmm + OverlayBD cache volumes
// =============================================================================

/// Returns `true` if `snap_id` (or any ancestor in its snapshot chain) carries a non-empty disk
/// artifact (`disk.obd`) that is NOT already included in `base_layers`. Forking a build VM from
/// such a snapshot and sealing its upper directly onto `base_layers` would drop the intermediate
/// APFS transaction delta and corrupt the built image.
fn snapshot_has_unchained_disk_delta(
    snapshots: &nai_snapshot::SnapshotStore,
    snap_id: &str,
    base_layers: &[nai_protocol::LayerRef],
) -> bool {
    let Ok(chain) = snapshots.resolve_ancestor_chain(snap_id) else {
        return true;
    };
    chain.iter().any(|m| {
        let disk_path = snapshots
            .snapshot_dir(&m.snapshot_id)
            .join(&m.disk_artifact.relative_path);
        let non_empty = disk_path.metadata().map(|md| md.len() > 0).unwrap_or(false);
        non_empty
            && !base_layers
                .iter()
                .any(|l| l.local_path().is_some_and(|p| p == disk_path.as_path()))
    })
}

pub(crate) struct ManagerVmProvider {
    state: Arc<ManagerState>,
    network_mode: NetworkMode,
    base_airgapped: bool,
    /// Track attached OverlayBD cache volume IDs per build VM so `commit_cache_volumes` saves deltas.
    attached_caches: parking_lot::Mutex<HashMap<String, Vec<(String, PathBuf)>>>,
}

type CacheDiskMounts = (
    Vec<MountSpec>,
    HashMap<String, String>,
    Vec<(String, PathBuf)>,
);

impl ManagerVmProvider {
    pub(crate) fn new(
        state: Arc<ManagerState>,
        network_mode: NetworkMode,
        base_airgapped: bool,
    ) -> Self {
        Self {
            state,
            network_mode,
            base_airgapped,
            attached_caches: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    fn compute_host_abi() -> String {
        nai_protocol::current_host_abi()
    }

    /// Ensure an APFS-formatted OverlayBD cache volume layer stack exists under
    /// `<data_dir>/cache-volumes/<safe_id>/` (`0000-base.zstd.obd`, `0001-delta.zstd.obd`, ...),
    /// returning the cache directory and ordered bottom-to-top layers.
    fn ensure_cache_volume_layers(&self, cache_id: &str) -> Result<(PathBuf, Vec<PathBuf>)> {
        let safe: String = cache_id
            .chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
                _ => '_',
            })
            .collect();
        let safe = if safe.is_empty() {
            "default".to_string()
        } else {
            safe
        };
        let vol_dir = self.state.data_dir.join("cache-volumes").join(&safe);
        std::fs::create_dir_all(&vol_dir)?;
        let base_layer = vol_dir.join("0000-base.zstd.obd");
        if !base_layer.is_file() {
            let vol_bytes = effective_cache_volume_bytes();
            let empty_src = tempfile::tempdir_in(&vol_dir)?;
            let tmp_base = vol_dir.join(format!(".base-{}.tmp.zstd.obd", uuid::Uuid::new_v4()));
            #[cfg(target_os = "macos")]
            {
                crate::state::package_dir_to_apfs_volume(
                    empty_src.path(),
                    &tmp_base,
                    "obd",
                    &format!("nai-cache-{safe}"),
                    Some(vol_bytes),
                )
                .with_context(|| format!("format APFS cache volume '{cache_id}'"))?;
            }
            #[cfg(not(target_os = "macos"))]
            {
                let backend = nai_storage::OverlayBdBackend::create_and_open(
                    empty_src.path(),
                    &[],
                    vol_bytes,
                    512,
                    "zstd",
                    None,
                )?;
                nai_storage::BlockBackend::flush(&backend)?;
                nai_storage::BlockBackend::export_snapshot_layer(&backend, &tmp_base)?;
            }
            if !base_layer.is_file() {
                std::fs::rename(&tmp_base, &base_layer)?;
            } else {
                let _ = std::fs::remove_file(&tmp_base);
            }
        }
        let mut layers: Vec<PathBuf> = std::fs::read_dir(&vol_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| !n.starts_with('.') && n.ends_with(".zstd.obd"))
            })
            .collect();
        layers.sort();
        if layers.is_empty() {
            bail!(
                "cache volume directory '{}' contains no layers",
                vol_dir.display()
            );
        }
        Ok((vol_dir, layers))
    }

    fn build_cache_disk_mounts(&self, cache_mount_ids: &[String]) -> Result<CacheDiskMounts> {
        let mut mounts: Vec<MountSpec> = Vec::new();
        let mut cache_mounts_map: HashMap<String, String> = HashMap::new();
        let mut cache_records: Vec<(String, PathBuf)> = Vec::new();
        for (idx, cache_id) in cache_mount_ids.iter().enumerate() {
            let (vol_dir, vol_layers) = self.ensure_cache_volume_layers(cache_id)?;
            let guest_mnt = format!("/Volumes/nai-cache-{idx}");
            let disk_id = format!("cache-{idx}");
            mounts.push(MountSpec::Disk(DiskMountSpec {
                id: disk_id,
                volume_name: None,
                source_path: vol_layers[0].clone(),
                guest_path: Some(PathBuf::from(&guest_mnt)),
                mode: DiskMountMode::Cow,
                backend: Some(DiskBackendKind::OverlayBd),
                fs_type: None,
                snapshot: false,
                overlaybd_lower_layers: vol_layers,
                copy_up: false,
                uid: None,
                gid: None,
                no_owners: false,
            }));
            cache_mounts_map.insert(cache_id.clone(), guest_mnt);
            cache_records.push((cache_id.clone(), vol_dir));
        }
        Ok((mounts, cache_mounts_map, cache_records))
    }

    /// Flatten a cache volume's incremental delta chain (`0000-base` + `0001-delta` + ...) back
    /// into a single `0000-base.zstd.obd` once layer count exceeds `threshold`, keeping layer depth
    /// bounded cleanly (matching BuildKit's unbounded cache mount ergonomics).
    async fn compact_cache_volume_if_needed(vol_dir: &Path, cache_id: &str, threshold: usize) {
        let mut layers: Vec<PathBuf> = match std::fs::read_dir(vol_dir) {
            Ok(rd) => rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| !n.starts_with('.') && n.ends_with(".zstd.obd"))
                })
                .collect(),
            Err(_) => return,
        };
        layers.sort();
        if layers.len() <= threshold {
            return;
        }
        let tmp_flat = vol_dir.join(format!(".compact-{}.tmp.zstd.obd", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&tmp_flat);
        let layers_for_task = layers.clone();
        let out_for_task = tmp_flat.clone();
        let res = tokio::task::spawn_blocking(move || {
            nai_storage::flatten_layers_to_layer(&layers_for_task, &out_for_task, "zstd")
        })
        .await;
        match res {
            Ok(Ok(_vsize)) => {
                let base_dst = vol_dir.join("0000-base.zstd.obd");
                if let Err(e) = std::fs::rename(&tmp_flat, &base_dst) {
                    tracing::warn!(
                        cache_id = %cache_id,
                        error = %e,
                        "failed to swap compacted cache volume base layer"
                    );
                    let _ = std::fs::remove_file(&tmp_flat);
                    return;
                }
                for old in &layers {
                    if old != &base_dst {
                        let _ = std::fs::remove_file(old);
                    }
                }
                tracing::info!(
                    cache_id = %cache_id,
                    compacted_layers = layers.len(),
                    "compacted OverlayBD cache volume delta chain back into single base layer"
                );
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    cache_id = %cache_id,
                    error = %e,
                    "cache volume compaction failed; retaining existing delta chain"
                );
                let _ = std::fs::remove_file(&tmp_flat);
            }
            Err(e) => {
                tracing::warn!(
                    cache_id = %cache_id,
                    error = %e,
                    "cache volume compaction task join failed"
                );
                let _ = std::fs::remove_file(&tmp_flat);
            }
        }
    }
}

/// Standard IEEE 802.3 CRC32 (matches GPT header & partition array checksums).
fn gpt_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Mixed-endian GPT Type GUID for `Apple_APFS_ISC` (`69646961-6700-11AA-AA11-00306543ECAC`).
const GPT_GUID_APPLE_APFS_ISC: [u8; 16] = [
    0x61, 0x69, 0x64, 0x69, 0x00, 0x67, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];
/// Mixed-endian GPT Type GUID for `Microsoft Basic Data` (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`).
const GPT_GUID_BASIC_DATA: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

/// If `lower_layers` contains a macOS GPT disk whose `p1` is tagged `Apple_APFS_ISC`, generate a
/// tiny (~1 KiB) read-only OverlayBD top delta at `dest_obd` that masks `p1`'s Type GUID to
/// `GPT_GUID_BASIC_DATA` (updating both primary & backup GPT CRC32s) so attaching this image as a
/// read-only `virtio-blk` disk NEVER collides with the Build VM's own `iSC` partition during boot!
fn maybe_create_isc_mask_delta(
    lower_layers: &[PathBuf],
    virtual_size: u64,
    dest_obd: &Path,
) -> Result<Option<PathBuf>> {
    if lower_layers.is_empty() || virtual_size < 1024 * 1024 {
        return Ok(None);
    }
    // Skip remote oci+http:// specs here (only local file layers are patched offline via OverlayBdBackend).
    if lower_layers
        .iter()
        .any(|p| p.to_string_lossy().starts_with("oci+"))
    {
        return Ok(None);
    }
    let tmp_upper = tempfile::tempdir().context("create temp upper for ISC GPT mask")?;
    let backend = nai_storage::OverlayBdBackend::create_and_open(
        tmp_upper.path(),
        lower_layers,
        virtual_size,
        512,
        "zstd",
        None,
    )?;

    // Read primary GPT header (LBA 1) + partition entry array (LBA 2..34 = 16 KiB).
    let mut primary = vec![0u8; 33 * 512];
    backend.read_at(512, &mut primary)?;
    if &primary[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let num_entries = u32::from_le_bytes(primary[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(primary[84..88].try_into().unwrap()) as usize;
    let header_size = u32::from_le_bytes(primary[12..16].try_into().unwrap()) as usize;
    let backup_lba = u64::from_le_bytes(primary[32..40].try_into().unwrap());
    let array_bytes = num_entries.saturating_mul(entry_size);
    if !(92..=512).contains(&header_size) || entry_size < 128 || array_bytes > 32 * 512 {
        return Ok(None);
    }
    if primary[512..528] != GPT_GUID_APPLE_APFS_ISC {
        return Ok(None);
    }

    // Patch p1 Type GUID in primary GPT and recompute array + header CRC32.
    primary[512..528].copy_from_slice(&GPT_GUID_BASIC_DATA);
    let entries_crc = gpt_crc32(&primary[512..512 + array_bytes]);
    primary[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    primary[16..20].fill(0);
    let hdr_crc = gpt_crc32(&primary[0..header_size]);
    primary[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    backend.write_at(512, &primary)?;

    // Also patch backup GPT header + partition array if within virtual_size.
    let backup_hdr_off = backup_lba.saturating_mul(512);
    if backup_hdr_off >= 33 * 512 && backup_hdr_off + 512 <= virtual_size {
        let mut bk_hdr = [0u8; 512];
        if backend.read_at(backup_hdr_off, &mut bk_hdr).is_ok() && &bk_hdr[0..8] == b"EFI PART" {
            let bk_arr_lba = u64::from_le_bytes(bk_hdr[72..80].try_into().unwrap());
            let bk_arr_off = bk_arr_lba.saturating_mul(512);
            if bk_arr_off + array_bytes as u64 <= virtual_size {
                let _ = backend.write_at(bk_arr_off, &primary[512..512 + array_bytes]);
                bk_hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
                bk_hdr[16..20].fill(0);
                let bk_crc = gpt_crc32(&bk_hdr[0..header_size]);
                bk_hdr[16..20].copy_from_slice(&bk_crc.to_le_bytes());
                let _ = backend.write_at(backup_hdr_off, &bk_hdr);
            }
        }
    }

    backend.flush()?;
    drop(backend);
    nai_storage::seal_upper_offline(tmp_upper.path(), dest_obd, "zstd")
        .context("seal ISC-mask OverlayBD delta layer")?;
    Ok(Some(dest_obd.to_path_buf()))
}

impl ManagerVmProvider {
    async fn build_bind_mount_specs(
        &self,
        bind_mounts: &[SessionBindMount],
        scratch_dir: &Path,
    ) -> Result<(Vec<MountSpec>, HashMap<String, LiveBindMount>)> {
        let mut specs = Vec::with_capacity(bind_mounts.len());
        let mut live_map = HashMap::with_capacity(bind_mounts.len());
        for bm in bind_mounts {
            match &bm.backing {
                SessionBindBacking::HostDir { path, readonly } => {
                    let guest_mp = format!("/tmp/.nai-bind-fs-{}", bm.id);
                    specs.push(MountSpec::Bind(BindMountSpec {
                        tag: bm.id.clone(),
                        volume_name: None,
                        host_path: path.clone(),
                        guest_path: PathBuf::from(&guest_mp),
                        read_only: *readonly,
                        uid: None,
                        gid: None,
                        cache: None,
                        xattr: Default::default(),
                        copy_up: false,
                    }));
                    live_map.insert(
                        bm.id.clone(),
                        LiveBindMount::VirtioFs {
                            guest_mount_path: guest_mp,
                        },
                    );
                }
                SessionBindBacking::ImageLayers {
                    layers,
                    virtual_size,
                    rootfs_fs,
                } => {
                    let mut lower_layers: Vec<PathBuf> = Vec::new();
                    for l in layers {
                        let spec = PathBuf::from(l.storage_spec());
                        if l.is_external() && lower_layers.last() == Some(&spec) {
                            continue;
                        }
                        lower_layers.push(spec);
                    }
                    if lower_layers.is_empty() {
                        bail!("bind mount '{}' resolved to zero image layers", bm.id);
                    }
                    if *rootfs_fs == nai_protocol::RootfsFsKind::Apfs {
                        let mask_obd = scratch_dir.join(format!("isc-mask-{}.zstd.obd", bm.id));
                        let mask_layers = lower_layers.clone();
                        let vsize = *virtual_size;
                        if let Ok(Ok(Some(masked))) = tokio::task::spawn_blocking(move || {
                            maybe_create_isc_mask_delta(&mask_layers, vsize, &mask_obd)
                        })
                        .await
                        {
                            lower_layers.push(masked);
                        }
                    }
                    let source_path = lower_layers[0].clone();
                    specs.push(MountSpec::Disk(DiskMountSpec {
                        id: bm.id.clone(),
                        volume_name: None,
                        source_path,
                        guest_path: None,
                        backend: Some(DiskBackendKind::OverlayBd),
                        mode: DiskMountMode::ReadOnly,
                        snapshot: false,
                        fs_type: None,
                        overlaybd_lower_layers: lower_layers,
                        copy_up: false,
                        uid: None,
                        gid: None,
                        no_owners: false,
                    }));
                    live_map.insert(
                        bm.id.clone(),
                        LiveBindMount::BlockDisk {
                            disk_id: bm.id.clone(),
                            rootfs_fs: *rootfs_fs,
                        },
                    );
                }
            }
        }
        Ok((specs, live_map))
    }

    fn build_raw_disk_mount_specs(
        disk_mounts: &[SessionDiskMount],
    ) -> (Vec<MountSpec>, HashMap<String, String>) {
        let mut specs = Vec::with_capacity(disk_mounts.len());
        let mut map = HashMap::with_capacity(disk_mounts.len());
        for dm in disk_mounts {
            specs.push(MountSpec::Disk(DiskMountSpec {
                id: dm.serial.clone(),
                volume_name: None,
                source_path: dm.host_raw_path.clone(),
                guest_path: None,
                backend: Some(DiskBackendKind::RawApfs),
                mode: if dm.readonly {
                    DiskMountMode::ReadOnly
                } else {
                    DiskMountMode::Direct
                },
                snapshot: false,
                fs_type: None,
                overlaybd_lower_layers: Vec::new(),
                copy_up: false,
                uid: None,
                gid: None,
                no_owners: false,
            }));
            map.insert(dm.id.clone(), dm.serial.clone());
        }
        (specs, map)
    }
}

#[async_trait]
impl VmRuntimeProvider for ManagerVmProvider {
    fn host_abi(&self) -> String {
        Self::compute_host_abi()
    }

    fn data_dir(&self) -> PathBuf {
        self.state.data_dir.clone()
    }

    async fn start_build_vm(&self, req: &SessionStartReq) -> Result<LiveBuildVm> {
        let vm_id = format!("build-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let run_dir = self.state.data_dir.join("run").join(&vm_id);
        std::fs::create_dir_all(&run_dir)?;
        let scratch_dir = run_dir.join("build-scratch");
        std::fs::create_dir_all(&scratch_dir)?;

        // Prepare any `RUN --mount=type=cache` APFS cache volumes, `RUN --mount=type=bind`
        // mounts, and `# syntax=ghcr.io/nai-vm/syntax:1` `RUN --mount=type=disk` raw block devices.
        let (mut mounts, cache_mounts_map, cache_records) =
            self.build_cache_disk_mounts(&req.cache_mount_ids)?;
        let (bind_specs, bind_mounts_map) = self
            .build_bind_mount_specs(&req.bind_mounts, &scratch_dir)
            .await?;
        mounts.extend(bind_specs);
        let (disk_specs, disk_mounts_map) = Self::build_raw_disk_mount_specs(&req.disk_mounts);
        mounts.extend(disk_specs);

        let (devices, cpus, memory_mib) = crate::state::resolve_image_hardware(
            req.machine_type,
            &req.devices,
            None,
            Some(req.cpus.max(1)),
            Some(req.memory_mib.max(512)),
            &[],
        )?;
        // 1. Prefer instant COW fork ONLY when the snapshot carries no un-chained `disk.obd`
        // delta outside `req.base_layers`. Ordinary image warm snapshots (`warm-*`) record
        // boot-time APFS writes into `snapshots/<id>/disk.obd` which is NOT part of
        // `req.base_layers`; forking from them and sealing the builder upper directly onto
        // `req.base_layers` omits that intermediate APFS xid delta and corrupts the output image.
        if let Some(ref snap_id) = req.warm_snapshot_id {
            if snapshot_has_unchained_disk_delta(&self.state.snapshots, snap_id, &req.base_layers) {
                tracing::info!(
                    vm_id = %vm_id,
                    snapshot_id = %snap_id,
                    "skipping warm snapshot fork for build VM: snapshot carries un-chained disk delta outside base_layers; using clean cold boot"
                );
            } else if self
                .state
                .warm_manifest(snap_id, true)
                .ok()
                .flatten()
                .is_some_and(|m| {
                    let source = self
                        .state
                        .images
                        .lock()
                        .values()
                        .find(|image| {
                            image.warm_snapshot_id.as_ref() == Some(snap_id)
                                && image.effective_layer_refs() == req.base_layers
                                && image.kernel_path == req.kernel_path
                                && image.aux_path == req.aux_path
                                && image.boot_args == req.boot_args
                                && image.ecid == req.ecid
                                && image.rootfs_fs == req.rootfs_fs
                                && image.virtual_size == req.virtual_size
                        })
                        .cloned();
                    source.is_some_and(|image| {
                        let Some(version) = crate::state::warm_version(&image) else {
                            return false;
                        };
                        let Ok(hardware) = crate::state::default_hardware(&image) else {
                            return false;
                        };
                        crate::state::validate_warm_snapshot(
                            &m,
                            &image,
                            &version,
                            &hardware,
                            &nai_protocol::current_host_abi(),
                            self.state.resolve_tools().map(|t| t.digest).as_deref(),
                        )
                        .is_ok()
                    }) && m.machine_type == req.machine_type
                        && m.devices == devices
                        && m.cpus == cpus
                        && m.memory_bytes == memory_mib.saturating_mul(1024 * 1024)
                        && m.kernel_digest == req.kernel_digest
                        && m.network_interfaces == nai_protocol::default_network_interfaces()
                })
            {
                let fork_res = self
                    .state
                    .dispatch_rpc(
                        "fork_vm",
                        json!({
                            "snapshot_id": snap_id,
                            "vm_id": vm_id,
                            "name": format!("builder-{}", req.stage_name),
                            "mounts": mounts,
                            "network_airgapped": self.base_airgapped,
                        }),
                    )
                    .await;
                if let Ok(val) = fork_res {
                    let rec: nai_protocol::VmRecord = serde_json::from_value(val)?;
                    if !cache_records.is_empty() {
                        self.attached_caches
                            .lock()
                            .insert(vm_id.clone(), cache_records);
                    }
                    return Ok(LiveBuildVm {
                        vm_id: rec.vm_id.clone(),
                        pid: rec.pid.unwrap_or(0),
                        control_sock: rec.control_sock,
                        agent_endpoint: AgentEndpoint::DialSocket {
                            dial_sock: rec.dial_sock,
                            guest_port: NAI_AGENT_GUEST_PORT,
                        },
                        upper_dir: run_dir.join("root-upper"),
                        aux_raw_path: Some(run_dir.join("aux.raw")),
                        scratch_dir,
                        virtiofs_slot: None,
                        forked_from_snapshot: true,
                        cache_mounts: cache_mounts_map,
                        bind_mounts: bind_mounts_map,
                        disk_mounts: disk_mounts_map,
                    });
                }
            }
        }

        // 2. Cold boot from `[base_layers...]` (Local or External via SplitDaemon / nai-storaged).
        let mut lower_layers: Vec<PathBuf> = Vec::new();
        for l in &req.base_layers {
            let spec = PathBuf::from(l.storage_spec());
            if l.is_external() && lower_layers.last() == Some(&spec) {
                continue;
            }
            lower_layers.push(spec);
        }
        if lower_layers.is_empty() {
            bail!("cannot start build VM with empty base_layers");
        }

        let root_disk = lower_layers[0].clone();
        // Reserve up to 4 empty `virtio-fs` slots on build VMs so Warm Snapshots captured at
        // build completion can immediately accept `-v host:guest` bind mounts on `naiv run` COW forks!
        let machine = match req.machine_type {
            nai_protocol::MachineType::NaiVirtArm64V1 => {
                let kernel_path = req.kernel_path.clone().ok_or_else(|| {
                    anyhow::anyhow!(
                        "DirectKernel build stage '{}' requires a kernel artifact in base image",
                        req.stage_name
                    )
                })?;
                MachineConfig::NaiVirtArm64V1 {
                    kernel_path,
                    dtb_path: None,
                    initrd_path: None,
                    boot_args: req.boot_args.clone(),
                    root_uuid: None,
                }
            }
            nai_protocol::MachineType::Vphone600apV1 => MachineConfig::Vphone600apV1 {
                aux_disk: req.aux_path.clone(),
                template_dir: None,
                ecid: req.ecid,
                boot_args: req.boot_args.clone(),
                screen_ppi: None,
                screen_scale: None,
            },
            nai_protocol::MachineType::VmappleV1 => MachineConfig::VmappleV1 {
                firmware_path: nai_protocol::default_firmware_path(),
                ecid: req.ecid,
                assets: nai_protocol::VmappleAssets {
                    aux_disk: req.aux_path.clone(),
                    kernel_override: req.kernel_path.clone(),
                    ..Default::default()
                },
                boot_args: req.boot_args.clone(),
            },
        };
        let is_vphone = req.machine_type == nai_protocol::MachineType::Vphone600apV1;
        let reserved_fs_slots = if is_vphone {
            0
        } else {
            let slot_budget =
                nai_protocol::max_mount_slots_for_devices(&devices, machine.aux_disk().is_some());
            slot_budget.saturating_sub(mounts.len()).min(4) as u8
        };
        let config = LaunchConfig {
            disk_parent: None,
            restore: false,
            image: None,
            vm_id: vm_id.clone(),
            name: format!("builder-{}", req.stage_name),

            image_id: None,
            labels: if is_vphone {
                BTreeMap::from([("nai.export_aux_on_exit".to_string(), "true".to_string())])
            } else {
                BTreeMap::new()
            },
            vm: nai_protocol::VmConfig {
                devices,
                cpus,
                memory_mib,
                machine,
                network_interfaces: nai_protocol::default_network_interfaces(),
                storage: nai_protocol::Storage::new(
                    nai_protocol::RootDrive {
                        disk_backend: DiskBackendKind::OverlayBd,
                        root_disk,
                        overlaybd_lower_layers: lower_layers,
                        overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                    },
                    mounts,
                ),
                reserved_fs_slots,
                kernel_digest: req.kernel_digest.clone(),
            },
            runtime: nai_protocol::RuntimeConfig {
                networks: Vec::new(),
                serial_log: Some(run_dir.join("serial.log")),
                vsock_sock: None,
                inherited_lease_fds: Vec::new(),
                camera: None,
                camera_label: None,
                network_mode: self.network_mode.clone(),
                network_policy: Default::default(),
                network_airgapped: self.base_airgapped,
                always_denied_cidrs: Vec::new(),
                ports: Vec::new(),
                dial_sock: PathBuf::new(),
                control_sock: PathBuf::new(),
                vcpu_scheduling: Default::default(),
                memory_reclaim: Default::default(),
                tools_dir: None,
                tools_digest: None,
                dax_mode: if is_vphone {
                    nai_protocol::DaxMode::Disabled
                } else {
                    nai_protocol::DaxMode::Auto
                },
                dax_file: None,
            },
        };

        let _ = self
            .state
            .dispatch_rpc("create_vm", json!({ "config": config }))
            .await?;
        let started_val = self
            .state
            .dispatch_rpc("start_vm", json!({ "vm_id": vm_id }))
            .await?;
        let rec: nai_protocol::VmRecord = serde_json::from_value(started_val)?;

        if !cache_records.is_empty() {
            self.attached_caches
                .lock()
                .insert(vm_id.clone(), cache_records);
        }

        Ok(LiveBuildVm {
            vm_id: rec.vm_id.clone(),
            pid: rec.pid.unwrap_or(0),
            control_sock: rec.control_sock,
            agent_endpoint: AgentEndpoint::DialSocket {
                dial_sock: rec.dial_sock,
                guest_port: NAI_AGENT_GUEST_PORT,
            },
            upper_dir: run_dir.join("root-upper"),
            aux_raw_path: Some(run_dir.join("aux.raw")),
            scratch_dir,
            virtiofs_slot: None,
            forked_from_snapshot: false,
            cache_mounts: cache_mounts_map,
            bind_mounts: bind_mounts_map,
            disk_mounts: disk_mounts_map,
        })
    }

    async fn sync_build_vm_mounts(&self, vm_id: &str) -> Result<()> {
        let resp = self
            .state
            .dispatch_rpc("sync_mounts", json!({ "vm_id": vm_id }))
            .await?;
        crate::mounts::verify_agent_mounts_response(&resp, "sync build VM mounts")?;
        Ok(())
    }

    async fn set_build_vm_airgapped(&self, vm_id: &str, airgapped: bool) -> Result<()> {
        if self.base_airgapped {
            // Whole build was already started with `--network none`; keep airgapped throughout.
            return Ok(());
        }
        let _ = self
            .state
            .proxy_vmm_rpc(
                vm_id,
                "network_update_policy",
                json!({
                    "airgapped": airgapped,
                    "terminate_existing": airgapped,
                }),
            )
            .await?;
        Ok(())
    }

    async fn register_builder_snapshot(
        &self,
        snap_id: &str,
        _snap_dir: &Path,
        _source_vm_id: &str,
    ) -> Result<()> {
        // SnapshotStore already reads manifests directly from `<data_dir>/snapshots/<snap_id>/manifest.json`.
        // Verify manifest is readable and emit event for observability.
        if let Ok(m) = self.state.snapshots.load_manifest(snap_id) {
            if let Ok(v) = serde_json::to_value(&m) {
                self.state
                    .events
                    .emit("snapshot.created", "snapshot", snap_id, v);
            }
        }
        Ok(())
    }

    async fn wait_vm_clean_exit(&self, vm_id: &str, _pid: u32, timeout: Duration) -> Result<bool> {
        Ok(self.state.wait_child_exit(vm_id, timeout).await)
    }

    async fn commit_cache_volumes(&self, vm_id: &str) -> Result<()> {
        let Some(entries) = self.attached_caches.lock().remove(vm_id) else {
            return Ok(());
        };
        let run_dir = self.state.data_dir.join("run").join(vm_id);
        let control_sock = run_dir.join(format!("vm-{vm_id}.ctrl.sock"));
        let vm_alive = self.state.is_child_alive(vm_id) && control_sock.exists();

        for (idx, (cache_id, vol_dir)) in entries.into_iter().enumerate() {
            let disk_id = format!("cache-{idx}");
            // Real data-disk upper path opened by `nai-vmm/src/attachments.rs` + `nai-storage/src/data_disk.rs`:
            // `<run_dir>/data-disks/<disk_id>/data-<disk_id>-upper`
            let disk_upper = run_dir
                .join("data-disks")
                .join(&disk_id)
                .join(format!("data-{disk_id}-upper"));

            // Determine next ordered sequence number (`0001-delta.zstd.obd`, `0002-delta.zstd.obd`, ...).
            let next_seq: u32 = std::fs::read_dir(&vol_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') || !name.ends_with(".zstd.obd") {
                        return None;
                    }
                    name.split('-').next()?.parse::<u32>().ok()
                })
                .max()
                .unwrap_or(0)
                + 1;

            let tmp_out = vol_dir.join(format!(".delta-{}.tmp.zstd.obd", uuid::Uuid::new_v4()));
            let _ = std::fs::remove_file(&tmp_out);

            let sealed_path = if vm_alive {
                let vmm = nai_build::VmmControlClient::new(control_sock.clone());
                match vmm.seal_disk_layer(&tmp_out, "zstd", Some(&disk_id)).await {
                    Ok(resp) if resp.sealed && !resp.empty => Some(tmp_out.clone()),
                    Ok(_) => None,
                    Err(e) => {
                        tracing::warn!(
                            vm_id = %vm_id,
                            cache_id = %cache_id,
                            error = %e,
                            "live seal_layer failed for cache volume"
                        );
                        None
                    }
                }
            } else if disk_upper.is_dir() {
                let upper_owned = disk_upper.clone();
                let out_owned = tmp_out.clone();
                match tokio::task::spawn_blocking(move || {
                    nai_storage::seal_upper_offline(&upper_owned, &out_owned, "zstd")
                })
                .await
                {
                    Ok(Ok(nai_storage::SealResult::Sealed { path, .. })) => Some(path),
                    Ok(Ok(nai_storage::SealResult::Empty)) => None,
                    Ok(Err(e)) => {
                        tracing::warn!(
                            vm_id = %vm_id,
                            cache_id = %cache_id,
                            error = %e,
                            "offline seal failed for cache volume"
                        );
                        None
                    }
                    Err(e) => {
                        tracing::warn!(
                            vm_id = %vm_id,
                            cache_id = %cache_id,
                            error = %e,
                            "offline seal task join failed for cache volume"
                        );
                        None
                    }
                }
            } else {
                None
            };

            if let Some(src_path) = sealed_path {
                let delta_dst = vol_dir.join(format!("{next_seq:04}-delta.zstd.obd"));
                if let Err(e) = std::fs::rename(&src_path, &delta_dst) {
                    tracing::warn!(
                        cache_id = %cache_id,
                        dst = %delta_dst.display(),
                        error = %e,
                        "failed to commit cache volume delta"
                    );
                    let _ = std::fs::remove_file(&src_path);
                } else {
                    Self::compact_cache_volume_if_needed(
                        &vol_dir,
                        &cache_id,
                        cache_volume_compact_threshold(),
                    )
                    .await;
                }
            } else {
                let _ = std::fs::remove_file(&tmp_out);
            }
        }
        Ok(())
    }

    async fn destroy_build_vm(&self, vm_id: &str, keep_vm: bool) -> Result<()> {
        self.attached_caches.lock().remove(vm_id);
        if keep_vm {
            tracing::info!(vm_id = %vm_id, "retaining failed build VM per --keep-failed-vm");
            return Ok(());
        }
        let _ = self
            .state
            .dispatch_rpc("delete_vm", json!({ "vm_id": vm_id, "force": true }))
            .await;
        Ok(())
    }
}

// =============================================================================
// HTTP Handlers (`POST /v1/build/contexts`, `POST /v1/build`, `DELETE /v1/builds/{id}`, `POST /v1/builder/prune`)
// =============================================================================

/// `POST /v1/build/contexts` — stream a tar build context into `<data_dir>/build-cache/contexts/<ctx-id>/`.
pub(crate) async fn build_context_upload(
    State(state): State<Arc<ManagerState>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match build_context_upload_inner(state, headers, body).await {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(nai_protocol::ApiError {
                code: "context_upload_failed".to_string(),
                message: format!("{e:#}"),
            }),
        )
            .into_response(),
    }
}

async fn build_context_upload_inner(
    state: Arc<ManagerState>,
    headers: HeaderMap,
    body: Body,
) -> Result<BuildContextUploadResp> {
    let ctx_id = format!("ctx-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    let contexts_root = state.data_dir.join("build-cache").join("contexts");
    std::fs::create_dir_all(&contexts_root)?;
    let ctx_dir = contexts_root.join(&ctx_id);
    std::fs::create_dir_all(&ctx_dir)?;

    // Optional fast-path header for local UDS clients (`X-Nai-Local-Context-Path`).
    if let Some(local_raw) = headers
        .get("x-nai-local-context-path")
        .and_then(|v| v.to_str().ok())
    {
        let src = PathBuf::from(local_raw.trim());
        if !src.is_dir() {
            let _ = std::fs::remove_dir_all(&ctx_dir);
            bail!("local context path '{}' is not a directory", src.display());
        }
        // Record pointer file so `POST /v1/build` uses the verified local path directly without copying!
        std::fs::write(ctx_dir.join(".nai-local-path"), src.display().to_string())?;
        let digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(src.display().to_string().as_bytes()))
        );
        return Ok(BuildContextUploadResp {
            context_id: ctx_id,
            size_bytes: 0,
            sha256: digest,
        });
    }

    // Stream tar body to a temp archive while computing SHA-256 & byte size, then extract cleanly.
    let tar_path = contexts_root.join(format!("{ctx_id}.tar"));
    let mut tar_file = tokio::fs::File::create(&tar_path).await?;
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.context("read build context upload chunk")?;
        use tokio::io::AsyncWriteExt as _;
        tar_file.write_all(&bytes).await?;
        hasher.update(&bytes);
        total_bytes += bytes.len() as u64;
    }
    use tokio::io::AsyncWriteExt as _;
    tar_file.flush().await?;
    drop(tar_file);

    let sha256 = format!("sha256:{}", hex::encode(hasher.finalize()));

    // Unpack tar archive safely into `ctx_dir` (BSD tar rejects `..` absolute escapes by default).
    let tar_path_clone = tar_path.clone();
    let ctx_dir_clone = ctx_dir.clone();
    let unpack = tokio::task::spawn_blocking(move || -> Result<()> {
        if total_bytes > 0 {
            let out = std::process::Command::new("/usr/bin/tar")
                .arg("-C")
                .arg(&ctx_dir_clone)
                .arg("-xf")
                .arg(&tar_path_clone)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .context("spawn /usr/bin/tar to extract uploaded build context")?;
            if !out.status.success() {
                bail!(
                    "extract build context tar failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        let _ = std::fs::remove_file(&tar_path_clone);
        Ok(())
    })
    .await?;

    if let Err(e) = unpack {
        let _ = std::fs::remove_file(&tar_path);
        let _ = std::fs::remove_dir_all(&ctx_dir);
        return Err(e);
    }

    Ok(BuildContextUploadResp {
        context_id: ctx_id,
        size_bytes: total_bytes,
        sha256,
    })
}

/// Drop guard that cancels an in-flight build automatically when the SSE response stream is dropped
/// (e.g., user presses `Ctrl-C` in `naiv build`).
struct CancelOnDropStream {
    rx: mpsc::UnboundedReceiver<BuildEvent>,
    cancel: CancellationToken,
    completed: bool,
}

impl Drop for CancelOnDropStream {
    fn drop(&mut self) {
        if !self.completed {
            self.cancel.cancel();
        }
    }
}

impl futures_util::Stream for CancelOnDropStream {
    type Item = std::result::Result<Event, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(ev)) => {
                if matches!(ev, BuildEvent::Done { .. } | BuildEvent::Error { .. }) {
                    self.completed = true;
                }
                let event_name = match &ev {
                    BuildEvent::Started { .. } => "started",
                    BuildEvent::StepStart { .. } => "step_start",
                    BuildEvent::StepCached { .. } => "step_cached",
                    BuildEvent::StepLog { .. } => "step_log",
                    BuildEvent::StepSeal { .. } => "step_seal",
                    BuildEvent::StepProgress { .. } => "step_progress",
                    BuildEvent::StepDone { .. } => "step_done",
                    BuildEvent::Warning { .. } => "warning",
                    BuildEvent::Done { .. } => "done",
                    BuildEvent::Error { .. } => "error",
                };
                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                let sse_ev = Event::default().event(event_name).data(data);
                std::task::Poll::Ready(Some(Ok(sse_ev)))
            }
            std::task::Poll::Ready(None) => {
                self.completed = true;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// `POST /v1/build` — execute a `BuildRequest` and stream real-time `BuildEvent` SSE frames.
pub(crate) async fn build_start(
    State(state): State<Arc<ManagerState>>,
    Json(req): Json<BuildRequest>,
) -> Response {
    // Resolve context directory from `context_id` or local `context_path`.
    let (context_dir, cleanup_ctx_dir): (Option<PathBuf>, Option<PathBuf>) =
        if let Some(ref cid) = req.context_id {
            if !cid
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(nai_protocol::ApiError {
                        code: "invalid_context_id".to_string(),
                        message: format!("invalid context_id '{cid}'"),
                    }),
                )
                    .into_response();
            }
            let dir = state
                .data_dir
                .join("build-cache")
                .join("contexts")
                .join(cid);
            if !dir.is_dir() {
                return (
                    StatusCode::NOT_FOUND,
                    Json(nai_protocol::ApiError {
                        code: "context_not_found".to_string(),
                        message: format!("build context '{cid}' not found"),
                    }),
                )
                    .into_response();
            }
            let ptr = dir.join(".nai-local-path");
            if ptr.is_file() {
                match std::fs::read_to_string(&ptr) {
                    Ok(p) => (Some(PathBuf::from(p.trim())), Some(dir)),
                    Err(_) => (Some(dir.clone()), Some(dir)),
                }
            } else {
                (Some(dir.clone()), Some(dir))
            }
        } else if let Some(ref cp) = req.context_path {
            let p = PathBuf::from(cp);
            if !p.is_dir() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(nai_protocol::ApiError {
                        code: "invalid_context_path".to_string(),
                        message: format!("context_path '{}' is not a directory", p.display()),
                    }),
                )
                    .into_response();
            }
            (Some(p), None)
        } else {
            (None, None)
        };

    let build_id = format!("bld-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let cancel = CancellationToken::new();
    state
        .active_builds
        .lock()
        .insert(build_id.clone(), cancel.clone());

    let (tx, rx) = mpsc::unbounded_channel::<BuildEvent>();
    let observer = Arc::new(DeferDoneObserver::new(tx.clone()));

    let state_bg = Arc::clone(&state);
    let build_id_bg = build_id.clone();
    let cancel_bg = cancel.clone();
    let should_push = req.push;
    let push_username = req.push_username.clone();
    let push_password = req.push_password.clone();
    let network_mode = NetworkMode::DynamicProxy;
    let base_airgapped = if let Some(raw_net) = req.network_mode.as_deref() {
        raw_net.trim().eq_ignore_ascii_case("none")
    } else {
        let df_src = req.dockerfile_inline.clone().or_else(|| {
            let ctx = context_dir.as_deref()?;
            let df_path = match req.dockerfile.as_deref() {
                Some(rel) => ctx.join(rel),
                None => nai_build::resolve_default_dockerfile(ctx),
            };
            std::fs::read_to_string(df_path).ok()
        });
        df_src
            .as_deref()
            .and_then(|s| nai_build::parse_nai_directives(s).ok())
            .is_some_and(|d| d.build_network == Some(nai_build::BuildNetworkMode::None))
    };

    tokio::spawn(async move {
        let resolver = Arc::new(ManagerBaseImageResolver::new(
            Arc::clone(&state_bg),
            req.pull,
        ));
        let provider = Arc::new(ManagerVmProvider::new(
            Arc::clone(&state_bg),
            network_mode,
            base_airgapped,
        ));
        let executor = Arc::new(Stage1VmExecutor::new(provider));
        let orchestrator = BuildOrchestrator::new(resolver, executor);

        let res = orchestrator
            .execute(
                BuildJob {
                    build_id: build_id_bg.clone(),
                    node_id: "local".to_string(),
                    data_dir: state_bg.data_dir.clone(),
                    request: req,
                    context_dir,
                    secret_values: BTreeMap::new(),
                },
                Arc::clone(&observer) as Arc<dyn nai_build::BuildObserver>,
                cancel_bg,
            )
            .await;

        match res {
            Ok(outcome) => {
                let should_warm = outcome.save_warm_snapshot;
                let mut registered = Vec::with_capacity(outcome.tagged_images.len());
                for rec in outcome.tagged_images {
                    if let Err(e) = state_bg.upsert_image(rec.clone()) {
                        tracing::error!(build_id = %build_id_bg, error = %e, "failed to register built image");
                    }
                    registered.push(rec);
                }

                let mut summary = observer.take_done();
                let mut post_step_failed = false;

                // When `--snapshot` (`save_warm_snapshot: true`) is explicitly requested, capture
                // a single clean standalone root warm snapshot on the registered output image via
                // `warm_image` instead of reusing dirty post-build builder VM memory.
                if should_warm && !registered.is_empty() && registered[0].warm_snapshot_id.is_none()
                {
                    let target_name = registered[0].name.clone();
                    let _ = tx.send(BuildEvent::StepProgress {
                        step_index: summary.as_ref().map(|s| s.steps_executed).unwrap_or(0),
                        phase: "snapshot".to_string(),
                        message: format!("Capturing warm snapshot for {target_name}"),
                        bytes_done: None,
                        bytes_total: None,
                        done: false,
                    });
                    let _ = tx.send(BuildEvent::StepLog {
                        step_index: summary.as_ref().map(|s| s.steps_executed).unwrap_or(0),
                        stream: "stdout".to_string(),
                        data: format!(
                            "Capturing clean standalone warm snapshot for {target_name}...\n"
                        ),
                    });
                    match state_bg
                        .warm_image(&target_name, json!({ "force": true }))
                        .await
                    {
                        Ok(warm_val) => {
                            if let Some(sid) = warm_val
                                .get("warm_snapshot_id")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                            {
                                if let Some(ref mut s) = summary {
                                    s.warm_snapshot_id = Some(sid.clone());
                                }
                                let _ = tx.send(BuildEvent::StepLog {
                                    step_index: summary
                                        .as_ref()
                                        .map(|s| s.steps_executed)
                                        .unwrap_or(0),
                                    stream: "stdout".to_string(),
                                    data: format!("Warm snapshot ready: {sid}\n"),
                                });
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(BuildEvent::Error {
                                message: format!(
                                    "warm snapshot for built image '{target_name}' failed: {e:#}"
                                ),
                                step_index: None,
                                exit_code: None,
                                kept_vm_id: None,
                            });
                            post_step_failed = true;
                        }
                    }
                }

                if !post_step_failed && should_push {
                    if registered.is_empty() {
                        let _ = tx.send(BuildEvent::Error {
                            message:
                                "--push requires at least one `-t <registry/repo:tag>` output tag"
                                    .to_string(),
                            step_index: None,
                            exit_code: None,
                            kept_vm_id: None,
                        });
                        post_step_failed = true;
                    } else {
                        for rec in &registered {
                            let _ = tx.send(BuildEvent::StepProgress {
                                step_index: summary.as_ref().map(|s| s.steps_executed).unwrap_or(0),
                                phase: "push".to_string(),
                                message: format!("Pushing {} to OCI registry", rec.name),
                                bytes_done: None,
                                bytes_total: None,
                                done: false,
                            });
                            let _ = tx.send(BuildEvent::StepLog {
                                step_index: summary.as_ref().map(|s| s.steps_executed).unwrap_or(0),
                                stream: "stdout".to_string(),
                                data: format!(
                                    "Pushing {} from builder node to OCI registry...\n",
                                    rec.name
                                ),
                            });
                            match push_built_image_record(
                                &state_bg.data_dir,
                                rec,
                                push_username.clone(),
                                push_password.clone(),
                            )
                            .await
                            {
                                Ok(digest) => {
                                    let _ = tx.send(BuildEvent::StepLog {
                                        step_index: summary
                                            .as_ref()
                                            .map(|s| s.steps_executed)
                                            .unwrap_or(0),
                                        stream: "stdout".to_string(),
                                        data: format!("Pushed {} ({digest})\n", rec.name),
                                    });
                                    if !digest.is_empty() {
                                        if let Some(ref mut s) = summary {
                                            s.manifest_digest = Some(digest);
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.send(BuildEvent::Error {
                                        message: format!("push built image '{}': {e:#}", rec.name),
                                        step_index: None,
                                        exit_code: None,
                                        kept_vm_id: None,
                                    });
                                    post_step_failed = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                if !post_step_failed {
                    if let Some(done_summary) = summary {
                        let _ = tx.send(BuildEvent::Done {
                            summary: done_summary,
                        });
                    }
                }
            }
            Err(e) => {
                // Ensure an Error event was emitted if orchestrator errored early (e.g., parse error).
                let _ = tx.send(BuildEvent::Error {
                    message: format!("{e:#}"),
                    step_index: None,
                    exit_code: None,
                    kept_vm_id: None,
                });
            }
        }

        state_bg.active_builds.lock().remove(&build_id_bg);
        if let Some(dir) = cleanup_ctx_dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
        // Trigger lightweight adaptive post-build auto-LRU GC asynchronously (high 90% -> low 70%
        // watermark, plus low free-space guard) without delaying build completion.
        let gc_state = Arc::clone(&state_bg);
        tokio::spawn(async move {
            run_post_build_auto_lru(&gc_state).await;
        });
    });

    let stream = CancelOnDropStream {
        rx,
        cancel,
        completed: false,
    };

    let mut resp = Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(10))
                .text("keepalive"),
        )
        .into_response();
    if let Ok(hv) = axum::http::HeaderValue::from_str(&build_id) {
        resp.headers_mut()
            .insert(axum::http::HeaderName::from_static("x-nai-build-id"), hv);
    }
    resp
}

/// Observer wrapper that forwards all live build events immediately while holding `BuildEvent::Done`
/// until `build_start` finishes registering `tagged_images` and optional server-side `--push`.
struct DeferDoneObserver {
    tx: mpsc::UnboundedSender<BuildEvent>,
    deferred_done: parking_lot::Mutex<Option<nai_protocol::api::BuildSummary>>,
}

impl DeferDoneObserver {
    fn new(tx: mpsc::UnboundedSender<BuildEvent>) -> Self {
        Self {
            tx,
            deferred_done: parking_lot::Mutex::new(None),
        }
    }

    fn take_done(&self) -> Option<nai_protocol::api::BuildSummary> {
        self.deferred_done.lock().take()
    }
}

impl nai_build::BuildObserver for DeferDoneObserver {
    fn on_event(&self, event: BuildEvent) {
        match event {
            BuildEvent::Done { summary } => {
                *self.deferred_done.lock() = Some(summary);
            }
            other => {
                let _ = self.tx.send(other);
            }
        }
    }
}

async fn push_built_image_record(
    data_dir: &Path,
    rec: &nai_protocol::ImageRecord,
    username: Option<String>,
    password: Option<String>,
) -> Result<String> {
    let push_ref = rec
        .oci_reference
        .clone()
        .or_else(|| rec.name.contains('/').then(|| rec.name.clone()))
        .with_context(|| {
            format!(
                "cannot --push built image '{}': tag must include a registry repository (e.g. `registry.example.com/nai/app:v1`)",
                rec.name
            )
        })?;
    let layers: Vec<PathBuf> = if rec.layers.is_empty() {
        vec![rec.root_path.clone()]
    } else {
        rec.layers.clone()
    };
    let runtime_config = (!rec.runtime_config.is_empty()).then(|| rec.runtime_config.clone());
    let resp = push_oci_image(
        data_dir,
        PushArgs {
            reference: push_ref,
            extra_tags: Vec::new(),
            layers,
            layer_refs: rec.effective_layer_refs(),
            aux_disk: rec.aux_path.clone(),
            ecid: rec.ecid,
            boot_args: rec.boot_args.clone(),
            devices: rec.devices.clone(),
            runtime_config,
            recommend: rec.recommend.clone().filter(|r| !r.is_empty()),
            image_kind: rec.kind,
            rootfs_fs: rec.rootfs_fs,
            machine_type: rec.machine_type,
            block_size_hint: rec.storage_block_size,
            prefetch_hint: rec.storage_prefetch.clone(),
            startup_manifest_path: rec.startup_manifest_path.clone(),
            kernel_path: rec.kernel_path.clone(),
            lineage: rec.lineage.clone(),
            extra_annotations: std::collections::BTreeMap::new(),
            username,
            password,
        },
    )
    .await?;
    Ok(resp
        .get("manifest_digest")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string())
}

/// `DELETE /v1/builds/{id}` — cancel an in-flight build cleanly.
pub(crate) async fn build_cancel(
    State(state): State<Arc<ManagerState>>,
    AxumPath(build_id): AxumPath<String>,
) -> Response {
    if let Some(token) = state.active_builds.lock().get(&build_id).cloned() {
        token.cancel();
        (
            StatusCode::OK,
            Json(json!({ "build_id": build_id, "cancelled": true })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(nai_protocol::ApiError {
                code: "build_not_found".to_string(),
                message: format!("no active build '{build_id}'"),
            }),
        )
            .into_response()
    }
}

/// Collect root protected artifact sets from `images.json` + `vms.json` and expand transitive
/// snapshot `parent_id` chains so Mark-and-Sweep GC never deletes an ancestor snapshot or blob.
fn collect_protected_artifacts(
    state: &ManagerState,
) -> (HashSet<String>, HashSet<String>, HashSet<String>) {
    let mut blobs = HashSet::new();
    let mut snaps = HashSet::new();
    for img in state.images.lock().values() {
        for lref in img.effective_layer_refs() {
            if let Some(d) = lref.digest() {
                blobs.insert(d.to_string());
            }
        }
        if let Some(ref ad) = img.aux_digest {
            blobs.insert(ad.clone());
        }
        if let Some(ref smd) = img.startup_manifest_digest {
            blobs.insert(smd.clone());
        }
        if let Some(ref kd) = img.lineage.kernel_digest {
            blobs.insert(kd.clone());
        }
        if let Some(ref sid) = img.warm_snapshot_id {
            snaps.insert(sid.clone());
        }
    }
    let mut registered_vm_ids = HashSet::new();
    for (vm_id, vm) in state.vms.lock().iter() {
        registered_vm_ids.insert(vm_id.clone());
        let cfg = &vm.config;
        let mut paths = cfg
            .vm
            .storage
            .root
            .overlaybd_lower_layers
            .iter()
            .collect::<Vec<_>>();
        paths.extend(cfg.vm.machine.aux_disk());
        for disk in &cfg.vm.storage.data {
            paths.push(&disk.source_path);
            paths.extend(disk.overlaybd_lower_layers.iter());
        }
        if let Some(image) = &cfg.image {
            paths.push(&image.root_path);
            paths.extend(image.startup_manifest_path.as_ref());
        }
        for p in paths {
            if p.starts_with(state.data_dir.join("blobs/sha256")) {
                if let Some(hex) = p.file_name() {
                    blobs.insert(format!("sha256:{}", hex.to_string_lossy()));
                }
            }
        }
        blobs.extend(cfg.vm.kernel_digest.clone());
        if let Some(ref sid) = vm.record.parent_snapshot {
            snaps.insert(sid.clone());
        }
    }
    // Builder GC may collect its own cache, but must retain the full dependency
    // chain of ordinary snapshots even after their source container is removed.
    if let Ok(published) = state.snapshots.list_published() {
        snaps.extend(
            published
                .into_iter()
                .map(|m| m.snapshot_id)
                .filter(|id| !nai_build::cache::is_managed_cache_snapshot_id(id)),
        );
    }
    nai_build::expand_protected_snapshot_closure(&state.data_dir, &mut snaps, &mut blobs);
    (blobs, snaps, registered_vm_ids)
}

/// Lightweight adaptive post-build auto-LRU GC: checks whether managed build cache exceeds
/// the 90% high watermark (or available disk drops below the free-space floor) and evicts down
/// to the 70% low watermark while honoring active leases and registered images/VMs.
async fn run_post_build_auto_lru(state: &Arc<ManagerState>) {
    let Some(limits) = nai_build::resolve_auto_lru_limits(&state.data_dir) else {
        return;
    };
    let data_dir = state.data_dir.clone();
    let (protected_blobs, protected_snaps, registered_vm_ids) = collect_protected_artifacts(state);
    let res = tokio::task::spawn_blocking(
        move || -> Result<Option<(nai_protocol::BuilderPruneReport, Vec<String>)>> {
            let cache = BuildCache::open(&data_dir)?;
            let current = cache.estimate_managed_cache_bytes(
                &data_dir,
                &protected_blobs,
                &protected_snaps,
            )?;
            if !limits.should_evict(current) {
                return Ok(None);
            }
            let req = BuilderPruneRequest {
                all: false,
                keep_storage_bytes: Some(limits.low_watermark_bytes),
                dry_run: false,
            };
            let (mut report, snaps_to_delete) =
                cache.prune(&data_dir, &req, &protected_blobs, &protected_snaps)?;
            let (_removed_runs, run_bytes) =
                nai_build::prune_unregistered_build_runs(&data_dir, &registered_vm_ids, false);
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(run_bytes);
            Ok(Some((report, snaps_to_delete)))
        },
    )
    .await;

    if let Ok(Ok(Some((report, snaps_to_delete)))) = res {
        for sid in &snaps_to_delete {
            let _ = state.snapshots.delete_snapshot(sid);
        }
        tracing::info!(
            entries_removed = report.entries_removed,
            layers_removed = report.layers_removed,
            snapshots_removed = snaps_to_delete.len(),
            bytes_reclaimed = report.bytes_reclaimed,
            capacity_bytes = limits.capacity_bytes,
            low_watermark_bytes = limits.low_watermark_bytes,
            "post-build adaptive auto-LRU GC reclaimed build cache"
        );
    }
}

/// `POST /v1/builder/prune` — full Mark-and-Sweep GC across build cache entries, orphan blobs,
/// orphan managed snapshots (`builder-*`/`warm-*`), unreferenced stage disks/exports, and dead
/// `run/build-*` directories while strictly protecting active `BuildLease` locks, registered
/// images/VMs, and transitive snapshot `parent_id` chains.
pub(crate) async fn builder_prune(
    State(state): State<Arc<ManagerState>>,
    Json(req): Json<BuilderPruneRequest>,
) -> Response {
    let data_dir = state.data_dir.clone();
    let (protected_blobs, protected_snaps, registered_vm_ids) = collect_protected_artifacts(&state);

    let dry_run = req.dry_run;
    let res = tokio::task::spawn_blocking(move || {
        let cache = BuildCache::open(&data_dir)?;
        let (mut report, snaps_to_delete) =
            cache.prune(&data_dir, &req, &protected_blobs, &protected_snaps)?;
        let (_removed_runs, run_bytes) =
            nai_build::prune_unregistered_build_runs(&data_dir, &registered_vm_ids, dry_run);
        report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(run_bytes);
        Ok::<_, anyhow::Error>((report, snaps_to_delete))
    })
    .await;

    match res {
        Ok(Ok((report, snaps_to_delete))) => {
            for sid in snaps_to_delete {
                let _ = state.snapshots.delete_snapshot(&sid);
            }
            (StatusCode::OK, Json(report)).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(nai_protocol::ApiError {
                code: "prune_failed".to_string(),
                message: format!("{e:#}"),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(nai_protocol::ApiError {
                code: "prune_join_failed".to_string(),
                message: format!("{e}"),
            }),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_storage::{BlockBackend, OverlayBdBackend};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cache_volume_commits_from_real_data_disks_upper_and_reloads_delta_stack() {
        let tmp = tempfile::tempdir().unwrap();
        let state = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_bin(PathBuf::from("/usr/bin/true"));
        let provider = ManagerVmProvider::new(Arc::clone(&state), NetworkMode::DynamicProxy, false);

        // Seed a fast minimal base layer directly into cache-volumes/brew/0000-base.zstd.obd
        // (avoids 5s hdiutil formatting in unit tests while testing the exact directory & reload flow).
        let vol_dir = tmp.path().join("cache-volumes").join("brew");
        std::fs::create_dir_all(&vol_dir).unwrap();
        let base_path = vol_dir.join("0000-base.zstd.obd");
        let cap = 2 * 1024 * 1024u64;
        {
            let init_upper = tmp.path().join("init-upper");
            let b = OverlayBdBackend::create_and_open(&init_upper, &[], cap, 512, "zstd", None)
                .unwrap();
            b.write_at(0, &vec![0x11u8; 4096]).unwrap();
            b.flush().unwrap();
            b.export_snapshot_layer(&base_path).unwrap();
        }

        // First build loads `[0000-base.zstd.obd]`
        let (dir1, layers1) = provider.ensure_cache_volume_layers("brew").unwrap();
        assert_eq!(dir1, vol_dir);
        assert_eq!(layers1, vec![base_path.clone()]);

        // Simulate `nai-vmm` opening the data disk at `<run_dir>/data-disks/cache-0/data-cache-0-upper`
        // and writing a new cached block!
        let vm_id = "build-cache-test";
        let disk_upper = tmp
            .path()
            .join("run")
            .join(vm_id)
            .join("data-disks")
            .join("cache-0")
            .join("data-cache-0-upper");
        {
            let b =
                OverlayBdBackend::create_and_open(&disk_upper, &layers1, cap, 512, "none", None)
                    .unwrap();
            b.write_at(4096, &vec![0x22u8; 4096]).unwrap();
            b.flush().unwrap();
        }

        provider.attached_caches.lock().insert(
            vm_id.to_string(),
            vec![("brew".to_string(), vol_dir.clone())],
        );
        provider.commit_cache_volumes(vm_id).await.unwrap();

        // Next build MUST automatically load `[0000-base.zstd.obd, 0001-delta.zstd.obd]` with both writes intact!
        let (_dir2, layers2) = provider.ensure_cache_volume_layers("brew").unwrap();
        assert_eq!(
            layers2.len(),
            2,
            "expected base + committed delta: {layers2:?}"
        );
        assert_eq!(layers2[0], base_path);
        assert!(layers2[1].ends_with("0001-delta.zstd.obd"));

        let ro = OverlayBdBackend::open_read_only(&layers2, 512, None).unwrap();
        let mut buf = vec![0u8; 8192];
        ro.read_at(0, &mut buf).unwrap();
        assert!(buf[0..4096].iter().all(|&b| b == 0x11));
        assert!(buf[4096..8192].iter().all(|&b| b == 0x22));

        // Append a third delta layer and compact with threshold=2 -> flattens back to 1 layer!
        let disk_upper2 = tmp
            .path()
            .join("run")
            .join("build-cache-test-2")
            .join("data-disks")
            .join("cache-0")
            .join("data-cache-0-upper");
        {
            let b =
                OverlayBdBackend::create_and_open(&disk_upper2, &layers2, cap, 512, "none", None)
                    .unwrap();
            b.write_at(8192, &vec![0x33u8; 4096]).unwrap();
            b.flush().unwrap();
        }
        let delta2 = vol_dir.join("0002-delta.zstd.obd");
        assert!(matches!(
            nai_storage::seal_upper_offline(&disk_upper2, &delta2, "zstd").unwrap(),
            nai_storage::SealResult::Sealed { .. }
        ));
        ManagerVmProvider::compact_cache_volume_if_needed(&vol_dir, "brew", 2).await;

        let (_dir3, layers3) = provider.ensure_cache_volume_layers("brew").unwrap();
        assert_eq!(
            layers3.len(),
            1,
            "expected compacted single base layer: {layers3:?}"
        );
        assert_eq!(layers3[0], base_path);
        let ro_flat = OverlayBdBackend::open_read_only(&layers3, 512, None).unwrap();
        let mut flat_buf = vec![0u8; 12288];
        ro_flat.read_at(0, &mut flat_buf).unwrap();
        assert!(flat_buf[0..4096].iter().all(|&b| b == 0x11));
        assert!(flat_buf[4096..8192].iter().all(|&b| b == 0x22));
        assert!(flat_buf[8192..12288].iter().all(|&b| b == 0x33));
    }

    #[test]
    fn puredarwin_base_uses_only_declared_os_versions() {
        let mut base: nai_protocol::ImageRecord = serde_json::from_value(serde_json::json!({
            "name": "puredarwin:minimal",
            "machine_type": "nai-virt-arm64-v1",
            "rootfs_fs": "ext4",
            "backend": "overlay-bd",
            "root_path": "/tmp/base.obd",
            "virtual_size": 1344274432,
            "created_at_unix_ms": 0
        }))
        .unwrap();
        assert_eq!(image_record_to_resolved_base(base.clone()).os_version, None);

        base.runtime_config
            .labels
            .insert(nai_oci::NAI_ANNOTATION_OS_VERSION.into(), "2026.12".into());
        assert_eq!(
            image_record_to_resolved_base(base.clone())
                .os_version
                .as_deref(),
            Some("2026.12")
        );
        base.lineage.os_version = Some("2026.12.1".into());
        assert_eq!(
            image_record_to_resolved_base(base).os_version.as_deref(),
            Some("2026.12.1")
        );
    }

    #[test]
    fn suggest_image_init_command_maps_macos_base_tags() {
        assert_eq!(
            suggest_image_init_command("macos:26.5-base").as_deref(),
            Some("naiv image init macos:26.5")
        );
        assert_eq!(
            suggest_image_init_command("macos:26.5-headless").as_deref(),
            Some("naiv build -f images/macos/layered.Dockerfile --target headless --build-arg BASE_IMAGE=macos:26.5-base -t macos:26.5-headless images/macos")
        );
        assert_eq!(
            suggest_image_init_command("macos:26.5-gui-base").as_deref(),
            Some("naiv build -f images/macos/layered.Dockerfile --target gui-base --build-arg BASE_IMAGE=macos:26.5-base -t macos:26.5-gui-base images/macos")
        );
        assert_eq!(
            suggest_image_init_command("macos:26.5-desktop-minimal").as_deref(),
            Some("naiv build -f images/macos/layered.Dockerfile --target desktop-minimal --build-arg BASE_IMAGE=macos:26.5-base -t macos:26.5-desktop-minimal images/macos")
        );
        assert_eq!(suggest_image_init_command("ubuntu:24.04"), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn maybe_create_isc_mask_delta_masks_p1_guid_and_preserves_crc32() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_path = tmp.path().join("src.raw");
        let base_obd = tmp.path().join("base.zstd.obd");
        let mask_obd = tmp.path().join("mask.zstd.obd");
        let vsize: u64 = 4 * 1024 * 1024; // 4 MiB synthetic GPT disk
        let total_lbas = vsize / 512;
        let backup_lba = total_lbas - 1;
        let backup_arr_lba = total_lbas - 33;

        let mut disk = vec![0u8; vsize as usize];
        // Partition entry 0 (LBA 2): Apple_APFS_ISC
        let mut entries = vec![0u8; 128 * 128];
        entries[0..16].copy_from_slice(&GPT_GUID_APPLE_APFS_ISC);
        entries[32..40].copy_from_slice(&40u64.to_le_bytes());
        entries[40..48].copy_from_slice(&200u64.to_le_bytes());
        let entries_crc = gpt_crc32(&entries);

        let write_hdr = |buf: &mut [u8], my_lba: u64, alt_lba: u64, arr_lba: u64| {
            buf[0..8].copy_from_slice(b"EFI PART");
            buf[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            buf[12..16].copy_from_slice(&92u32.to_le_bytes());
            buf[24..32].copy_from_slice(&my_lba.to_le_bytes());
            buf[32..40].copy_from_slice(&alt_lba.to_le_bytes());
            buf[40..48].copy_from_slice(&34u64.to_le_bytes());
            buf[48..56].copy_from_slice(&(total_lbas - 34).to_le_bytes());
            buf[72..80].copy_from_slice(&arr_lba.to_le_bytes());
            buf[80..84].copy_from_slice(&128u32.to_le_bytes());
            buf[84..88].copy_from_slice(&128u32.to_le_bytes());
            buf[88..92].copy_from_slice(&entries_crc.to_le_bytes());
            let crc = gpt_crc32(&buf[0..92]);
            buf[16..20].copy_from_slice(&crc.to_le_bytes());
        };

        write_hdr(&mut disk[512..1024], 1, backup_lba, 2);
        disk[1024..1024 + entries.len()].copy_from_slice(&entries);
        disk[(backup_arr_lba * 512) as usize..(backup_arr_lba * 512) as usize + entries.len()]
            .copy_from_slice(&entries);
        write_hdr(
            &mut disk[(backup_lba * 512) as usize..(backup_lba * 512 + 512) as usize],
            backup_lba,
            1,
            backup_arr_lba,
        );
        std::fs::write(&raw_path, &disk).unwrap();
        nai_storage::import_raw_to_layer(&raw_path, &base_obd, "zstd").unwrap();

        let created =
            maybe_create_isc_mask_delta(std::slice::from_ref(&base_obd), vsize, &mask_obd)
                .unwrap()
                .expect("expected ISC mask delta to be generated");
        assert!(created.is_file());

        // Stacked read-only view must show GPT_GUID_BASIC_DATA + valid CRC32s in both primary & backup GPT!
        let stacked =
            OverlayBdBackend::open_read_only(&[base_obd.clone(), created], 512, None).unwrap();
        let mut pri = vec![0u8; 33 * 512];
        stacked.read_at(512, &mut pri).unwrap();
        assert_eq!(&pri[512..528], &GPT_GUID_BASIC_DATA);
        let want_ecrc = gpt_crc32(&pri[512..512 + 128 * 128]);
        assert_eq!(
            u32::from_le_bytes(pri[88..92].try_into().unwrap()),
            want_ecrc
        );
        let saved_hcrc = u32::from_le_bytes(pri[16..20].try_into().unwrap());
        pri[16..20].fill(0);
        assert_eq!(gpt_crc32(&pri[0..92]), saved_hcrc);

        // Original base layer alone MUST remain unmodified (`GPT_GUID_APPLE_APFS_ISC`)!
        let orig = OverlayBdBackend::open_read_only(&[base_obd], 512, None).unwrap();
        let mut orig_p1 = [0u8; 16];
        orig.read_at(1024, &mut orig_p1).unwrap();
        assert_eq!(&orig_p1, &GPT_GUID_APPLE_APFS_ISC);
    }

    #[test]
    fn snapshot_has_unchained_disk_delta_blocks_warm_snapshot_with_boot_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = nai_snapshot::SnapshotStore::new(tmp.path().join("snapshots")).unwrap();
        let snap_id = "warm-macos-test";
        let snap_dir = store.snapshot_dir(snap_id);
        std::fs::create_dir_all(&snap_dir).unwrap();
        let disk_path = snap_dir.join("disk.obd");
        std::fs::write(&disk_path, b"non-empty-apfs-boot-delta").unwrap();

        let manifest = nai_protocol::SnapshotManifest {
            image: None,
            balloon: true,
            machine: nai_protocol::MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: None,
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: snap_id.to_string(),
            name: snap_id.to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: nai_protocol::SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            devices: nai_protocol::Devices::default(),
            machine_type: Default::default(),
            cpus: 4,
            memory_bytes: 4096 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: nai_protocol::DiskSnapshotArtifact {
                backend: nai_protocol::DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 64 * 1024 * 1024 * 1024,
                logical_block_size: 512,
                sha256: None,
                base_lower_layers: vec![tmp.path().join("base0.obd")],
            },
            sha256_digests: Default::default(),
            data_disks: vec![],
            mount_slots: vec![],
            host_abi: None,
            kernel_digest: None,
            tools_digest: None,
            dax: None,
        };
        store
            .publish_snapshot(&manifest, nai_protocol::SnapshotCommitMode::Sealed)
            .unwrap();

        let base_only = vec![nai_protocol::LayerRef::Local {
            path: tmp.path().join("base0.obd"),
            digest: Some("sha256:0000".to_string()),
            size_bytes: Some(100),
        }];
        assert!(
            snapshot_has_unchained_disk_delta(&store, snap_id, &base_only),
            "warm snapshot with un-chained non-empty disk.obd must not be forked by naiv build"
        );

        let with_snap_disk = vec![
            base_only[0].clone(),
            nai_protocol::LayerRef::Local {
                path: disk_path.clone(),
                digest: Some("sha256:1111".to_string()),
                size_bytes: Some(25),
            },
        ];
        assert!(
            !snapshot_has_unchained_disk_delta(&store, snap_id, &with_snap_disk),
            "snapshot whose disk.obd is already in base_layers is safe to fork"
        );

        // Empty disk.obd is also safe (re-publish so the artifact inventory matches).
        std::fs::write(&disk_path, b"").unwrap();
        store
            .publish_snapshot(&manifest, nai_protocol::SnapshotCommitMode::Sealed)
            .unwrap();
        assert!(!snapshot_has_unchained_disk_delta(
            &store, snap_id, &base_only
        ));
    }
}
