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
    AgentEndpoint, BaseImageResolver, BuildCache, BuildJob, BuildOrchestrator, ChannelObserver,
    LiveBuildVm, ResolvedBaseImage, SessionStartReq, Stage1VmExecutor, VmRuntimeProvider,
};
use nai_oci::{pull_oci_image, PullArgs};
use nai_protocol::{
    BootMode, BuildContextUploadResp, BuildEvent, BuildRequest, BuilderPruneRequest,
    DiskBackendKind, DiskMountMode, DiskMountSpec, MountSpec, NetworkMode, VmConfig,
    NAI_AGENT_GUEST_PORT,
};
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
        // registered locally yet, fail fast with a copy-pasteable `nai image init` hint instead of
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

/// Format an exact copy-pasteable `nai image init ...` command for uninitialized `macos:*` base tags.
pub(crate) fn suggest_image_init_command(reference: &str) -> Option<String> {
    let tag_part = reference.strip_prefix("macos:")?;
    if let Some(ver) = tag_part.strip_suffix("-headless") {
        Some(format!("nai image init macos:{ver} --variant headless"))
    } else if let Some(ver) = tag_part.strip_suffix("-gui") {
        Some(format!("nai image init macos:{ver} --variant gui"))
    } else if let Some(ver) = tag_part.strip_suffix("-base") {
        Some(format!("nai image init macos:{ver}"))
    } else {
        Some(format!("nai image init macos:{tag_part}"))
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

    let os_version = rec
        .lineage
        .os_version
        .clone()
        .or_else(|| rec.runtime_config.labels.get("org.naios.os.version").cloned())
        .or_else(|| Some("26.5".to_string()));

    ResolvedBaseImage {
        base_digest,
        image_kind: rec.kind,
        rootfs_fs: rec.rootfs_fs,
        boot_contract: rec.boot_contract,
        profile: rec.profile,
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
        warm_snapshot_id: rec.warm_snapshot_id,
    }
}

// =============================================================================
// VmRuntimeProvider backed by ManagerState + nai-vmm + OverlayBD cache volumes
// =============================================================================

pub(crate) struct ManagerVmProvider {
    state: Arc<ManagerState>,
    network_mode: NetworkMode,
    base_airgapped: bool,
    /// Track attached OverlayBD cache volume IDs per build VM so `commit_cache_volumes` saves deltas.
    attached_caches: parking_lot::Mutex<HashMap<String, Vec<(String, PathBuf)>>>,
}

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
            bail!("cache volume directory '{}' contains no layers", vol_dir.display());
        }
        Ok((vol_dir, layers))
    }

    fn build_cache_disk_mounts(
        &self,
        cache_mount_ids: &[String],
    ) -> Result<(Vec<MountSpec>, HashMap<String, String>, Vec<(String, PathBuf)>)> {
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

#[async_trait]
impl VmRuntimeProvider for ManagerVmProvider {
    fn host_abi(&self) -> String {
        Self::compute_host_abi()
    }

    fn data_dir(&self) -> PathBuf {
        self.state.data_dir.clone()
    }

    async fn start_build_vm(&self, req: &SessionStartReq) -> Result<LiveBuildVm> {
        let vm_id = format!(
            "build-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        );
        let run_dir = self.state.data_dir.join("run").join(&vm_id);
        std::fs::create_dir_all(&run_dir)?;
        let scratch_dir = run_dir.join("build-scratch");
        std::fs::create_dir_all(&scratch_dir)?;

        // Prepare any `RUN --mount=type=cache` APFS-formatted OverlayBD cache volume stacks upfront
        // so both COW-fork and cold-boot paths attach the exact same cache disks.
        let (mounts, cache_mounts_map, cache_records) =
            self.build_cache_disk_mounts(&req.cache_mount_ids)?;

        // 1. Prefer instant COW fork when a valid Warm Builder Snapshot exists in SnapshotStore!
        // If the stage needs cache disk mounts that the snapshot's fixed PCIe slots don't support,
        // `fork_vm` returns an error and we cleanly fall through to cold boot with cache disks attached.
        if let Some(ref snap_id) = req.warm_snapshot_id {
            if self.state.snapshots.load_manifest(snap_id).is_ok() {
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
        // build completion can immediately accept `-v host:guest` bind mounts on `nai run` COW forks!
        let slot_budget =
            nai_protocol::max_mount_slots_for_profile(req.profile, req.aux_path.is_some());
        let reserved_fs_slots = slot_budget.saturating_sub(mounts.len()).min(4) as u8;
        let config = VmConfig {
            vm_id: vm_id.clone(),
            name: format!("builder-{}", req.stage_name),
            profile: req.profile,
            cpus: req.cpus.max(1),
            memory_mib: req.memory_mib.max(512),
            disk_backend: DiskBackendKind::OverlayBd,
            root_disk,
            overlaybd_lower_layers: lower_layers,
            overlaybd_upper_dir: Some(run_dir.join("root-upper")),
            aux_disk: req.aux_path.clone(),
            boot_mode: BootMode::Ambrosia {
                firmware_path: nai_protocol::default_firmware_path(),
                ecid: req.ecid,
                boot_args: req.boot_args.clone(),
            },
            restore_from: None,
            serial_log: Some(run_dir.join("serial.log")),
            vsock_sock: None,
            inherited_lease_fds: Vec::new(),
            display_width: None,
            display_height: None,
            display_hidpi: false,
            camera: None,
            camera_label: None,
            network_mode: self.network_mode.clone(),
            networks: Vec::new(),
            network_policy: Default::default(),
            network_airgapped: self.base_airgapped,
            always_denied_cidrs: Vec::new(),
            ports: Vec::new(),
            mounts,
            reserved_fs_slots,
            dial_sock: PathBuf::new(),
            control_sock: PathBuf::new(),
            snapshot_parent_id: None,
            image_id: None,
            memory_reclaim: Default::default(),
            kernel_override: req.kernel_path.clone(),
            kernel_digest: req.kernel_digest.clone(),
            dax_mode: nai_protocol::DaxMode::Auto,
            dax_file: None,
            labels: BTreeMap::new(),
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
        })
    }

    async fn sync_build_vm_mounts(&self, vm_id: &str) -> Result<()> {
        let _ = self
            .state
            .dispatch_rpc("sync_mounts", json!({ "vm_id": vm_id }))
            .await?;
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
                    Self::compact_cache_volume_if_needed(&vol_dir, &cache_id, cache_volume_compact_threshold()).await;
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
/// (e.g., user presses `Ctrl-C` in `nai build`).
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
    let observer = Arc::new(ChannelObserver::new(tx.clone()));

    let state_bg = Arc::clone(&state);
    let build_id_bg = build_id.clone();
    let cancel_bg = cancel.clone();
    let network_mode = NetworkMode::DynamicProxy;
    let base_airgapped = req
        .network_mode
        .as_deref()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("none"));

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
                observer,
                cancel_bg,
            )
            .await;

        match res {
            Ok(outcome) => {
                for rec in outcome.tagged_images {
                    if let Err(e) = state_bg.upsert_image(rec) {
                        tracing::error!(build_id = %build_id_bg, error = %e, "failed to register built image");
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
        resp.headers_mut().insert(
            axum::http::HeaderName::from_static("x-nai-build-id"),
            hv,
        );
    }
    resp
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

/// `POST /v1/builder/prune` — prune build cache entries, unreferenced blobs, and builder snapshots
/// while strictly protecting live `BuildLease` locks and registered `images.json` references.
pub(crate) async fn builder_prune(
    State(state): State<Arc<ManagerState>>,
    Json(req): Json<BuilderPruneRequest>,
) -> Response {
    let data_dir = state.data_dir.clone();
    let (protected_blobs, protected_snaps) = {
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
        (blobs, snaps)
    };

    let res = tokio::task::spawn_blocking(move || {
        let cache = BuildCache::open(&data_dir)?;
        cache.prune(&data_dir, &req, &protected_blobs, &protected_snaps)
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
            PathBuf::from("/usr/bin/true"),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap();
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
            let b = OverlayBdBackend::create_and_open(
                &disk_upper,
                &layers1,
                cap,
                512,
                "none",
                None,
            )
            .unwrap();
            b.write_at(4096, &vec![0x22u8; 4096]).unwrap();
            b.flush().unwrap();
        }

        provider
            .attached_caches
            .lock()
            .insert(vm_id.to_string(), vec![("brew".to_string(), vol_dir.clone())]);
        provider.commit_cache_volumes(vm_id).await.unwrap();

        // Next build MUST automatically load `[0000-base.zstd.obd, 0001-delta.zstd.obd]` with both writes intact!
        let (_dir2, layers2) = provider.ensure_cache_volume_layers("brew").unwrap();
        assert_eq!(layers2.len(), 2, "expected base + committed delta: {layers2:?}");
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
            let b = OverlayBdBackend::create_and_open(
                &disk_upper2,
                &layers2,
                cap,
                512,
                "none",
                None,
            )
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
        assert_eq!(layers3.len(), 1, "expected compacted single base layer: {layers3:?}");
        assert_eq!(layers3[0], base_path);
        let ro_flat = OverlayBdBackend::open_read_only(&layers3, 512, None).unwrap();
        let mut flat_buf = vec![0u8; 12288];
        ro_flat.read_at(0, &mut flat_buf).unwrap();
        assert!(flat_buf[0..4096].iter().all(|&b| b == 0x11));
        assert!(flat_buf[4096..8192].iter().all(|&b| b == 0x22));
        assert!(flat_buf[8192..12288].iter().all(|&b| b == 0x33));
    }

    #[test]
    fn suggest_image_init_command_maps_macos_base_tags() {
        assert_eq!(
            suggest_image_init_command("macos:26.5-base").as_deref(),
            Some("nai image init macos:26.5")
        );
        assert_eq!(
            suggest_image_init_command("macos:26.5-headless").as_deref(),
            Some("nai image init macos:26.5 --variant headless")
        );
        assert_eq!(
            suggest_image_init_command("macos:26.5-25F71-gui").as_deref(),
            Some("nai image init macos:26.5-25F71 --variant gui")
        );
        assert_eq!(suggest_image_init_command("ubuntu:24.04"), None);
    }
}
