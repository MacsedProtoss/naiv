//! High-level control-plane domain services on `ManagerState` powering the unified
//! `~/.nai/nai.sock` OpenAPI v1 server (`http_api.rs`).

use crate::state::{dir_size_recursive, log_tail, ManagerState, VmFailure};
use crate::{now_unix_ms, send_uds_rpc};
use anyhow::{bail, Context, Result};
use nai_oci::{pull_oci_image_with_progress, LayerProgress, ProgressSink, PullArgs};
use nai_protocol::{
    DiskBackendKind, DoctorCheck, DoctorReport, ImageDetail, ImageLayerSummary, ImagePullRequest,
    ImageRecord, LaunchConfig, LayerBitmapSummary, NetworkMode, PortEndpoint, SnapshotSummary,
    SnapshotTree, SnapshotTreeVmNode, SystemInfo, TaskAccepted, TaskKind, TaskLayerProgress,
    VmRecord, VmState, APPLE_SILICON_PAGE_SIZE,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, Debug, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LogSource {
    #[default]
    Serial,
    Vmm,
}

/// Bridge `nai-oci` per-layer transfer events into `TaskManager` so the CLI can render
/// Docker-style multi-line progress bars over SSE.
fn task_layer_progress_sink(state: &Arc<ManagerState>, task_id: String) -> ProgressSink {
    let st = Arc::clone(state);
    Arc::new(move |lp: LayerProgress| {
        st.tasks.update_layer_progress(
            &task_id,
            TaskLayerProgress {
                label: lp.label,
                digest: lp.digest,
                index: lp.index,
                bytes_done: lp.bytes_done,
                bytes_total: lp.bytes_total,
                state: lp.phase.as_str().to_string(),
            },
        );
    })
}

impl ManagerState {
    pub(crate) fn api_sock_path(&self) -> PathBuf {
        self.data_dir.join("nai.sock")
    }

    /// Background task: reap exited `nai-vmm` children every 250ms and emit `vm.state_changed`.
    pub(crate) fn spawn_child_reaper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let st = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = st.shutdown.notified() => break,
                    _ = interval.tick() => {
                        st.reap_exited_children();
                    }
                }
            }
        })
    }

    /// Background task: sample RSS/CPU/disk metrics at 1Hz for all running/paused VMs.
    pub(crate) fn spawn_metrics_sampler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let st = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut tick_count: u64 = 0;
            loop {
                tokio::select! {
                    _ = st.shutdown.notified() => break,
                    _ = interval.tick() => {
                        tick_count = tick_count.wrapping_add(1);
                        let mut reclaim_targets = Vec::new();
                        let sample_reclaim = tick_count.is_multiple_of(5);
                        let targets: Vec<_> = {
                            let vms = st.vms.lock();
                            vms.values()
                                .filter(|v| matches!(v.record.state, VmState::Running | VmState::Paused))
                                .map(|v| {
                                    let r = &v.record;
                                    // vPhone doesn't support memory_reclaim or reclaim_set_host_pressure.
                                    // A status call can render a frame and pin an IOSurface ring.
                                    if sample_reclaim
                                        && !matches!(
                                            v.config.vm.machine,
                                            nai_protocol::MachineConfig::Vphone600apV1 { .. }
                                        )
                                    {
                                        reclaim_targets.push((r.vm_id.clone(), r.control_sock.clone()));
                                    }
                                    (r.vm_id.clone(), r.pid, r.memory_mib.saturating_mul(1024 * 1024))
                                })
                                .collect()
                        };
                        if targets.is_empty() {
                            continue;
                        }
                        let st_bg = Arc::clone(&st);
                        let _ = tokio::task::spawn_blocking(move || {
                            let now = now_unix_ms();
                            let run = st_bg.data_dir.join("run");
                            for (vm_id, pid, alloc_bytes) in targets {
                                let upper_bytes = dir_size_recursive(&run.join(&vm_id).join("root-upper"));
                                let sample = st_bg.metrics.sample_process(pid, alloc_bytes, upper_bytes, now);
                                st_bg.metrics.record(&vm_id, sample);
                            }
                        })
                        .await;

                        // Cache reclaim telemetry so /metrics never fans out UDS RPCs.
                        if !reclaim_targets.is_empty() {
                            let pressure = crate::cluster::host_memory_pressure();
                            for (vm_id, ctrl_sock) in reclaim_targets {
                                if !ctrl_sock.exists() {
                                    continue;
                                }
                                if let Ok(Ok(val)) = tokio::time::timeout(
                                    Duration::from_millis(300),
                                    crate::send_uds_rpc(&ctrl_sock, "status", json!({})),
                                )
                                .await
                                {
                                    if let Some(mr) = val.get("memory_reclaim") {
                                        if let Ok(summary) = serde_json::from_value::<nai_protocol::MemoryReclaimSummary>(mr.clone()) {
                                            st.metrics.record_reclaim(&vm_id, summary);
                                        }
                                    }
                                }
                                if pressure != "normal" {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(200),
                                        crate::send_uds_rpc(
                                            &ctrl_sock,
                                            "reclaim_set_host_pressure",
                                            json!({ "level": pressure }),
                                        ),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    pub(crate) fn system_info(&self) -> SystemInfo {
        self.reap_exited_children();
        let (vms_running, vms_total) = {
            let vms = self.vms.lock();
            let running = vms
                .values()
                .filter(|v| matches!(v.record.state, VmState::Running | VmState::Paused))
                .count();
            (running, vms.len())
        };
        let images_total = self.images.lock().len();
        let volumes_total = self.volumes.lock().len();
        let snapshots_total = self
            .snapshots
            .list_published()
            .map(|s| s.len())
            .unwrap_or(0);
        let lazy_cache_bytes = dir_size_recursive(&self.data_dir.join("registryfs-cache"));

        SystemInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            arch: std::env::consts::ARCH.to_string(),
            os: std::env::consts::OS.to_string(),
            page_size: APPLE_SILICON_PAGE_SIZE,
            data_dir: self.data_dir.display().to_string(),
            socket_path: self.api_sock_path().display().to_string(),
            proxy_addr: self.proxy_bind.to_string(),
            vms_running,
            vms_total,
            images_total,
            snapshots_total,
            volumes_total,
            lazy_cache_bytes,
        }
    }

    pub(crate) fn system_doctor(&self) -> DoctorReport {
        let mut checks = Vec::new();
        let is_arm64 = std::env::consts::ARCH == "aarch64";
        checks.push(DoctorCheck {
            name: "host.arch".to_string(),
            status: if is_arm64 { "ok" } else { "error" }.to_string(),
            detail: format!(
                "arch={} os={}",
                std::env::consts::ARCH,
                std::env::consts::OS
            ),
        });

        let fw_path = nai_protocol::default_firmware_path();
        checks.push(DoctorCheck {
            name: "firmware.ambrosia".to_string(),
            status: if fw_path.is_file() { "ok" } else { "warn" }.to_string(),
            detail: if fw_path.is_file() {
                format!("found at {}", fw_path.display())
            } else {
                format!("not found at {}", fw_path.display())
            },
        });

        let sock_path = self.api_sock_path();
        checks.push(DoctorCheck {
            name: "daemon.socket".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "listening on {} (pid={})",
                sock_path.display(),
                std::process::id()
            ),
        });

        checks.push(DoctorCheck {
            name: "data_dir".to_string(),
            status: if self.data_dir.is_dir() {
                "ok"
            } else {
                "error"
            }
            .to_string(),
            detail: self.data_dir.display().to_string(),
        });

        let ok = checks.iter().all(|c| c.status != "error");
        DoctorReport {
            ok,
            arch: std::env::consts::ARCH.to_string(),
            os: std::env::consts::OS.to_string(),
            data_dir: self.data_dir.display().to_string(),
            socket_path: sock_path.display().to_string(),
            page_size: APPLE_SILICON_PAGE_SIZE,
            checks,
        }
    }

    pub(crate) fn image_detail(&self, rec: &ImageRecord) -> ImageDetail {
        let effective_refs = rec.effective_layer_refs();
        let mut layers = Vec::with_capacity(effective_refs.len());
        let mut remote_total = 0u64;
        let mut local_total = 0u64;
        let mut is_lazy = false;
        let layer_count = effective_refs.len();

        for (index, lref) in effective_refs.iter().enumerate() {
            let (path_str, layer_lazy, digest, remote_bytes, cached_bytes) = match lref {
                nai_protocol::LayerRef::External {
                    oci_ref,
                    digest,
                    size_bytes,
                    ..
                } => {
                    let eff_digest = if digest.is_empty() {
                        format!("layer-{index}")
                    } else {
                        digest.clone()
                    };
                    let cache_dir = self
                        .data_dir
                        .join("registryfs-cache")
                        .join(eff_digest.replace(':', "_"));
                    let cached = dir_size_recursive(&cache_dir).min(*size_bytes);
                    (oci_ref.clone(), true, eff_digest, *size_bytes, cached)
                }
                nai_protocol::LayerRef::Local {
                    path: p,
                    digest: ref_digest,
                    size_bytes,
                } => {
                    let path_str = p.display().to_string();
                    let layer_lazy = path_str.ends_with(".registryfs.json")
                        || path_str.ends_with(".lazy.json")
                        || path_str.starts_with("oci://")
                        || path_str.starts_with("oci+http://")
                        || path_str.starts_with("s3://")
                        || path_str.starts_with("oss://")
                        || path_str.starts_with("http://")
                        || path_str.starts_with("https://");
                    let (digest, remote_bytes, cached_bytes) = if layer_lazy && p.is_file() {
                        inspect_lazy_layer_descriptor(p, &self.data_dir)
                    } else if layer_lazy {
                        let d = ref_digest
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("layer-{index}"));
                        (d, size_bytes.unwrap_or(0), 0)
                    } else {
                        let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                        let digest = p
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| format!("layer-{index}"));
                        (digest, sz, sz)
                    };
                    (path_str, layer_lazy, digest, remote_bytes, cached_bytes)
                }
            };
            if layer_lazy {
                is_lazy = true;
            }

            let ratio = if remote_bytes == 0 {
                if layer_lazy {
                    0.0
                } else {
                    1.0
                }
            } else {
                (cached_bytes as f64 / remote_bytes as f64).clamp(0.0, 1.0) as f32
            };
            remote_total = remote_total.saturating_add(remote_bytes);
            local_total = local_total.saturating_add(cached_bytes);

            let role = if index == 0 && layer_count > 1 {
                "base".to_string()
            } else if index + 1 == layer_count {
                "top".to_string()
            } else {
                "overlay".to_string()
            };

            layers.push(ImageLayerSummary {
                index,
                role,
                digest,
                path: path_str,
                remote_compressed_bytes: remote_bytes,
                local_cached_bytes: cached_bytes,
                cache_ratio: ratio,
                is_lazy: layer_lazy,
            });
        }

        let cache_ratio = if remote_total == 0 {
            if is_lazy {
                0.0
            } else {
                1.0
            }
        } else {
            (local_total as f64 / remote_total as f64).clamp(0.0, 1.0) as f32
        };

        let backend = match rec.backend {
            DiskBackendKind::OverlayBd => "overlaybd",
            DiskBackendKind::RawApfs => "raw-apfs",
        };

        ImageDetail {
            image_id: rec.name.clone(),
            name: rec.name.clone(),
            kind: "image".to_string(),
            oci_reference: rec.oci_reference.clone(),
            oci_digest: rec.oci_digest.clone(),
            backend: backend.to_string(),
            root_path: rec.root_path.display().to_string(),
            virtual_size_bytes: rec.virtual_size,
            remote_compressed_bytes: remote_total,
            local_cached_bytes: local_total,
            cache_ratio,
            is_lazy,
            layers,
            aux_path: rec.aux_path.as_ref().map(|p| p.display().to_string()),
            aux_digest: rec.aux_digest.clone(),
            storage_block_size: rec.storage_block_size,
            storage_prefetch: rec.storage_prefetch.clone(),
            startup_manifest_path: rec
                .startup_manifest_path
                .as_ref()
                .map(|p| p.display().to_string()),
            startup_manifest_digest: rec.startup_manifest_digest.clone(),
            kernel_path: rec.kernel_path.as_ref().map(|p| p.display().to_string()),
            lineage: rec.lineage.clone(),
            ecid: rec.ecid,
            boot_args: rec.boot_args.clone(),
            devices: rec.devices.clone(),
            image_kind: rec.kind,
            rootfs_fs: rec.rootfs_fs,
            machine_type: rec.machine_type,
            layer_refs: effective_refs,
            runtime_config: rec.runtime_config.clone(),
            recommend: rec.recommend.clone(),
            warm_snapshot_id: rec.warm_snapshot_id.clone(),
            created_at_unix_ms: rec.created_at_unix_ms,
        }
    }

    pub(crate) fn list_images_detailed(&self) -> Vec<ImageDetail> {
        let mut records: Vec<ImageRecord> = self.images.lock().values().cloned().collect();
        records.sort_by(|a, b| a.name.cmp(&b.name));
        records.iter().map(|r| self.image_detail(r)).collect()
    }

    pub(crate) fn get_image_detailed(&self, image_id: &str) -> Result<ImageDetail> {
        let rec = self
            .images
            .lock()
            .get(image_id)
            .cloned()
            .with_context(|| format!("unknown image '{image_id}'"))?;
        Ok(self.image_detail(&rec))
    }

    pub(crate) fn get_image_layer_bitmap(
        &self,
        image_id: &str,
        digest: &str,
        buckets: usize,
    ) -> Result<LayerBitmapSummary> {
        let detail = self.get_image_detailed(image_id)?;
        let layer = detail
            .layers
            .iter()
            .find(|l| l.digest == digest || l.digest.ends_with(digest))
            .with_context(|| format!("layer '{digest}' not found in image '{image_id}'"))?;

        let bucket_count = buckets.clamp(1, 2048);
        let block_size = 256 * 1024u64; // 256 KiB RegistryFS chunk
        let total_bytes = layer.remote_compressed_bytes.max(block_size);
        let total_blocks = total_bytes.div_ceil(block_size).max(1);

        if !layer.is_lazy {
            return Ok(LayerBitmapSummary {
                digest: layer.digest.clone(),
                total_blocks,
                cached_blocks: total_blocks,
                block_size,
                buckets: vec![255u8; bucket_count],
            });
        }

        // Probe RegistryFS chunk cache directory for cached block files (if present).
        let cached_blocks = (layer.local_cached_bytes / block_size).min(total_blocks);
        let fill = ((layer.cache_ratio * 255.0).round() as u32).min(255) as u8;
        let mut out_buckets = vec![0u8; bucket_count];
        let filled_buckets = ((bucket_count as f32) * layer.cache_ratio).round() as usize;
        for b in out_buckets
            .iter_mut()
            .take(filled_buckets.min(bucket_count))
        {
            *b = fill.max(1);
        }
        Ok(LayerBitmapSummary {
            digest: layer.digest.clone(),
            total_blocks,
            cached_blocks,
            block_size,
            buckets: out_buckets,
        })
    }

    pub(crate) fn prune_lazy_cache(&self, max_bytes: u64) -> Result<Value> {
        let cache_dir = self.data_dir.join("registryfs-cache");
        if !cache_dir.exists() {
            return Ok(json!({
                "bytes_reclaimed": 0u64,
                "remaining_bytes": 0u64,
                "files_removed": 0usize,
            }));
        }

        let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        collect_files_recursive(&cache_dir, &mut files);
        let mut total_bytes: u64 = files.iter().map(|f| f.1).sum();
        if total_bytes <= max_bytes {
            return Ok(json!({
                "bytes_reclaimed": 0u64,
                "remaining_bytes": total_bytes,
                "files_removed": 0usize,
            }));
        }

        // Oldest mtime first (LRU eviction).
        files.sort_by_key(|f| f.2);
        let mut bytes_reclaimed = 0u64;
        let mut files_removed = 0usize;
        for (path, size, _) in files {
            if total_bytes <= max_bytes {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
                bytes_reclaimed = bytes_reclaimed.saturating_add(size);
                files_removed += 1;
            }
        }
        let out = json!({
            "bytes_reclaimed": bytes_reclaimed,
            "remaining_bytes": total_bytes,
            "files_removed": files_removed,
        });
        self.events
            .emit("cache.pruned", "cache", "registryfs", out.clone());
        Ok(out)
    }

    pub(crate) fn start_pull_image_task(self: &Arc<Self>, req: ImagePullRequest) -> TaskAccepted {
        let (task, mut cancel_rx) = self.tasks.create_task(
            TaskKind::ImagePull,
            format!("Pulling {} (lazy={})", req.reference, req.lazy),
        );
        let task_id = task.task_id.clone();
        let tid = task_id.clone();
        let sink = task_layer_progress_sink(self, task_id.clone());
        let st = Arc::clone(self);
        tokio::spawn(async move {
            st.tasks.update_progress(
                &tid,
                0.05,
                None,
                None,
                Some(format!("Resolving manifest for {}", req.reference)),
            );
            let pull_fut = pull_oci_image_with_progress(
                &st.data_dir,
                PullArgs {
                    reference: req.reference.clone(),
                    local_name: req.name.clone(),
                    username: req.username.clone(),
                    password: req.password.clone(),
                    lazy: req.lazy,
                },
                Some(sink),
            );
            let res = tokio::select! {
                _ = cancel_rx.changed() => {
                    return;
                }
                r = pull_fut => r,
            };
            match res {
                Ok(rec) => {
                    let name = rec.name.clone();
                    if let Err(e) = st.upsert_image(rec.clone()) {
                        st.tasks.fail_task(&tid, format!("persist image: {e:#}"));
                        return;
                    }
                    let detail = st.image_detail(&rec);
                    let detail_val = serde_json::to_value(&detail).unwrap_or(Value::Null);
                    st.events
                        .emit("image.updated", "image", &name, detail_val.clone());
                    st.tasks.complete_task(
                        &tid,
                        detail_val,
                        Some(format!("Pulled image '{name}'")),
                    );
                }
                Err(e) => {
                    st.tasks.fail_task(&tid, format!("{e:#}"));
                }
            }
        });
        TaskAccepted { task_id }
    }

    pub(crate) fn start_materialize_image_task(
        self: &Arc<Self>,
        image_id: String,
    ) -> Result<TaskAccepted> {
        let rec = self
            .images
            .lock()
            .get(&image_id)
            .cloned()
            .with_context(|| format!("unknown image '{image_id}'"))?;
        let detail = self.image_detail(&rec);

        let (task, mut cancel_rx) = self.tasks.create_task(
            TaskKind::ImageMaterialize,
            format!("Materializing image '{image_id}'"),
        );
        let task_id = task.task_id.clone();
        let tid = task_id.clone();
        let sink = task_layer_progress_sink(self, task_id.clone());
        let st = Arc::clone(self);

        tokio::spawn(async move {
            if !detail.is_lazy {
                let val = serde_json::to_value(&detail).unwrap_or(Value::Null);
                st.tasks.complete_task(
                    &tid,
                    val,
                    Some(format!(
                        "Image '{image_id}' is already fully materialized locally"
                    )),
                );
                return;
            }
            let Some(oci_ref) = rec.oci_reference.clone() else {
                st.tasks.fail_task(
                    &tid,
                    format!("lazy image '{image_id}' has no oci_reference to materialize from"),
                );
                return;
            };
            st.tasks.update_progress(
                &tid,
                0.1,
                None,
                None,
                Some(format!("Downloading full layers for {oci_ref}")),
            );
            let fut = pull_oci_image_with_progress(
                &st.data_dir,
                PullArgs {
                    reference: oci_ref,
                    local_name: Some(image_id.clone()),
                    username: None,
                    password: None,
                    lazy: false,
                },
                Some(sink),
            );
            let res = tokio::select! {
                _ = cancel_rx.changed() => return,
                r = fut => r,
            };
            match res {
                Ok(new_rec) => {
                    if let Err(e) = st.upsert_image(new_rec.clone()) {
                        st.tasks.fail_task(&tid, format!("persist image: {e:#}"));
                        return;
                    }
                    let new_detail = st.image_detail(&new_rec);
                    let val = serde_json::to_value(&new_detail).unwrap_or(Value::Null);
                    st.events
                        .emit("image.updated", "image", &image_id, val.clone());
                    st.tasks.complete_task(
                        &tid,
                        val,
                        Some(format!("Materialized image '{image_id}'")),
                    );
                }
                Err(e) => st.tasks.fail_task(&tid, format!("{e:#}")),
            }
        });

        Ok(TaskAccepted { task_id })
    }

    pub(crate) fn start_import_raw_task(
        self: &Arc<Self>,
        image_id: String,
        raw_path: PathBuf,
        compression: String,
    ) -> TaskAccepted {
        let (task, _cancel_rx) = self.tasks.create_task(
            TaskKind::ImageImportRaw,
            format!(
                "Importing raw image '{image_id}' from {}",
                raw_path.display()
            ),
        );
        let task_id = task.task_id.clone();
        let tid = task_id.clone();
        let st = Arc::clone(self);
        tokio::spawn(async move {
            let st_blocking = Arc::clone(&st);
            let id_copy = image_id.clone();
            let raw_copy = raw_path.clone();
            let comp_copy = compression.clone();
            let res = tokio::task::spawn_blocking(move || {
                let dst_dir = st_blocking.data_dir.join("images").join(&id_copy);
                std::fs::create_dir_all(&dst_dir)?;
                let layer_path = dst_dir.join("base.obd");
                let virtual_size =
                    nai_storage::import_raw_to_layer(&raw_copy, &layer_path, &comp_copy)?;
                let (digest, size, layer_path) = nai_build::BlobStore::new(&st_blocking.data_dir)
                    .ingest_file(&layer_path, None)?;
                let rec = ImageRecord {
                    content_version: None,
                    name: id_copy.clone(),
                    backend: DiskBackendKind::OverlayBd,
                    root_path: layer_path.clone(),
                    layers: vec![layer_path.clone()],
                    layer_refs: vec![nai_protocol::LayerRef::Local {
                        path: layer_path,
                        digest: Some(digest),
                        size_bytes: Some(size),
                    }],
                    aux_path: None,
                    aux_digest: None,
                    storage_block_size: None,
                    storage_prefetch: None,
                    startup_manifest_path: None,
                    startup_manifest_digest: None,
                    ecid: None,
                    kernel_path: None,
                    lineage: Default::default(),
                    boot_args: None,
                    oci_reference: None,
                    oci_digest: None,
                    devices: Default::default(),
                    kind: Default::default(),
                    rootfs_fs: Default::default(),
                    machine_type: Default::default(),
                    runtime_config: Default::default(),
                    recommend: None,
                    warm_snapshot_id: None,
                    build_provenance: None,
                    virtual_size,
                    created_at_unix_ms: now_unix_ms(),
                };
                st_blocking.upsert_image(rec.clone())?;
                Ok::<ImageRecord, anyhow::Error>(rec)
            })
            .await;

            match res {
                Ok(Ok(rec)) => {
                    let detail = st.image_detail(&rec);
                    let val = serde_json::to_value(&detail).unwrap_or(Value::Null);
                    st.events
                        .emit("image.updated", "image", &image_id, val.clone());
                    st.tasks.complete_task(
                        &tid,
                        val,
                        Some(format!("Imported raw image '{image_id}'")),
                    );
                }
                Ok(Err(e)) => st.tasks.fail_task(&tid, format!("{e:#}")),
                Err(e) => st.tasks.fail_task(&tid, format!("worker join error: {e}")),
            }
        });
        TaskAccepted { task_id }
    }

    pub(crate) fn list_snapshots_detailed(&self) -> Result<Vec<SnapshotSummary>> {
        self.reap_exited_children();
        let manifests = self.snapshots.list_published()?;
        let vms = self.vms.lock();
        let mut out = Vec::with_capacity(manifests.len());
        for m in manifests {
            let dir = self.snapshots.snapshot_dir(&m.snapshot_id);
            let total_size_bytes = self.snapshots.snapshot_dir_size(&m.snapshot_id);
            let ram_size_bytes = std::fs::metadata(dir.join(&m.ram_file))
                .map(|md| md.len())
                .unwrap_or(0);
            let disk_size_bytes = std::fs::metadata(dir.join(&m.disk_artifact.relative_path))
                .map(|md| md.len())
                .unwrap_or(0);
            let leased = self.snapshots.is_leased(&m.snapshot_id).unwrap_or(false);
            let mut lease_holders: Vec<String> = vms
                .values()
                .filter(|v| {
                    matches!(v.record.state, VmState::Running | VmState::Paused)
                        && v.record.parent_snapshot.as_deref() == Some(m.snapshot_id.as_str())
                })
                .map(|v| v.record.vm_id.clone())
                .collect();
            lease_holders.sort();

            out.push(SnapshotSummary {
                snapshot_id: m.snapshot_id,
                name: m.name,
                parent_id: m.parent_id,
                layer_depth: m.layer_depth,
                commit_state: m.commit_state,
                durable: m.durable,
                devices: m.devices.clone(),
                cpus: m.cpus,
                memory_bytes: m.memory_bytes,
                ram_size_bytes,
                disk_size_bytes,
                total_size_bytes,
                leased,
                lease_holders,
                host_abi: m.host_abi,
                created_at_unix_ms: m.created_at_unix_ms,
            });
        }
        out.sort_by_key(|a| a.created_at_unix_ms);
        Ok(out)
    }

    pub(crate) fn get_snapshot_tree(&self) -> Result<SnapshotTree> {
        let snapshots = self.list_snapshots_detailed()?;
        let mut vms: Vec<SnapshotTreeVmNode> = self
            .vms
            .lock()
            .values()
            .filter_map(|v| {
                let parent = v.record.parent_snapshot.clone()?;
                Some(SnapshotTreeVmNode {
                    vm_id: v.record.vm_id.clone(),
                    name: v.record.name.clone(),
                    state: v.record.state,
                    parent_snapshot: parent,
                })
            })
            .collect();
        vms.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        Ok(SnapshotTree { snapshots, vms })
    }

    pub(crate) fn start_promote_snapshot_task(
        self: &Arc<Self>,
        snapshot_id: String,
    ) -> Result<TaskAccepted> {
        // Validate snapshot exists immediately so 404 is returned synchronously.
        let _ = self.snapshots.load_manifest(&snapshot_id)?;

        let (task, _cancel_rx) = self.tasks.create_task(
            TaskKind::SnapshotPromote,
            format!("Promoting snapshot '{snapshot_id}' to Committed (SHA-256 + F_FULLFSYNC)"),
        );
        let task_id = task.task_id.clone();
        let tid = task_id.clone();
        let st = Arc::clone(self);
        tokio::spawn(async move {
            st.tasks.update_progress(
                &tid,
                0.2,
                None,
                None,
                Some(format!("Hashing & fsyncing snapshot '{snapshot_id}'")),
            );
            let st_bg = Arc::clone(&st);
            let sid = snapshot_id.clone();
            let res =
                tokio::task::spawn_blocking(move || st_bg.snapshots.promote_snapshot(&sid)).await;
            match res {
                Ok(Ok(manifest)) => {
                    let val = serde_json::to_value(&manifest).unwrap_or(Value::Null);
                    st.events
                        .emit("snapshot.promoted", "snapshot", &snapshot_id, val.clone());
                    st.tasks.complete_task(
                        &tid,
                        val,
                        Some(format!("Snapshot '{snapshot_id}' promoted to Committed")),
                    );
                }
                Ok(Err(e)) => st.tasks.fail_task(&tid, format!("{e:#}")),
                Err(e) => st.tasks.fail_task(&tid, format!("worker join error: {e}")),
            }
        });
        Ok(TaskAccepted { task_id })
    }

    pub(crate) async fn fork_from_snapshot(
        self: &Arc<Self>,
        snapshot_id: &str,
        params: Value,
    ) -> Result<Value> {
        let count = params
            .get("count")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .clamp(1, 256) as usize;
        let prefix = params
            .get("prefix")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let explicit_vm_id = params
            .get("vm_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        if count == 1 {
            let mut p = params.clone();
            if let Some(obj) = p.as_object_mut() {
                obj.insert("snapshot_id".to_string(), json!(snapshot_id));
                if explicit_vm_id.is_none() {
                    if let Some(pref) = prefix {
                        obj.insert("vm_id".to_string(), json!(format!("{pref}-1")));
                    }
                }
            }
            let vm = self.dispatch_rpc("fork_vm", p).await?;
            return Ok(json!({
                "snapshot_id": snapshot_id,
                "vms": [vm],
            }));
        }

        let pref = prefix
            .or(explicit_vm_id)
            .unwrap_or_else(|| format!("fork-{}", &uuid::Uuid::new_v4().to_string()[..6]));
        let mut created = Vec::with_capacity(count);
        for i in 1..=count {
            let mut p = params.clone();
            if let Some(obj) = p.as_object_mut() {
                obj.insert("snapshot_id".to_string(), json!(snapshot_id));
                obj.insert("vm_id".to_string(), json!(format!("{pref}-{i}")));
            }
            let vm = self.dispatch_rpc("fork_vm", p).await?;
            created.push(vm);
        }
        Ok(json!({
            "snapshot_id": snapshot_id,
            "vms": created,
        }))
    }

    pub(crate) async fn create_vm_snapshot(&self, vm_id: &str, params: Value) -> Result<Value> {
        let _operation = self.reserve_vm(vm_id)?;
        let mut p = if params.is_object() {
            params
        } else {
            json!({})
        };
        let obj = p.as_object_mut().expect("object");
        let snap_id = obj
            .get("snapshot_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("snap-{}", &uuid::Uuid::new_v4().to_string()[..8]));
        obj.insert("snapshot_id".to_string(), json!(snap_id));
        if !obj.contains_key("name") {
            obj.insert("name".to_string(), json!(snap_id));
        }
        if !obj.contains_key("snapshot_root") {
            obj.insert(
                "snapshot_root".to_string(),
                json!(self.data_dir.join("snapshots")),
            );
        }
        if !obj.contains_key("commit_mode") {
            obj.insert("commit_mode".to_string(), json!("sealed"));
        }
        // Non-forcibly unmount non-snapshotted (`snapshot == false`) external block volumes before
        // pausing vCPUs so forked children mount the clean base volume without APFS checkpoint XID
        // drift (`mount_apfs: Illegal byte sequence`), while busy parent volumes abort safely
        // instead of forcing `umount -f`.
        let (dial_sock, unmount_paths, candidate_specs) = {
            let guard = self.vms.lock();
            if let Some(entry) = guard.get(vm_id) {
                let (paths, specs) = crate::mounts::external_disks_to_unmount_for_snapshot(
                    &entry.config.vm.storage.mounts(),
                );
                (Some(entry.record.dial_sock.clone()), paths, specs)
            } else {
                (None, Vec::new(), Vec::new())
            }
        };
        let restore_removed = |sock: PathBuf, specs: Vec<nai_protocol::MountSpec>| async move {
            if specs.is_empty() {
                return Ok(());
            }
            let directives = crate::mounts::build_agent_directives(&specs);
            let resp = crate::mounts::push_agent_request(
                &sock,
                json!({
                    "op": "apply_mounts",
                    "mounts": directives,
                    "unmount_paths": Vec::<PathBuf>::new(),
                }),
            )
            .await
            .context("remount external disks via nai-agent")?;
            crate::mounts::verify_agent_mounts_response(&resp, "remount external disks")
        };

        let mut actually_removed: Vec<nai_protocol::MountSpec> = Vec::new();
        if let Some(ref sock) = dial_sock {
            if !unmount_paths.is_empty() {
                let agent_resp = crate::mounts::push_agent_request(
                    sock,
                    json!({
                        "op": "apply_mounts",
                        "mounts": Vec::<serde_json::Value>::new(),
                        "unmount_paths": &unmount_paths,
                        "force_unmount": false,
                    }),
                )
                .await
                .with_context(|| {
                    format!(
                        "pre-snapshot non-forced unmount request failed for vm '{vm_id}'; aborting snapshot"
                    )
                })?;
                let (removed, prep_res) = crate::mounts::parse_pre_snapshot_unmount_response(
                    &agent_resp,
                    &candidate_specs,
                );
                actually_removed = removed;
                if let Err(prep_err) = prep_res {
                    if !actually_removed.is_empty() {
                        if let Err(rb_err) = restore_removed(sock.clone(), actually_removed).await {
                            tracing::error!(
                                vm_id = %vm_id,
                                error = %rb_err,
                                "failed to rollback partially unmounted external disks after aborted snapshot preparation"
                            );
                        }
                    }
                    return Err(prep_err);
                }
                if !actually_removed.is_empty() {
                    tracing::info!(
                        vm_id = %vm_id,
                        count = actually_removed.len(),
                        "non-forcibly unmounted external non-snapshotted disks via nai-agent before snapshot"
                    );
                }
            }
        }
        let snap_res = self.proxy_vmm_rpc(vm_id, "snapshot", p).await;
        let remount_res = if let Some(ref sock) = dial_sock {
            restore_removed(sock.clone(), actually_removed).await
        } else {
            Ok(())
        };
        let res = match (snap_res, remount_res) {
            (Ok(res), Ok(())) => res,
            (Ok(_), Err(remount_err)) => {
                bail!(
                    "snapshot '{snap_id}' saved, but failed to remount external disk(s) on parent VM '{vm_id}': {remount_err:#}"
                );
            }
            (Err(snap_err), Ok(())) => return Err(snap_err),
            (Err(snap_err), Err(remount_err)) => {
                tracing::error!(
                    vm_id = %vm_id,
                    error = %remount_err,
                    "failed to restore external disk(s) on parent VM after failed snapshot"
                );
                return Err(snap_err);
            }
        };
        self.events
            .emit("snapshot.created", "snapshot", &snap_id, res.clone());
        Ok(res)
    }

    /// Cold-boot a clean ephemeral VM from `image_id`, wait for `nai-agent` readiness,
    /// capture a local APFS Warm Snapshot (`reclaim_before_save: true`, tagged with
    /// `current_host_abi()`), bind `warm_snapshot_id` onto the image record, and destroy the
    /// ephemeral VM. Returns immediately when a compatible local warm snapshot already exists
    /// (unless `force == true`).
    pub(crate) async fn warm_image(
        self: &Arc<Self>,
        image_id: &str,
        params: Value,
    ) -> Result<Value> {
        let rec = self
            .find_image_record(image_id)
            .ok_or_else(|| anyhow::anyhow!("image '{image_id}' not found"))?;
        let canonical_name = rec.name.clone();
        let local_abi = nai_protocol::current_host_abi();

        let force = params
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if rec.kind != nai_protocol::ImageKind::System {
            bail!("only Darwin system images support warm snapshots");
        }
        if params.as_object().is_some_and(|o| {
            o.keys()
                .any(|k| !matches!(k.as_str(), "force" | "timeout_secs"))
        }) {
            bail!("warm uses default hardware; use snapshot create for custom hardware");
        }
        let version = crate::state::warm_version(&rec)
            .context("cannot warm image without verified content digests")?;
        let lock = {
            let mut locks = self.warm_locks.lock();
            locks.retain(|_, l| l.strong_count() > 0);
            let entry = locks.entry(version.clone()).or_default();
            let lock = entry.upgrade().unwrap_or_default();
            *entry = std::sync::Arc::downgrade(&lock);
            lock
        };
        let _guard = lock.lock().await;
        let current = self
            .find_image_record(image_id)
            .context("image removed while warming")?;
        if crate::state::warm_version(&current).as_ref() != Some(&version) {
            bail!("image changed while warming");
        }
        let hardware = crate::state::default_hardware(&current)?;
        let nai_protocol::Hardware {
            cpus, memory_mib, ..
        } = hardware.clone();
        let profile = current
            .devices
            .resolve_for_machine(current.machine_type, &[])
            .map_err(anyhow::Error::msg)?;
        let timeout_secs = params
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(180)
            .clamp(5, 900);
        let reserved_fs_slots = if current.machine_type == nai_protocol::MachineType::Vphone600apV1
        {
            0
        } else {
            let slot_budget =
                nai_protocol::max_mount_slots_for_devices(&profile, rec.aux_path.is_some());
            slot_budget.min(4) as u8
        };
        if !force {
            if let Some(ref existing_snap) = current.warm_snapshot_id {
                if let Some(m) = self.warm_manifest(existing_snap, true)? {
                    if crate::state::validate_warm_snapshot(
                        &m,
                        &current,
                        &version,
                        &hardware,
                        &local_abi,
                        self.resolve_tools().map(|t| t.digest).as_deref(),
                    )
                    .is_ok()
                    {
                        return Ok(json!({
                            "image_id": canonical_name,
                            "warm_snapshot_id": existing_snap,
                            "host_abi": m.host_abi.unwrap_or(local_abi),
                            "reused": true,
                        }));
                    }
                }
            }
        }

        let short = &uuid::Uuid::new_v4().to_string()[..8];
        let warm_vm_id = format!("warm-{short}");
        let safe_slug: String = canonical_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(24)
            .collect();
        let snap_id = format!("warm-{safe_slug}-{short}");
        let run_dir = self.data_dir.join("run").join(&warm_vm_id);

        let layer_digests_csv: String = rec
            .layer_refs
            .iter()
            .filter_map(|lr| lr.digest())
            .collect::<Vec<_>>()
            .join(",");
        let mut warm_labels = std::collections::BTreeMap::new();
        warm_labels.insert("nai.warm.version".into(), version.clone());
        warm_labels.insert("nai.record_startup_manifest".to_string(), "1".to_string());
        if !layer_digests_csv.is_empty() {
            warm_labels.insert(
                "nai.record_startup_manifest.layers".to_string(),
                layer_digests_csv,
            );
        }

        let machine = crate::state::image_machine(&rec, Default::default())?;

        let mut cfg = LaunchConfig {
            disk_parent: None,
            restore: false,
            image: None,
            vm_id: warm_vm_id.clone(),
            name: warm_vm_id.clone(),
            image_id: Some(canonical_name.clone()),

            labels: warm_labels,
            vm: nai_protocol::VmConfig {
                devices: profile.clone(),
                machine,
                cpus,
                memory_mib,
                network_interfaces: nai_protocol::default_network_interfaces(),
                storage: nai_protocol::Storage::new(
                    nai_protocol::RootDrive {
                        disk_backend: rec.backend,
                        root_disk: run_dir.join("root.raw"),
                        overlaybd_lower_layers: vec![],
                        overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                    },
                    vec![],
                ),
                reserved_fs_slots,
                kernel_digest: rec.lineage.kernel_digest.clone(),
            },
            runtime: nai_protocol::RuntimeConfig {
                networks: vec![],
                network_mode: NetworkMode::DynamicProxy,
                network_policy: Default::default(),
                network_airgapped: false,
                always_denied_cidrs: vec![],
                serial_log: Some(run_dir.join("serial.log")),
                control_sock: run_dir.join(format!("vm-{warm_vm_id}.ctrl.sock")),
                dial_sock: nai_net::default_dial_sock_path(&run_dir, &warm_vm_id),
                vsock_sock: None,
                inherited_lease_fds: vec![],
                ports: vec![],
                camera: None,
                camera_label: None,
                vcpu_scheduling: Default::default(),
                memory_reclaim: Default::default(),
                tools_dir: None,
                tools_digest: None,
                dax_mode: nai_protocol::DaxMode::Auto,
                dax_file: None,
            },
        };

        self.bind_image(&mut cfg, &rec)?;
        let _ = self
            .dispatch_rpc("create_vm", json!({ "config": cfg }))
            .await?;

        let warm_result: Result<Value> = async {
            let started_val = self
                .dispatch_rpc("start_vm", json!({ "vm_id": warm_vm_id }))
                .await?;
            let started: VmRecord = serde_json::from_value(started_val)?;

            let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
            let ready_log_marker = rec
                .runtime_config
                .labels
                .get(WARM_READY_LOG_LABEL)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            // Phase 1 — Ready: either watch `serial.log` for an image-declared `ready_log` marker
            // (zero guest perturbation, works even without `nai-agent`), or wait for `nai-agent`
            // `ping` (plus `WindowServer` on GUI images).
            if let Some(ref marker) = ready_log_marker {
                loop {
                    if serial_log_contains(&run_dir, marker) {
                        break;
                    }
                    if !self.is_child_alive(&warm_vm_id) {
                        bail!(
                            "warm-up VM '{warm_vm_id}' for image '{canonical_name}' exited before ready_log marker '{marker}' appeared"
                        );
                    }
                    if tokio::time::Instant::now() >= deadline {
                        bail!(
                            "warm-up VM '{warm_vm_id}' for image '{canonical_name}' did not emit ready_log marker '{marker}' within {timeout_secs}s"
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            } else if current.machine_type == nai_protocol::MachineType::Vphone600apV1 {
                loop {
                    let frame_ready = self
                        .proxy_vmm_rpc(&warm_vm_id, "status", json!({}))
                        .await
                        .ok()
                        .and_then(|v| v.get("frame_seq").and_then(Value::as_u64))
                        .is_some_and(|seq| seq > 0);
                    if frame_ready {
                        break;
                    }
                    if !self.is_child_alive(&warm_vm_id) {
                        bail!(
                            "warm-up VM '{warm_vm_id}' for image '{canonical_name}' exited before display frame became ready"
                        );
                    }
                    if tokio::time::Instant::now() >= deadline {
                        bail!(
                            "warm-up VM '{warm_vm_id}' for image '{canonical_name}' did not render a display frame within {timeout_secs}s"
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            } else {
                let mut delay = Duration::from_millis(250);
                loop {
                    match crate::mounts::push_agent_request(
                        &started.dial_sock,
                        json!({ "op": "ping" }),
                    )
                    .await
                    {
                        Ok(_) => break,
                        Err(e) => {
                            if !self.is_child_alive(&warm_vm_id) {
                                bail!(
                                    "warm-up VM '{warm_vm_id}' for image '{canonical_name}' exited before nai-agent became ready"
                                );
                            }
                            if tokio::time::Instant::now() >= deadline {
                                return Err(e).with_context(|| {
                                    format!(
                                        "warm-up VM '{warm_vm_id}' for image '{canonical_name}' did not reach nai-agent readiness within {timeout_secs}s"
                                    )
                                });
                            }
                            tokio::time::sleep(delay).await;
                            delay = (delay * 2).min(Duration::from_secs(1));
                        }
                    }
                }

                // For GUI images, wait until `WindowServer` is running (using `/bin/ps`, which
                // queries `sysctl` directly without needing `sysmond`, unlike `/usr/bin/pgrep`,
                // and without coupling to optional apps like `Dock`).
                if profile.display() {
                    let gui_ready_deadline =
                        (tokio::time::Instant::now() + Duration::from_secs(60)).min(deadline);
                    loop {
                        if !self.is_child_alive(&warm_vm_id) {
                            bail!(
                                "warm-up VM '{warm_vm_id}' for image '{canonical_name}' exited before WindowServer became ready"
                            );
                        }
                        let check = crate::mounts::push_agent_request(
                            &started.dial_sock,
                            json!({
                                "op": "exec",
                                "cmd": "/bin/sh",
                                "args": ["-c", "/bin/ps -ax -o comm= | /usr/bin/grep -q '/WindowServer$'"],
                            }),
                        )
                        .await;
                        let ready = check
                            .ok()
                            .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
                            == Some(true);
                        if ready {
                            break;
                        }
                        if tokio::time::Instant::now() >= gui_ready_deadline {
                            tracing::warn!(
                                vm_id = %warm_vm_id,
                                image = %canonical_name,
                                "WindowServer readiness check timed out; proceeding to quiescence"
                            );
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }

            // Phase 2 — Quiet: zero-perturbation host-side convergence via `proc_pid_rusage` on
            // the VMM process. Waits until CPU < 5% and |Δphys_footprint| < 2 MiB/s for 3
            // consecutive 1s intervals (adapting automatically to fast or slow host hardware),
            // failing fast if the VM exits unexpectedly.
            let settle_started = tokio::time::Instant::now();
            let settle_max_secs = params
                .get("settle_timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(WARM_QUIESCE_MAX_SECS)
                .clamp(0, 300);
            let settle_deadline =
                (settle_started + Duration::from_secs(settle_max_secs)).min(deadline);
            let mut settled = false;
            if settle_max_secs > 0 {
                if let Some(vmm_pid) = started.pid {
                    if let Some(mut prev) = sample_process_rusage(vmm_pid) {
                        let mut prev_at = tokio::time::Instant::now();
                        let mut tracker = QuiesceTracker::new(WARM_QUIESCE_STREAK_SECS);
                        let mut last_cpu_pct = 0.0f64;
                        let mut last_delta_pf = 0u64;
                        while tokio::time::Instant::now() < settle_deadline {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            if !self.is_child_alive(&warm_vm_id) {
                                bail!(
                                    "warm-up VM '{warm_vm_id}' for image '{canonical_name}' exited during quiescence settle"
                                );
                            }
                            let now = tokio::time::Instant::now();
                            let Some(cur) = sample_process_rusage(vmm_pid) else {
                                break;
                            };
                            let dt_ns = now.duration_since(prev_at).as_nanos().max(1) as f64;
                            let d_cpu_ns = cur.0.saturating_sub(prev.0) as f64;
                            let cpu_pct = (d_cpu_ns / dt_ns) * 100.0;
                            let delta_pf = cur.1.abs_diff(prev.1);
                            last_cpu_pct = cpu_pct;
                            last_delta_pf = delta_pf;
                            prev = cur;
                            prev_at = now;
                            if tracker.record(cpu_pct, delta_pf) {
                                settled = true;
                                break;
                            }
                        }
                        if !settled {
                            tracing::warn!(
                                vm_id = %warm_vm_id,
                                image = %canonical_name,
                                elapsed_ms = settle_started.elapsed().as_millis() as u64,
                                last_cpu_pct = format!("{last_cpu_pct:.1}"),
                                last_delta_footprint_kib = last_delta_pf / 1024,
                                "warm-up VM did not reach full quiescence before cap; capturing snapshot anyway"
                            );
                        } else {
                            tracing::info!(
                                vm_id = %warm_vm_id,
                                image = %canonical_name,
                                elapsed_ms = settle_started.elapsed().as_millis() as u64,
                                last_cpu_pct = format!("{last_cpu_pct:.1}"),
                                "warm-up VM reached quiescence"
                            );
                        }
                    }
                }
            }
            let settle_elapsed_ms = settle_started.elapsed().as_millis() as u64;

            // Export the cold-boot Startup Manifest BEFORE `reclaim_before_save` so memory reclaim
            // activity never pollutes the boot read trace.
            let sm_tmp = run_dir.join("startup-manifest.json");
            let mut sm_recorded: Option<(PathBuf, String, u64, u64)> = None;
            if let Ok(sm_val) = send_uds_rpc(
                &started.control_sock,
                "export_startup_manifest",
                json!({ "output_path": sm_tmp }),
            )
            .await
            {
                let digest = sm_val
                    .get("digest")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let ranges = sm_val.get("ranges").and_then(|v| v.as_u64()).unwrap_or(0);
                let covered = sm_val
                    .get("covered_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if let Some(dig) = digest {
                    if ranges > 0 && sm_tmp.is_file() {
                        let hex = dig.strip_prefix("sha256:").unwrap_or(&dig);
                        let blobs_dir = self.data_dir.join("blobs").join("sha256");
                        if std::fs::create_dir_all(&blobs_dir).is_ok() {
                            let blob_path = blobs_dir.join(hex);
                            if !blob_path.is_file() {
                                let _ = std::fs::copy(&sm_tmp, &blob_path);
                            }
                            if blob_path.is_file() {
                                sm_recorded = Some((blob_path, dig, ranges, covered));
                            }
                        }
                    }
                }
            }

            let _ = self
                .create_vm_snapshot(
                    &warm_vm_id,
                    json!({
                        "snapshot_id": snap_id,
                        "commit_mode": "sealed",
                        "reclaim_before_save": true,
                    }),
                )
                .await?;

            // Persist `warm_snapshot_id` and `startup-manifest.json` onto `canonical_name` AND any
            // alias tags pointing to the exact same layer stack + kernel_digest + profile.
            let mut updated_names: Vec<String> = Vec::new();
            {
                let mut imgs = self.images.lock();
                let latest = imgs.get(&canonical_name).context("warm source removed")?;
                if latest.content_version != rec.content_version
                    || crate::state::default_hardware(latest)? != hardware
                {
                    bail!("image or default hardware changed during warm");
                }
                for (name, entry) in imgs.iter_mut() {
                    if entry.content_version != rec.content_version {
                        continue;
                    }
                    entry.warm_snapshot_id = Some(snap_id.clone());
                    if let Some((ref blob_path, ref dig, _, _)) = sm_recorded {
                        entry.startup_manifest_path = Some(blob_path.clone());
                        entry.startup_manifest_digest = Some(dig.clone());
                        if entry.storage_prefetch.is_none() {
                            entry.storage_prefetch = Some("startup-manifest".to_string());
                        }
                        if entry.storage_block_size.is_none() {
                            entry.storage_block_size = Some(262_144);
                        }
                    }
                    updated_names.push(name.clone());
                }
            }
            self.persist_images()?;
            for name in &updated_names {
                if let Some(updated) = self.find_image_record(name) {
                    let detail = self.image_detail(&updated);
                    if let Ok(val) = serde_json::to_value(&detail) {
                        self.events.emit("image.updated", "image", name, val);
                    }
                }
            }

            Ok(json!({
                "image_id": canonical_name,
                "warm_snapshot_id": snap_id,
                "startup_manifest_digest": sm_recorded.as_ref().map(|(_, d, _, _)| d),
                "startup_manifest_ranges": sm_recorded.as_ref().map(|(_, _, r, _)| *r),
                "startup_manifest_covered_bytes": sm_recorded.as_ref().map(|(_, _, _, c)| *c),
                "host_abi": local_abi,
                "settled": settled,
                "settle_elapsed_ms": settle_elapsed_ms,
                "reused": false,
            }))
        }
        .await
        .map_err(|err| {
            // The temporary VM and both log files disappear on cleanup. Startup
            // errors already include the current attempt's VMM output.
            if err.is::<VmFailure>() {
                return err;
            }
            let mut diagnostics = String::new();
            for name in ["serial.log", "vmm.log"] {
                if let Ok(tail) = log_tail(&run_dir.join(name), 0) {
                    if !tail.trim().is_empty() {
                        diagnostics.push_str(&format!("{name} tail:\n{tail}\n"));
                    }
                }
            }
            if diagnostics.is_empty() {
                return err;
            }
            VmFailure { summary: format!("{err:#}"), diagnostics }.into()
        });

        let _ = self
            .dispatch_rpc("delete_vm", json!({ "vm_id": warm_vm_id, "force": true }))
            .await;

        warm_result
    }

    pub(crate) async fn fork_running_vm(
        self: &Arc<Self>,
        vm_id: &str,
        params: Value,
    ) -> Result<Value> {
        let snap_id = params
            .get("snapshot_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("snap-fork-{}", &uuid::Uuid::new_v4().to_string()[..8]));
        let snap_res = self
            .create_vm_snapshot(
                vm_id,
                json!({
                    "snapshot_id": snap_id,
                    "name": snap_id,
                    "commit_mode": params.get("commit_mode").and_then(|v| v.as_str()).unwrap_or("sealed"),
                    "include_data_disks": params.get("include_data_disks").and_then(|v| v.as_bool()).unwrap_or(false),
                }),
            )
            .await?;
        let resolved_snap_id = snap_res
            .get("snapshot_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&snap_id)
            .to_string();
        self.fork_from_snapshot(&resolved_snap_id, params).await
    }

    pub(crate) fn vm_ports(&self, vm_id: &str) -> Result<Vec<PortEndpoint>> {
        let persisted = self
            .vms
            .lock()
            .get(vm_id)
            .cloned()
            .with_context(|| format!("unknown vm '{vm_id}'"))?;
        let rec = Self::normalized_vm_record(&persisted);
        let proxy_port = self.proxy_bind.port();
        Ok(rec
            .ports
            .iter()
            .map(|p| PortEndpoint {
                host_ip: p.host_ip.clone(),
                host_port: p.host_port,
                guest_port: p.guest_port,
                proxy_url: format!(
                    "http://{}-{}.localhost:{}",
                    p.guest_port, rec.vm_id, proxy_port
                ),
            })
            .collect())
    }

    pub(crate) fn vm_control_sock(&self, vm_id: &str) -> Result<PathBuf> {
        self.reap_exited_children();
        let vms = self.vms.lock();
        let entry = vms
            .get(vm_id)
            .with_context(|| format!("unknown vm '{vm_id}'"))?;
        if !matches!(entry.record.state, VmState::Running | VmState::Paused) {
            bail!(
                "VM '{}' is not running (state: {:?})",
                entry.record.vm_id,
                entry.record.state
            );
        }
        Ok(entry.record.control_sock.clone())
    }

    pub(crate) fn running_vm_dial_sock(&self, vm_id: &str) -> Result<PathBuf> {
        self.reap_exited_children();
        let vms = self.vms.lock();
        let entry = vms
            .get(vm_id)
            .with_context(|| format!("unknown vm '{vm_id}'"))?;
        if entry.record.state != VmState::Running {
            bail!(
                "VM '{}' is not running (state: {:?})",
                entry.record.vm_id,
                entry.record.state
            );
        }
        if entry.config.vm.network_interfaces.is_empty() {
            bail!("VM '{vm_id}' has no NIC for the guest agent");
        }
        Ok(entry.record.dial_sock.clone())
    }

    pub(crate) fn vm_log(
        &self,
        vm_id: &str,
        source: LogSource,
    ) -> Result<(PathBuf, tokio_util::sync::CancellationToken)> {
        let vms = self.vms.lock();
        let entry = vms
            .get(vm_id)
            .with_context(|| format!("unknown vm '{vm_id}'"))?;
        let run_dir = self.data_dir.join("run").join(vm_id);
        let path = match source {
            LogSource::Serial => entry
                .config
                .runtime
                .serial_log
                .clone()
                .unwrap_or_else(|| run_dir.join("serial.log")),
            LogSource::Vmm => run_dir.join("vmm.log"),
        };
        Ok((path, entry.log_cancel.clone()))
    }

    pub(crate) async fn proxy_vmm_rpc(
        &self,
        vm_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let sock = self.vm_control_sock(vm_id)?;
        send_uds_rpc(&sock, method, params).await
    }

    pub(crate) async fn screenshot_png(&self, vm_id: &str) -> Result<Vec<u8>> {
        let run_dir = self.data_dir.join("run").join(vm_id);
        let _ = std::fs::create_dir_all(&run_dir);
        let tmp_png = run_dir.join(format!("screenshot-{}.png", uuid::Uuid::new_v4()));
        let res = self
            .proxy_vmm_rpc(
                vm_id,
                "screenshot",
                json!({ "path": tmp_png.to_string_lossy() }),
            )
            .await;
        match res {
            Ok(_) => {
                let bytes = std::fs::read(&tmp_png)
                    .with_context(|| format!("read screenshot {}", tmp_png.display()))?;
                let _ = std::fs::remove_file(&tmp_png);
                Ok(bytes)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_png);
                Err(e)
            }
        }
    }
}

fn inspect_lazy_layer_descriptor(path: &Path, data_dir: &Path) -> (String, u64, u64) {
    let fallback_digest = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "lazy-layer".to_string());
    let Ok(bytes) = std::fs::read(path) else {
        return (fallback_digest, 0, 0);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return (fallback_digest, 0, 0);
    };
    let digest = val
        .get("digest")
        .and_then(|v| v.as_str())
        .unwrap_or(&fallback_digest)
        .to_string();
    let remote_bytes = val
        .get("size")
        .or_else(|| val.get("compressed_size"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_dir = data_dir
        .join("registryfs-cache")
        .join(digest.replace(':', "_"));
    let cached_bytes = dir_size_recursive(&cache_dir).min(remote_bytes);
    (digest, remote_bytes, cached_bytes)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<(PathBuf, u64, SystemTime)>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if let Ok(md) = e.metadata() {
                if md.is_file() {
                    let mtime = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    out.push((p, md.len(), mtime));
                } else if md.is_dir() {
                    collect_files_recursive(&p, out);
                }
            }
        }
    }
}

const WARM_READY_LOG_LABEL: &str = "org.naios.warm.ready_log";
const WARM_QUIESCE_STREAK_SECS: u32 = 3;
const WARM_QUIESCE_CPU_PCT_MAX: f64 = 5.0;
const WARM_QUIESCE_FOOTPRINT_DELTA_MAX_BYTES: u64 = 2 * 1024 * 1024;
const WARM_QUIESCE_MAX_SECS: u64 = 60;

fn serial_log_contains(run_dir: &Path, needle: &str) -> bool {
    std::fs::read(run_dir.join("serial.log"))
        .ok()
        .is_some_and(|bytes| String::from_utf8_lossy(&bytes).contains(needle))
}

struct QuiesceTracker {
    streak: u32,
    required_streak: u32,
}

impl QuiesceTracker {
    fn new(required_streak: u32) -> Self {
        Self {
            streak: 0,
            required_streak: required_streak.max(1),
        }
    }

    fn record(&mut self, cpu_pct: f64, delta_footprint_bytes: u64) -> bool {
        if cpu_pct < WARM_QUIESCE_CPU_PCT_MAX
            && delta_footprint_bytes < WARM_QUIESCE_FOOTPRINT_DELTA_MAX_BYTES
        {
            self.streak += 1;
            self.streak >= self.required_streak
        } else {
            self.streak = 0;
            false
        }
    }
}

/// Zero-perturbation host-side sample of `(total_cpu_ns, phys_footprint_bytes)` for `pid` via
/// macOS `proc_pid_rusage(RUSAGE_INFO_V4)`. Returns `None` on non-macOS or if the process exited.
#[cfg(target_os = "macos")]
fn sample_process_rusage(pid: u32) -> Option<(u64, u64)> {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
    }

    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V4,
            (&mut info as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
        )
    };
    if rc != 0 {
        return None;
    }

    let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
    unsafe {
        let _ = mach_timebase_info(&mut tb);
    }
    let denom = (tb.denom.max(1)) as u128;
    let total_ticks = (info.ri_user_time as u128).saturating_add(info.ri_system_time as u128);
    let total_cpu_ns = ((total_ticks.saturating_mul(tb.numer as u128)) / denom) as u64;
    Some((total_cpu_ns, info.ri_phys_footprint))
}

#[cfg(not(target_os = "macos"))]
fn sample_process_rusage(_pid: u32) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod warm_quiesce_tests {
    use super::*;

    #[test]
    fn quiesce_tracker_requires_consecutive_quiet_samples() {
        let mut t = QuiesceTracker::new(3);
        assert!(!t.record(2.0, 0));
        assert!(!t.record(1.5, 512 * 1024));
        // Spike resets streak
        assert!(!t.record(12.0, 0));
        assert!(!t.record(1.0, 0));
        assert!(!t.record(4.9, 1024 * 1024));
        // Footprint jump resets streak
        assert!(!t.record(1.0, 3 * 1024 * 1024));
        // 3 consecutive quiet samples -> converged
        assert!(!t.record(2.0, 0));
        assert!(!t.record(1.8, 256 * 1024));
        assert!(t.record(1.1, 0));
    }

    #[test]
    fn serial_log_contains_matches_ready_log_marker() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!serial_log_contains(tmp.path(), "NAI_READY"));
        std::fs::write(tmp.path().join("serial.log"), b"booting...\nNAI_READY\n").unwrap();
        assert!(serial_log_contains(tmp.path(), "NAI_READY"));
        assert!(!serial_log_contains(tmp.path(), "OTHER_MARKER"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sample_process_rusage_reads_self_footprint_and_cpu() {
        let (cpu_ns, pf) =
            sample_process_rusage(std::process::id()).expect("proc_pid_rusage on self");
        assert!(pf > 0, "expected non-zero phys_footprint, got {pf}");
        assert!(cpu_ns > 0, "expected non-zero cpu_ns, got {cpu_ns}");
    }
}
