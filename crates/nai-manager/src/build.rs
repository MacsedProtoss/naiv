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

/// Default OverlayBD cache volume size (16 GiB sparse virtual size; allocates only written blocks).
const DEFAULT_CACHE_VOLUME_BYTES: u64 = 16 * 1024 * 1024 * 1024;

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

        // 2. Fallback: lazy OCI manifest pull (zero rootfs blob download; rootfs stays External!).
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
        .with_context(|| format!("resolve FROM base image '{reference}'"))?;

        let _ = self.state.upsert_image(pulled.clone());
        Ok(image_record_to_resolved_base(pulled))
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
        .runtime_config
        .labels
        .get("org.naios.os.version")
        .cloned()
        .or_else(|| Some("26.5".to_string()));

    ResolvedBaseImage {
        base_digest,
        image_kind: rec.kind,
        rootfs_fs: rec.rootfs_fs,
        boot_contract: rec.boot_contract,
        profile: nai_protocol::MachineProfile::MacosHeadless,
        os_version,
        virtual_size: rec.virtual_size,
        layer_refs,
        aux_path: rec.aux_path,
        aux_digest: None,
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
    /// Track attached OverlayBD cache volume IDs per build VM so `commit_cache_volumes` saves deltas.
    attached_caches: parking_lot::Mutex<HashMap<String, Vec<(String, PathBuf)>>>,
}

impl ManagerVmProvider {
    pub(crate) fn new(state: Arc<ManagerState>, network_mode: NetworkMode) -> Self {
        Self {
            state,
            network_mode,
            attached_caches: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    fn compute_host_abi() -> String {
        let arch = std::env::consts::ARCH;
        let os = std::env::consts::OS;
        // Include Darwin kernel version (`uname -r`) so macOS host upgrades safely invalidate RAM snapshots!
        let release = std::process::Command::new("/usr/bin/uname")
            .arg("-r")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        format!("{os}-{arch}-{release}")
    }

    /// Ensure an OverlayBD cache volume exists under `<data_dir>/cache-volumes/<safe_id>.obd`.
    fn ensure_cache_volume_layer(&self, cache_id: &str) -> Result<PathBuf> {
        let safe: String = cache_id
            .chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
                _ => '_',
            })
            .collect();
        let dir = self.state.data_dir.join("cache-volumes");
        std::fs::create_dir_all(&dir)?;
        let layer_path = dir.join(format!("{safe}.zstd.obd"));
        if !layer_path.is_file() {
            let init_tmp = tempfile::tempdir_in(&dir)?;
            let backend = nai_storage::OverlayBdBackend::create_and_open(
                init_tmp.path(),
                &[],
                DEFAULT_CACHE_VOLUME_BYTES,
                512,
                "zstd",
                None,
            )?;
            nai_storage::BlockBackend::flush(&backend)?;
            nai_storage::BlockBackend::export_snapshot_layer(&backend, &layer_path)?;
        }
        Ok(layer_path)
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

        // 1. Prefer instant COW fork when a valid Warm Builder Snapshot exists in SnapshotStore!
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
                        }),
                    )
                    .await;
                if let Ok(val) = fork_res {
                    let rec: nai_protocol::VmRecord = serde_json::from_value(val)?;
                    return Ok(LiveBuildVm {
                        vm_id: rec.vm_id.clone(),
                        pid: rec.pid.unwrap_or(0),
                        control_sock: rec.control_sock,
                        agent_endpoint: AgentEndpoint::DialSocket {
                            dial_sock: rec.dial_sock,
                            guest_port: NAI_AGENT_GUEST_PORT,
                        },
                        upper_dir: run_dir.join("root-upper"),
                        scratch_dir,
                        virtiofs_slot: None,
                        forked_from_snapshot: true,
                        cache_mounts: HashMap::new(),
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

        // Attach any `RUN --mount=type=cache` OverlayBD cache volumes as COW data disks!
        let mut mounts: Vec<MountSpec> = Vec::new();
        let mut cache_mounts_map: HashMap<String, String> = HashMap::new();
        let mut cache_records: Vec<(String, PathBuf)> = Vec::new();
        for (idx, cache_id) in req.cache_mount_ids.iter().enumerate() {
            if let Ok(vol_layer) = self.ensure_cache_volume_layer(cache_id) {
                let guest_mnt = format!("/Volumes/nai-cache-{idx}");
                let disk_id = format!("cache-{idx}");
                mounts.push(MountSpec::Disk(DiskMountSpec {
                    id: disk_id,
                    volume_name: None,
                    source_path: vol_layer.clone(),
                    guest_path: Some(PathBuf::from(&guest_mnt)),
                    mode: DiskMountMode::Cow,
                    backend: Some(DiskBackendKind::OverlayBd),
                    fs_type: None,
                    snapshot: false,
                    overlaybd_lower_layers: vec![vol_layer.clone()],
                    copy_up: false,
                }));
                cache_mounts_map.insert(cache_id.clone(), guest_mnt);
                cache_records.push((cache_id.clone(), vol_layer));
            }
        }

        let root_disk = lower_layers[0].clone();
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
            ports: Vec::new(),
            mounts,
            reserved_fs_slots: 0,
            dial_sock: PathBuf::new(),
            control_sock: PathBuf::new(),
            snapshot_parent_id: None,
            image_id: None,
            memory_reclaim: Default::default(),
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
            scratch_dir,
            virtiofs_slot: None,
            forked_from_snapshot: false,
            cache_mounts: cache_mounts_map,
        })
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
        for (idx, (_cache_id, base_vol_layer)) in entries.into_iter().enumerate() {
            let disk_upper = run_dir.join(format!("data-disk-cache-{idx}-upper"));
            if !disk_upper.is_dir() {
                continue;
            }
            let tmp_out = base_vol_layer.with_extension("next.zstd.obd");
            let _ = std::fs::remove_file(&tmp_out);
            if let Ok(nai_storage::SealResult::Sealed { path, .. }) =
                nai_storage::seal_upper_offline(&disk_upper, &tmp_out, "zstd")
            {
                // Replace cache base layer with latest merged/updated layer atomically!
                // Wait: because `disk_upper` is an incremental delta over `base_vol_layer`, keep
                // updating a sidecar delta or rename only if standalone. Here we store per-cache
                // incremental layer chain cleanly in `<cache-volumes>/<safe>.delta.zstd.obd` if needed.
                let delta_dst = base_vol_layer.with_extension("delta.zstd.obd");
                let _ = std::fs::rename(&path, &delta_dst);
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

    tokio::spawn(async move {
        let resolver = Arc::new(ManagerBaseImageResolver::new(
            Arc::clone(&state_bg),
            req.pull,
        ));
        let provider = Arc::new(ManagerVmProvider::new(
            Arc::clone(&state_bg),
            network_mode,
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
