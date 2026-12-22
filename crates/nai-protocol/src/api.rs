//! Shared OpenAPI v1 (`~/.nai/nai.sock`) wire types for `nai-manager`, `nai-cli`, and Desktop GUI.

use crate::{
    BootContractKind, ImageKind, ImageLineage, ImageRuntimeConfig, LayerRef, MachineProfile,
    RootfsFsKind, SnapshotCommitMode, VmState,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event_type: String,
    pub resource_type: String,
    pub resource_id: String,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemInfo {
    pub version: String,
    pub pid: u32,
    pub arch: String,
    pub os: String,
    pub page_size: u64,
    pub data_dir: String,
    pub socket_path: String,
    pub proxy_addr: String,
    pub vms_running: usize,
    pub vms_total: usize,
    pub images_total: usize,
    pub snapshots_total: usize,
    pub volumes_total: usize,
    pub lazy_cache_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String, // "ok" | "warn" | "error"
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub arch: String,
    pub os: String,
    pub data_dir: String,
    pub socket_path: String,
    pub page_size: u64,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskKind {
    #[serde(rename = "image.pull")]
    ImagePull,
    #[serde(rename = "image.push")]
    ImagePush,
    #[serde(rename = "image.materialize")]
    ImageMaterialize,
    #[serde(rename = "image.import_raw")]
    ImageImportRaw,
    #[serde(rename = "image.import_ipsw")]
    ImageImportIpsw,
    #[serde(rename = "image.build")]
    ImageBuild,
    #[serde(rename = "snapshot.promote")]
    SnapshotPromote,
    #[serde(rename = "gc")]
    Gc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAccepted {
    pub task_id: String,
}

/// Per-layer transfer progress for Docker-style multi-line progress rendering.
/// `state` is one of `waiting`, `hashing`, `downloading`, `uploading`, `cached`, `lazy`,
/// `done`, `failed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLayerProgress {
    /// Layer display label (e.g. `aux.img`, `layer-0.obd`).
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Position in the manifest layer order (0-based).
    #[serde(default)]
    pub index: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    #[serde(default)]
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaskInfo {
    pub task_id: String,
    pub kind: TaskKind,
    pub status: TaskStatus,
    pub progress: f32,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub bytes_done: Option<u64>,
    #[serde(default)]
    pub bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<TaskLayerProgress>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<String>,
    pub created_at_unix_ms: u64,
    #[serde(default)]
    pub finished_at_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerBitmapSummary {
    pub digest: String,
    pub total_blocks: u64,
    pub cached_blocks: u64,
    pub block_size: u64,
    pub buckets: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImageLayerSummary {
    pub index: usize,
    pub role: String,
    pub digest: String,
    pub path: String,
    pub remote_compressed_bytes: u64,
    pub local_cached_bytes: u64,
    pub cache_ratio: f32,
    pub is_lazy: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImageDetail {
    pub image_id: String,
    #[serde(default)]
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub oci_reference: Option<String>,
    #[serde(default)]
    pub oci_digest: Option<String>,
    pub backend: String,
    pub root_path: String,
    pub virtual_size_bytes: u64,
    pub remote_compressed_bytes: u64,
    pub local_cached_bytes: u64,
    pub cache_ratio: f32,
    pub is_lazy: bool,
    pub layers: Vec<ImageLayerSummary>,
    #[serde(default)]
    pub aux_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_block_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_prefetch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_path: Option<String>,
    #[serde(default, flatten)]
    pub lineage: ImageLineage,
    #[serde(default)]
    pub ecid: Option<u64>,
    #[serde(default)]
    pub boot_args: Option<String>,
    #[serde(default)]
    pub profile: MachineProfile,
    #[serde(default)]
    pub image_kind: ImageKind,
    #[serde(default)]
    pub rootfs_fs: RootfsFsKind,
    #[serde(default)]
    pub boot_contract: BootContractKind,
    #[serde(default)]
    pub layer_refs: Vec<LayerRef>,
    #[serde(default)]
    pub runtime_config: ImageRuntimeConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_snapshot_id: Option<String>,
    pub created_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePullRequest {
    pub reference: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub lazy: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortEndpoint {
    pub host_ip: String,
    pub host_port: u16,
    pub guest_port: u16,
    pub proxy_url: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VmMemoryMetrics {
    pub allocated_bytes: u64,
    pub host_rss_bytes: u64,
    pub cow_shared_bytes: u64,
    pub cow_dirty_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VmStorageMetrics {
    pub upper_disk_bytes: u64,
    pub lazy_cache_hit_bytes: u64,
    pub lazy_cache_miss_bytes: u64,
    pub lazy_cache_hits: u64,
    pub lazy_cache_misses: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VmMetricsSample {
    pub timestamp_ms: u64,
    pub cpu_percent: f32,
    pub memory: VmMemoryMetrics,
    pub storage: VmStorageMetrics,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub layer_depth: u32,
    pub commit_state: SnapshotCommitMode,
    pub durable: bool,
    pub profile: MachineProfile,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub ram_size_bytes: u64,
    pub disk_size_bytes: u64,
    pub total_size_bytes: u64,
    pub leased: bool,
    pub lease_holders: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_abi: Option<String>,
    pub created_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTreeVmNode {
    pub vm_id: String,
    pub name: String,
    pub state: VmState,
    pub parent_snapshot: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTree {
    pub snapshots: Vec<SnapshotSummary>,
    pub vms: Vec<SnapshotTreeVmNode>,
}

/// Response from `POST /v1/build/contexts` (tarball context upload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildContextUploadResp {
    pub context_id: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Request body for `POST /v1/build` (unified local UDS & cluster `nai-gateway` build API).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildRequest {
    /// Context id returned by `POST /v1/build/contexts` (for remote/tarball upload),
    /// OR omitted when `context_path` is provided for local zero-copy `virtio-fs` builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Local host directory path for zero-copy `virtio-fs` builds over local `~/.nai/nai.sock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_path: Option<String>,
    /// Relative path to Dockerfile inside context (defaults to `"Dockerfile"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<String>,
    /// Optional inline Dockerfile content (overrides `dockerfile` path when provided).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile_inline: Option<String>,
    /// Output image tags (`-t`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Build-time arguments (`--build-arg KEY=VAL`).
    #[serde(default)]
    pub build_args: std::collections::BTreeMap<String, String>,
    /// Optional target stage name (`--target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Disable build cache lookup (`--no-cache`).
    #[serde(default)]
    pub no_cache: bool,
    /// Always pull latest remote base image before building (`--pull`).
    #[serde(default)]
    pub pull: bool,
    /// Optional build VM vCPU override (`--cpus`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    /// Optional build VM RAM MiB override (`--memory`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    /// Override # nai-compression for new layers (zstd, lz4, raw; aliases compressed, none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    /// Capture a clean standalone warm snapshot of the final output image at build completion
    /// (`--snapshot`; defaults to `false` so builds emit `.obd` disk layers only).
    #[serde(default)]
    pub save_warm_snapshot: bool,
    /// Optional network mode for build VM (`--network`, default `"nat"`, or `"none"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_mode: Option<String>,
    /// Optional per-RUN step timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_timeout_secs: Option<u64>,
    /// Merge all newly built delta layers into a single clean layer (`--squash`).
    #[serde(default)]
    pub squash: bool,
    /// Retain the temporary build VM on failure for debugging (`--keep-failed-vm`).
    #[serde(default)]
    pub keep_failed_vm: bool,
    /// Explicitly capture the build VM's modified `aux.raw` (NVRAM / LocalPolicy) into the output
    /// image (`--capture-aux`). Defaults to `false` so derived images inherit and deduplicate
    /// `FROM`'s `aux.img` blob cleanly.
    #[serde(default)]
    pub capture_aux: bool,
    /// Explicitly disable inheriting the base image's Startup Manifest into the built image
    /// (`--no-startup-manifest`). Defaults to `false` (inherits automatically).
    #[serde(default)]
    pub no_startup_manifest: bool,
    /// Optional orthogonal custom kernel override (registered kernel name like `"naios"` or path to
    /// a `.im4p` kernelcache). Attached as a detached non-disk `kernel` OCI layer without
    /// invalidating upstream disk Stage BuildCache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    /// Ephemeral build secrets (`id -> base64 bytes`) used ONLY in-memory for `RUN --mount=type=secret`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub secrets: std::collections::BTreeMap<String, String>,
    /// Push built tag(s) directly from the builder Mac node to the target OCI registry before
    /// emitting `BuildEvent::Done` (aligned with `aenv build` & BuildKit `push=true`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub push: bool,
    /// Optional ephemeral registry username forwarded for server-side `--push` (never persisted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_username: Option<String>,
    /// Optional ephemeral registry password forwarded for server-side `--push` (never persisted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_password: Option<String>,
}

impl Default for BuildRequest {
    fn default() -> Self {
        Self {
            context_id: None,
            context_path: None,
            dockerfile: None,
            dockerfile_inline: None,
            tags: Vec::new(),
            build_args: std::collections::BTreeMap::new(),
            target: None,
            no_cache: false,
            pull: false,
            cpus: None,
            memory_mib: None,
            compression: None,
            save_warm_snapshot: false,
            network_mode: None,
            step_timeout_secs: None,
            squash: false,
            keep_failed_vm: false,
            capture_aux: false,
            no_startup_manifest: false,
            kernel: None,
            secrets: std::collections::BTreeMap::new(),
            push: false,
            push_username: None,
            push_password: None,
        }
    }
}

/// Summary emitted in the terminal `BuildEvent::Done` SSE frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSummary {
    pub build_id: String,
    pub image_names: Vec<String>,
    pub layer_count: usize,
    pub cache_hits: usize,
    pub steps_executed: usize,
    pub total_duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_snapshot_id: Option<String>,
}

/// Real-time Server-Sent Event payload streamed from `POST /v1/build`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BuildEvent {
    Started {
        build_id: String,
        total_steps: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage: Option<String>,
    },
    StepStart {
        step_index: usize,
        total_steps: usize,
        stage: String,
        instruction: String,
    },
    StepCached {
        step_index: usize,
        cache_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        layer_digest: Option<String>,
    },
    StepLog {
        step_index: usize,
        stream: String, // "stdout" | "stderr" | "system"
        data: String,
    },
    /// Coarse phase progress for slow, non-`RUN` work (base image pull, builder VM boot,
    /// `COPY` staging upload, layer seal, warm snapshot, push) so `nai build --progress=tty`
    /// never sits silently for minutes. Purely additive: older clients ignore unknown events.
    StepProgress {
        step_index: usize,
        /// Phase identifier: `base` | `vm` | `copy` | `seal` | `snapshot` | `push`.
        phase: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bytes_done: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bytes_total: Option<u64>,
        /// True when the phase finished (either successfully or as the terminal update).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        done: bool,
    },
    StepSeal {
        step_index: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        layer_digest: Option<String>,
        size_bytes: u64,
        empty: bool,
        duration_ms: u64,
    },
    StepDone {
        step_index: usize,
        duration_ms: u64,
        cached: bool,
    },
    Warning {
        message: String,
    },
    Done {
        summary: BuildSummary,
    },
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step_index: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kept_vm_id: Option<String>,
    },
}

/// Request body for `POST /v1/builder/prune`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderPruneRequest {
    /// Prune all unreferenced build cache entries (not just dangling/stale ones).
    #[serde(default)]
    pub all: bool,
    /// Optional target maximum cache size in bytes (LRU eviction until below budget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_storage_bytes: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Response from `POST /v1/builder/prune`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderPruneReport {
    pub dry_run: bool,
    pub entries_removed: usize,
    pub layers_removed: usize,
    pub bytes_reclaimed: u64,
    pub active_leases_skipped: usize,
}

/// Request body for `POST /v1/volumes/prune`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumePruneRequest {
    /// When false (default, matching Docker Engine 23+), prune only unreferenced anonymous volumes.
    /// When true (`--all`), prune all unreferenced volumes (including named volumes).
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub dry_run: bool,
}

/// Response from `POST /v1/volumes/prune`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumePruneReport {
    pub dry_run: bool,
    pub volumes_removed: Vec<String>,
    pub bytes_reclaimed: u64,
}
