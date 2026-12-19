//! Shared OpenAPI v1 (`~/.nai/nai.sock`) wire types for `nai-manager`, `nai-cli`, and Desktop GUI.

use crate::{MachineProfile, SnapshotCommitMode, VmState};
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
    #[serde(default)]
    pub ecid: Option<u64>,
    #[serde(default)]
    pub boot_args: Option<String>,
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
