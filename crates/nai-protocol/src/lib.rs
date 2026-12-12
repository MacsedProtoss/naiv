//! Shared protocol, configuration, manifest, and JSON-RPC types for `nai`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const PROTOCOL_VERSION: u32 = 1;
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const MAX_SNAPSHOT_LAYER_DEPTH: u32 = 32;
pub const MAX_SNAPSHOT_LAYERS: usize = 32;
pub const APPLE_SILICON_PAGE_SIZE: u64 = 16 * 1024;
pub const GUEST_FIXED_IP: &str = "10.0.2.15";
pub const GUEST_GATEWAY_IP: &str = "10.0.2.2";
pub const GUEST_DNS_IP: &str = "10.0.2.3";
pub const GUEST_FIXED_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

// vmapple / Ambrosia 0.1.3 physical address map
pub const FIRMWARE_BASE: u64 = 0x0010_0000;
pub const FIRMWARE_SIZE: u64 = 0x0010_0000;
pub const CONFIG_BLOCK_BASE: u64 = 0x0040_0000;
pub const CONFIG_BLOCK_SIZE: u64 = 0x0001_0000;
pub const DMA_DOORBELL_BASE: u64 = 0x004f_fff8;
pub const DMA_DOORBELL_SIZE: u64 = 0x0000_0008;
pub const GIC_DIST_BASE: u64 = 0x1000_0000;
pub const GIC_REDIST_BASE: u64 = 0x1001_0000;
pub const GIC_MSI_BASE: u64 = 0x1fff_0000;
pub const GIC_MSI_SIZE: u64 = 0x0001_0000;
pub const PL011_BASE: u64 = 0x2001_0000;
pub const PL011_SIZE: u64 = 0x0001_0000;
pub const PL031_BASE: u64 = 0x2005_0000;
pub const PL031_SIZE: u64 = 0x0000_1000;
pub const GPIO_BASE: u64 = 0x2006_0000;
pub const GPIO_SIZE: u64 = 0x0000_1000;
pub const PVPANIC_BASE: u64 = 0x2007_0000;
pub const PVPANIC_SIZE: u64 = 0x0000_0002;
pub const BDIF_BASE: u64 = 0x3000_0000;
pub const BDIF_SIZE: u64 = 0x0020_0000;
pub const APV_GFX_BASE: u64 = 0x3020_0000;
pub const APV_GFX_SIZE: u64 = 0x0001_0000;
pub const APV_IOSFC_BASE: u64 = 0x3021_0000;
pub const APV_IOSFC_SIZE: u64 = 0x0001_0000;
pub const VMAPPLE_AES0_BASE: u64 = 0x3022_0000;
pub const VMAPPLE_AES1_BASE: u64 = 0x3023_0000;
pub const VMAPPLE_AES_SIZE: u64 = 0x0000_4000;
pub const AVP_RTC_BASE: u64 = 0x3024_0000;
pub const AVP_RTC_SIZE: u64 = 0x0000_1000;
pub const AVP_SEALED_REGS_BASE: u64 = 0x3027_0000;
pub const AVP_SEALED_REGS_SIZE: u64 = 0x0000_1000;
pub const PCIE_ECAM_BASE: u64 = 0x4000_0000;
pub const PCIE_ECAM_SIZE: u64 = 0x1000_0000;
pub const PCIE_MMIO_BASE: u64 = 0x5000_0000;
pub const RAM_BASE_GPA: u64 = 0x1_0000_0000;

/// Nai Ambrosia config-block extension at `CONFIG_BLOCK_BASE + 0x0f00` (`"NAIG"`).
/// When written by `nai-machine` for `MachineProfile::MacosGui`, patched Ambrosia
/// preserves `/arm-io/gfx` and `/arm-io/iosurface-mapper` in the macOS DeviceTree.
pub const NAI_CFG_GPU_MAGIC_OFFSET: usize = 0x0f00;
pub const NAI_CFG_GPU_MAGIC: u32 = 0x4e41_4947;

/// First-class VM machine profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MachineProfile {
    /// Headless macOS/Darwin VM without GPU or WindowServer.
    MacosHeadless,
    /// GUI macOS VM with upstream `reims-vgpu` acceleration (M2).
    MacosGui,
}

impl Default for MachineProfile {
    fn default() -> Self {
        Self::MacosHeadless
    }
}

/// Guest boot strategy — runtime is agnostic to guest SIP/SSV/kernel/userspace provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum BootMode {
    /// Boot via Ambrosia 0.1.3 firmware on the `vmapple` layout.
    /// Compatible with stock SIP-on macOS, SIP-off stripped macOS, and custom kernelcaches.
    Ambrosia {
        firmware_path: PathBuf,
        #[serde(default)]
        boot_args: Option<String>,
        /// Optional ECID (must match the Auxiliary Storage image's ECID).
        #[serde(default)]
        ecid: Option<u64>,
    },
    /// Reserved for direct custom XNU / Darwin kernel boot without full firmware stack (M4).
    DirectKernel {
        kernel_path: PathBuf,
        #[serde(default)]
        dtb_path: Option<PathBuf>,
        #[serde(default)]
        initrd_path: Option<PathBuf>,
        #[serde(default)]
        boot_args: Option<String>,
    },
}

/// Storage backend selection for guest block devices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskBackendKind {
    /// Raw file + APFS `clonefile` + dirty bitmap (bring-up & baseline).
    RawApfs,
    /// In-process `overlaybd-darwin` (`obd-core-adapter::BlockImage`).
    OverlayBd,
}

impl Default for DiskBackendKind {
    fn default() -> Self {
        Self::OverlayBd
    }
}

/// Inbound networking exposure mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum NetworkMode {
    /// Mode A (default, rootless): `nai-manager` dynamic reverse proxy (`*.localhost`, `/proxy`, `HTTP CONNECT`).
    DynamicProxy,
    /// Mode B (optional privileged `nai-netd`): `utun` 1:1 NAT giving the VM a host-routable private IP.
    UtunNat { host_ip: String },
}

impl Default for NetworkMode {
    fn default() -> Self {
        Self::DynamicProxy
    }
}

/// Dual-path snapshot commit semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotCommitMode {
    /// Fast local hot-fork snapshot: fsynced read-only layers, skips heavy digests.
    Sealed,
    /// Fully verified durable snapshot: SHA-256 digests, `F_FULLFSYNC`, atomic rename.
    Committed,
}

/// Maximum UTF-8 byte length of a VirtIO-FS mount tag (per VirtIO 1.2 §5.11.4).
pub const MAX_VIRTIO_FS_TAG_LEN: usize = 36;
/// Maximum ASCII byte length of a VirtIO-BLK serial (`VIRTIO_BLK_ID_BYTES`).
pub const MAX_VIRTIO_BLK_SERIAL_LEN: usize = 20;
/// Prefix for pre-allocated rebindable VirtIO-FS PCIe slots (`nai-slot-0`, ...).
pub const RESERVED_FS_SLOT_PREFIX: &str = "nai-slot-";

/// FUSE metadata & data caching mode for `virtio-fs` mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FsCacheMode {
    /// Short TTL (1s) + READDIRPLUS, no `FOPEN_KEEP_CACHE`. Default for `:rw` mounts.
    Auto,
    /// Long TTL (60s) + `FOPEN_KEEP_CACHE`. Default for `:ro` mounts (e.g. `/Applications/xxx.app:ro`).
    Always,
    /// Zero TTL (0s) for strict immediate host<->guest visibility.
    None,
}

impl Default for FsCacheMode {
    fn default() -> Self {
        Self::Auto
    }
}

/// Extended attribute (`xattr`) forwarding policy for `virtio-fs` mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FsXattrMode {
    /// Forward all host xattrs faithfully (default).
    On,
    /// Forward all xattrs except hide `com.apple.quarantine` on read (ideal for `:ro` host `.app` bundles).
    NoQuarantine,
    /// Disable xattr reads/writes (`ENOTSUP` / empty list).
    Off,
}

impl Default for FsXattrMode {
    fn default() -> Self {
        Self::On
    }
}

/// Access / COW isolation mode for attached data `virtio-blk` disks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskMountMode {
    /// Direct host-file read/write with advisory `flock(LOCK_EX | LOCK_NB)`.
    Direct,
    /// Read-only (`VIRTIO_BLK_F_RO`) with shared `flock(LOCK_SH | LOCK_NB)`, shareable across VMs/forks.
    ReadOnly,
    /// Per-VM copy-on-write clone (OverlayBD upper stack for `.obd`, APFS `clonefile(2)` for raw images).
    Cow,
}

impl Default for DiskMountMode {
    fn default() -> Self {
        Self::Direct
    }
}

/// Host directory (or `.app` bundle) bind mount exposed via `virtio-fs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindMountSpec {
    /// VirtIO-FS tag (`1..=36` ASCII/UTF-8 bytes, e.g. `workspace` or `nai-slot-0`).
    pub tag: String,
    /// Host directory path (including `.app` bundles).
    pub host_path: PathBuf,
    /// Target mountpoint inside the guest (e.g. `/workspace` or `/Applications/Foo.app`).
    pub guest_path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    /// Optional explicit FUSE cache mode; `None` resolves to `Always` when `read_only`, else `Auto`.
    #[serde(default)]
    pub cache: Option<FsCacheMode>,
    #[serde(default)]
    pub xattr: FsXattrMode,
}

impl BindMountSpec {
    pub fn effective_cache_mode(&self) -> FsCacheMode {
        self.cache.unwrap_or(if self.read_only {
            FsCacheMode::Always
        } else {
            FsCacheMode::Auto
        })
    }
}

/// Extra data disk attached via standard VirtIO-BLK (`0x1af4:0x1042`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskMountSpec {
    /// Stable VirtIO-BLK serial (`1..=20` ASCII bytes) used to correlate `/dev/diskN` in guest.
    pub id: String,
    /// Host image path (`.raw`/`.img` or `.obd`).
    pub source_path: PathBuf,
    /// Optional target mountpoint inside the guest (`None` = attach block device without auto-mount).
    #[serde(default)]
    pub guest_path: Option<PathBuf>,
    /// Optional explicit backend (`None` auto-detects `.obd` -> `OverlayBd`, else `RawApfs`).
    #[serde(default)]
    pub backend: Option<DiskBackendKind>,
    #[serde(default)]
    pub mode: DiskMountMode,
    /// Opt-in inclusion in VM snapshots (`false` = external volume semantics).
    #[serde(default)]
    pub snapshot: bool,
    /// Optional filesystem type (`apfs`, `hfs`, `msdos`) to format blank disks when RW.
    #[serde(default)]
    pub fs_type: Option<String>,
    /// Additional lower OverlayBD layers (bottom to top) populated on fork/restore of snapshotted disks.
    #[serde(default)]
    pub overlaybd_lower_layers: Vec<PathBuf>,
}

impl DiskMountSpec {
    pub fn effective_backend(&self) -> DiskBackendKind {
        self.backend
            .unwrap_or_else(|| detect_disk_backend(&self.source_path))
    }
}

/// Unified Docker-style mount specification (`-v` / `--mount`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum MountSpec {
    Bind(BindMountSpec),
    Disk(DiskMountSpec),
}

/// Per-instance launch configuration passed from `nai-manager` (or CLI) to `nai-vmm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmConfig {
    pub vm_id: String,
    pub name: String,
    #[serde(default)]
    pub profile: MachineProfile,
    pub boot_mode: BootMode,
    pub cpus: u32,
    pub memory_mib: u64,
    #[serde(default)]
    pub disk_backend: DiskBackendKind,
    pub root_disk: PathBuf,
    #[serde(default)]
    pub aux_disk: Option<PathBuf>,
    /// Optional OverlayBD read-only lower layers (bottom to top) when using `OverlayBd`.
    #[serde(default)]
    pub overlaybd_lower_layers: Vec<PathBuf>,
    /// Optional OverlayBD writable upper directory.
    #[serde(default)]
    pub overlaybd_upper_dir: Option<PathBuf>,
    /// Optional registered image name/id.
    #[serde(default)]
    pub image_id: Option<String>,
    /// Optional snapshot id to restore/fork from instead of cold booting.
    #[serde(default)]
    pub snapshot_parent_id: Option<String>,
    /// Optional snapshot directory to restore/fork from instead of cold booting.
    #[serde(default)]
    pub restore_from: Option<PathBuf>,
    #[serde(default)]
    pub network_mode: NetworkMode,
    #[serde(default)]
    pub serial_log: Option<PathBuf>,
    pub control_sock: PathBuf,
    pub dial_sock: PathBuf,
    #[serde(default)]
    pub vsock_sock: Option<PathBuf>,
    /// Inherited shared-flock lease file descriptors (passed across `exec` by `nai-manager`).
    #[serde(default)]
    pub inherited_lease_fds: Vec<i32>,
    /// Virtual display width in pixels when `profile == MachineProfile::MacosGui` (default 1280).
    #[serde(default)]
    pub display_width: Option<u32>,
    /// Virtual display height in pixels when `profile == MachineProfile::MacosGui` (default 800).
    #[serde(default)]
    pub display_height: Option<u32>,
    /// Host directory (`virtio-fs`) and data disk (`virtio-blk`) mounts.
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    /// Number of pre-allocated unmounted `virtio-fs` slots (`nai-slot-0..N-1`) for dynamic COW fork rebinding.
    #[serde(default)]
    pub reserved_fs_slots: u8,
}

/// Snapshot disk layer artifact metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotArtifact {
    pub backend: DiskBackendKind,
    /// Relative path inside the snapshot directory (or OverlayBD layer blob path).
    pub relative_path: String,
    pub virtual_size: u64,
    pub logical_block_size: u32,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Base lower OverlayBD layer paths (e.g. `base.obd`) below the snapshot chain.
    #[serde(default)]
    pub base_lower_layers: Vec<PathBuf>,
}

/// Snapshot artifact for an opt-in (`snapshot = true`) data disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDiskSnapshotArtifact {
    pub id: String,
    pub disk_artifact: DiskSnapshotArtifact,
}

/// Frozen mount PCIe slot kind recorded in `SnapshotManifest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MountSlotKind {
    VirtioFs,
    VirtioBlk,
}

/// Frozen PCIe mount slot metadata preserved across snapshot/fork so slot order stays identical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMountSlot {
    pub dev_index: u8,
    pub kind: MountSlotKind,
    pub tag_or_id: String,
    #[serde(default)]
    pub host_path: Option<PathBuf>,
    #[serde(default)]
    pub guest_path: Option<PathBuf>,
    #[serde(default)]
    pub capacity_bytes: Option<u64>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub reserved: bool,
    #[serde(default)]
    pub mode: Option<DiskMountMode>,
    #[serde(default)]
    pub snapshot_disk: bool,
    #[serde(default)]
    pub backend: Option<DiskBackendKind>,
    #[serde(default)]
    pub fs_type: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub cache: Option<FsCacheMode>,
    #[serde(default)]
    pub xattr: FsXattrMode,
}

/// Snapshot metadata stored as `<snapshot_dir>/manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub schema_version: u32,
    pub snapshot_id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    /// 0 for base full-RAM snapshot; 1..=32 for incremental delta layers.
    pub layer_depth: u32,
    pub commit_state: SnapshotCommitMode,
    pub published: bool,
    pub durable: bool,
    pub boot_session_uuid: String,
    pub created_at_unix_ms: u64,
    pub profile: MachineProfile,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub page_size: u64,
    /// Relative filename of RAM payload (`ram.base` or `ram.delta`).
    pub ram_file: String,
    /// Relative filename of `VMACRNG1` range table (present for incremental deltas).
    #[serde(default)]
    pub ranges_file: Option<String>,
    #[serde(default)]
    pub aux_file: Option<String>,
    pub vmstate_file: String,
    pub disk_artifact: DiskSnapshotArtifact,
    #[serde(default)]
    pub sha256_digests: BTreeMap<String, String>,
    /// Opt-in snapshotted data disk artifacts.
    #[serde(default)]
    pub data_disks: Vec<DataDiskSnapshotArtifact>,
    /// Frozen PCIe mount slot table (`virtio-blk` data disks + `virtio-fs` explicit & reserved slots).
    #[serde(default)]
    pub mount_slots: Vec<SnapshotMountSlot>,
}

/// In-guest mount directive executed by `nai-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AgentMountKind {
    VirtioFs {
        tag: String,
        #[serde(default)]
        uid: Option<u32>,
        #[serde(default)]
        gid: Option<u32>,
    },
    VirtioBlk {
        serial: String,
        #[serde(default)]
        fs_type: Option<String>,
    },
}

/// Single mount target pushed to `nai-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMountDirective {
    #[serde(flatten)]
    pub kind: AgentMountKind,
    #[serde(default)]
    pub guest_path: Option<PathBuf>,
    #[serde(default)]
    pub read_only: bool,
}

/// Guest identity, clock, and mount refresh payload pushed via `nai-agent` right after COW fork resume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeContext {
    pub sandbox_id: String,
    pub epoch: u64,
    pub host_time_ns: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<AgentMountDirective>,
    #[serde(default)]
    pub unmount_paths: Vec<PathBuf>,
}

/// Registered guest image in `nai-manager`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub name: String,
    pub backend: DiskBackendKind,
    pub root_path: PathBuf,
    #[serde(default)]
    pub aux_path: Option<PathBuf>,
    #[serde(default)]
    pub kernel_path: Option<PathBuf>,
    #[serde(default)]
    pub boot_args: Option<String>,
    pub virtual_size: u64,
    pub created_at_unix_ms: u64,
}

/// Live VM instance summary tracked by `nai-manager`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRecord {
    pub vm_id: String,
    pub name: String,
    pub profile: MachineProfile,
    pub state: VmState,
    pub pid: Option<u32>,
    pub cpus: u32,
    pub memory_mib: u64,
    pub dial_sock: PathBuf,
    pub control_sock: PathBuf,
    pub network_mode: NetworkMode,
    #[serde(default)]
    pub parent_snapshot: Option<String>,
    pub created_at_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmState {
    Created,
    Running,
    Paused,
    Stopped,
    Failed,
}

/// Garbage collection report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub scanned: usize,
    pub live_leased: Vec<String>,
    pub referenced_by_child: Vec<String>,
    pub reclaimed: Vec<String>,
    pub bytes_reclaimed: u64,
}

/// JSON-RPC request envelope used over UDS between `nai-cli`, `nai-manager`, and `nai-vmm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// JSON-RPC response envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl RpcResponse {
    pub fn ok(id: u64, result: serde_json::Value) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: u64, code: i32, message: impl Into<String>) -> Self {
        Self {
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

// ============================================================================
// Mount Flag Parsers, Tag/ID Sanitizers & Hardware Budget Validators
// ============================================================================

/// Detect default block backend from file extension (`.obd` -> `OverlayBd`, else `RawApfs`).
pub fn detect_disk_backend(path: &std::path::Path) -> DiskBackendKind {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("obd") => DiskBackendKind::OverlayBd,
        _ => DiskBackendKind::RawApfs,
    }
}

fn is_disk_image_extension(path: &std::path::Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("raw" | "img" | "obd" | "dmg" | "iso")
    )
}

fn fnv1a_32(input: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in input {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Sanitize an arbitrary string/path stem into a valid `1..=max_len` ASCII VirtIO tag or serial.
fn sanitize_ascii_id(raw: &str, max_len: usize, fallback_seed: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        let valid = ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-';
        if valid {
            out.push(ch.to_ascii_lowercase());
            last_dash = ch == '-';
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out = format!("mnt-{:08x}", fnv1a_32(fallback_seed.as_bytes()));
    }
    if out.len() > max_len {
        let suffix = format!("-{:06x}", fnv1a_32(fallback_seed.as_bytes()) & 0x00ff_ffff);
        let prefix_len = max_len.saturating_sub(suffix.len());
        let mut prefix = out[..prefix_len].trim_end_matches('-').to_string();
        if prefix.is_empty() {
            prefix.push('m');
        }
        out = format!("{prefix}{suffix}");
    }
    out
}

/// Derive a safe `1..=36` byte ASCII VirtIO-FS tag from a guest/host path.
pub fn sanitize_virtiofs_tag(raw: &str, seed: &str) -> String {
    sanitize_ascii_id(raw, MAX_VIRTIO_FS_TAG_LEN, seed)
}

/// Derive a safe `1..=20` byte ASCII VirtIO-BLK serial from a path or label.
pub fn sanitize_disk_id(raw: &str, seed: &str) -> String {
    sanitize_ascii_id(raw, MAX_VIRTIO_BLK_SERIAL_LEN, seed)
}

/// Validate a VirtIO-FS tag (`1..=36` UTF-8 bytes, safe ASCII subset, no NUL/whitespace).
pub fn validate_virtiofs_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > MAX_VIRTIO_FS_TAG_LEN {
        return Err(format!(
            "virtio-fs tag {:?} must be 1..={MAX_VIRTIO_FS_TAG_LEN} bytes",
            tag
        ));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "virtio-fs tag {:?} may only contain [A-Za-z0-9._-]",
            tag
        ));
    }
    Ok(())
}

/// Validate a VirtIO-BLK data disk serial (`1..=20` printable ASCII bytes).
pub fn validate_disk_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_VIRTIO_BLK_SERIAL_LEN {
        return Err(format!(
            "virtio-blk disk id {:?} must be 1..={MAX_VIRTIO_BLK_SERIAL_LEN} bytes",
            id
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "virtio-blk disk id {:?} may only contain [A-Za-z0-9._-]",
            id
        ));
    }
    Ok(())
}

fn parse_cache_mode(s: &str) -> Result<FsCacheMode, String> {
    match s {
        "auto" => Ok(FsCacheMode::Auto),
        "always" => Ok(FsCacheMode::Always),
        "none" => Ok(FsCacheMode::None),
        _ => Err(format!(
            "invalid cache mode {:?} (expected auto|always|none)",
            s
        )),
    }
}

fn parse_xattr_mode(s: &str) -> Result<FsXattrMode, String> {
    match s {
        "on" | "true" => Ok(FsXattrMode::On),
        "no-quarantine" => Ok(FsXattrMode::NoQuarantine),
        "off" | "false" => Ok(FsXattrMode::Off),
        _ => Err(format!(
            "invalid xattr mode {:?} (expected on|no-quarantine|off)",
            s
        )),
    }
}

fn parse_disk_mode(s: &str) -> Result<DiskMountMode, String> {
    match s {
        "direct" | "rw" => Ok(DiskMountMode::Direct),
        "ro" | "readonly" | "read-only" => Ok(DiskMountMode::ReadOnly),
        "cow" => Ok(DiskMountMode::Cow),
        _ => Err(format!(
            "invalid disk mode {:?} (expected direct|ro|cow)",
            s
        )),
    }
}

fn parse_backend_kind(s: &str) -> Result<DiskBackendKind, String> {
    match s {
        "raw-apfs" | "raw" => Ok(DiskBackendKind::RawApfs),
        "overlaybd" | "obd" => Ok(DiskBackendKind::OverlayBd),
        _ => Err(format!(
            "invalid disk backend {:?} (expected raw-apfs|overlaybd)",
            s
        )),
    }
}

/// Parse Docker-style `-v SRC:DST[:OPT,OPT,...]` mount syntax.
///
/// Preserves spaces inside host/guest paths (e.g. `"/Applications/Visual Studio Code.app:/Applications/Visual Studio Code.app:ro"`).
pub fn parse_volume_flag(spec: &str) -> Result<MountSpec, String> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() < 2 {
        return Err(format!(
            "invalid -v spec {:?}: expected SRC:DST[:OPTIONS]",
            spec
        ));
    }
    let src_str = parts[0].trim();
    let dst_str = parts[1].trim();
    let opts_str = parts.get(2).copied().unwrap_or("");
    if src_str.is_empty() || dst_str.is_empty() {
        return Err(format!(
            "invalid -v spec {:?}: source and destination paths must be non-empty",
            spec
        ));
    }
    if !dst_str.starts_with('/') {
        return Err(format!(
            "invalid -v spec {:?}: guest mount path must be absolute",
            spec
        ));
    }

    let src = PathBuf::from(src_str);
    let dst = PathBuf::from(dst_str);

    let mut read_only = false;
    let mut disk_mode: Option<DiskMountMode> = None;
    let mut snapshot = false;
    let mut explicit_tag: Option<String> = None;
    let mut explicit_id: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut cache: Option<FsCacheMode> = None;
    let mut xattr = FsXattrMode::On;
    let mut backend: Option<DiskBackendKind> = None;
    let mut fs_type: Option<String> = None;
    let mut disk_only_opt_seen = false;

    if !opts_str.is_empty() {
        for tok in opts_str.split(',').filter(|t| !t.is_empty()) {
            match tok {
                "ro" | "readonly" => {
                    read_only = true;
                    disk_mode = Some(DiskMountMode::ReadOnly);
                }
                "rw" => {
                    read_only = false;
                    disk_mode = Some(DiskMountMode::Direct);
                }
                "cow" => {
                    disk_mode = Some(DiskMountMode::Cow);
                    disk_only_opt_seen = true;
                }
                "direct" => {
                    disk_mode = Some(DiskMountMode::Direct);
                    disk_only_opt_seen = true;
                }
                "snapshot" => {
                    snapshot = true;
                    disk_only_opt_seen = true;
                }
                "no-quarantine" => {
                    xattr = FsXattrMode::NoQuarantine;
                }
                kv => {
                    let Some((k, v)) = kv.split_once('=') else {
                        return Err(format!("unknown -v mount option {:?}", tok));
                    };
                    match k {
                        "tag" => explicit_tag = Some(v.to_string()),
                        "id" => {
                            explicit_id = Some(v.to_string());
                            disk_only_opt_seen = true;
                        }
                        "uid" => {
                            uid = Some(
                                v.parse::<u32>()
                                    .map_err(|_| format!("invalid uid {:?}", v))?,
                            );
                        }
                        "gid" => {
                            gid = Some(
                                v.parse::<u32>()
                                    .map_err(|_| format!("invalid gid {:?}", v))?,
                            );
                        }
                        "cache" => cache = Some(parse_cache_mode(v)?),
                        "xattr" => xattr = parse_xattr_mode(v)?,
                        "mode" => {
                            let m = parse_disk_mode(v)?;
                            disk_mode = Some(m);
                            if m == DiskMountMode::ReadOnly {
                                read_only = true;
                            }
                            disk_only_opt_seen = true;
                        }
                        "backend" => {
                            backend = Some(parse_backend_kind(v)?);
                            disk_only_opt_seen = true;
                        }
                        "fs" | "fstype" => {
                            fs_type = Some(v.to_string());
                            disk_only_opt_seen = true;
                        }
                        _ => return Err(format!("unknown -v option key {:?}", k)),
                    }
                }
            }
        }
    }

    // Decide Bind (virtio-fs) vs Disk (virtio-blk):
    let is_disk = match std::fs::metadata(&src) {
        Ok(meta) if meta.is_dir() => {
            if disk_only_opt_seen {
                return Err(format!(
                    "host path {} is a directory, cannot use disk-only options",
                    src.display()
                ));
            }
            false
        }
        Ok(meta) if meta.is_file() => {
            if is_disk_image_extension(&src) || disk_only_opt_seen {
                true
            } else {
                return Err(format!(
                    "host path {} is a regular file, not a directory or disk image (.raw/.img/.obd); virtio-fs mounts directories (including .app bundles), or use --mount type=disk for raw block images",
                    src.display()
                ));
            }
        }
        _ => is_disk_image_extension(&src) || disk_only_opt_seen,
    };

    if is_disk {
        let effective_backend = backend.unwrap_or_else(|| detect_disk_backend(&src));
        let mode = disk_mode.unwrap_or(match effective_backend {
            DiskBackendKind::OverlayBd => DiskMountMode::Cow,
            DiskBackendKind::RawApfs => {
                if read_only {
                    DiskMountMode::ReadOnly
                } else {
                    DiskMountMode::Direct
                }
            }
        });
        let id = explicit_id.unwrap_or_else(|| {
            let stem = src
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("data");
            sanitize_disk_id(stem, &format!("{src_str}:{dst_str}"))
        });
        validate_disk_id(&id)?;
        Ok(MountSpec::Disk(DiskMountSpec {
            id,
            source_path: src,
            guest_path: Some(dst),
            backend,
            mode,
            snapshot,
            fs_type,
            overlaybd_lower_layers: Vec::new(),
        }))
    } else {
        let tag = explicit_tag.unwrap_or_else(|| {
            let name = dst
                .file_name()
                .and_then(|s| s.to_str())
                .or_else(|| src.file_name().and_then(|s| s.to_str()))
                .unwrap_or("share");
            sanitize_virtiofs_tag(name, &format!("{src_str}:{dst_str}"))
        });
        validate_virtiofs_tag(&tag)?;
        Ok(MountSpec::Bind(BindMountSpec {
            tag,
            host_path: src,
            guest_path: dst,
            read_only,
            uid,
            gid,
            cache,
            xattr,
        }))
    }
}

/// Parse Docker-style structured `--mount key=val,...` syntax.
pub fn parse_mount_flag(spec: &str) -> Result<MountSpec, String> {
    let mut mount_type: Option<String> = None;
    let mut src: Option<PathBuf> = None;
    let mut dst: Option<PathBuf> = None;
    let mut read_only = false;
    let mut disk_mode: Option<DiskMountMode> = None;
    let mut snapshot = false;
    let mut tag: Option<String> = None;
    let mut id: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut cache: Option<FsCacheMode> = None;
    let mut xattr = FsXattrMode::On;
    let mut backend: Option<DiskBackendKind> = None;
    let mut fs_type: Option<String> = None;

    for token in spec.split(',').filter(|t| !t.is_empty()) {
        match token {
            "ro" | "readonly" => {
                read_only = true;
                disk_mode = Some(DiskMountMode::ReadOnly);
            }
            "rw" => {
                read_only = false;
                disk_mode = Some(DiskMountMode::Direct);
            }
            "cow" => disk_mode = Some(DiskMountMode::Cow),
            "direct" => disk_mode = Some(DiskMountMode::Direct),
            "snapshot" => snapshot = true,
            "no-quarantine" => xattr = FsXattrMode::NoQuarantine,
            kv => {
                let Some((k, v)) = kv.split_once('=') else {
                    return Err(format!("invalid --mount token {:?}", token));
                };
                match k {
                    "type" => mount_type = Some(v.to_string()),
                    "src" | "source" => src = Some(PathBuf::from(v)),
                    "dst" | "destination" | "target" => dst = Some(PathBuf::from(v)),
                    "readonly" | "ro" => {
                        let b = matches!(v, "1" | "true" | "yes");
                        read_only = b;
                        if b {
                            disk_mode = Some(DiskMountMode::ReadOnly);
                        }
                    }
                    "mode" => {
                        let m = parse_disk_mode(v)?;
                        disk_mode = Some(m);
                        if m == DiskMountMode::ReadOnly {
                            read_only = true;
                        }
                    }
                    "snapshot" => snapshot = matches!(v, "1" | "true" | "yes"),
                    "tag" => tag = Some(v.to_string()),
                    "id" | "serial" => id = Some(v.to_string()),
                    "uid" => {
                        uid = Some(v.parse::<u32>().map_err(|_| format!("invalid uid {:?}", v))?);
                    }
                    "gid" => {
                        gid = Some(v.parse::<u32>().map_err(|_| format!("invalid gid {:?}", v))?);
                    }
                    "cache" => cache = Some(parse_cache_mode(v)?),
                    "xattr" => xattr = parse_xattr_mode(v)?,
                    "backend" => backend = Some(parse_backend_kind(v)?),
                    "fs" | "fstype" => fs_type = Some(v.to_string()),
                    _ => return Err(format!("unknown --mount key {:?}", k)),
                }
            }
        }
    }

    let kind = mount_type
        .as_deref()
        .ok_or_else(|| format!("--mount {:?} missing required type=bind|disk", spec))?;
    let src = src.ok_or_else(|| format!("--mount {:?} missing required src=...", spec))?;
    if let Some(ref d) = dst {
        if !d.is_absolute() {
            return Err(format!(
                "--mount {:?}: dst {} must be an absolute path",
                spec,
                d.display()
            ));
        }
    }

    match kind {
        "bind" | "virtio-fs" | "virtiofs" => {
            let dst = dst.ok_or_else(|| format!("--mount {:?} type=bind requires dst=...", spec))?;
            let tag = tag.unwrap_or_else(|| {
                let name = dst
                    .file_name()
                    .and_then(|s| s.to_str())
                    .or_else(|| src.file_name().and_then(|s| s.to_str()))
                    .unwrap_or("share");
                sanitize_virtiofs_tag(name, &format!("{}:{}", src.display(), dst.display()))
            });
            validate_virtiofs_tag(&tag)?;
            Ok(MountSpec::Bind(BindMountSpec {
                tag,
                host_path: src,
                guest_path: dst,
                read_only,
                uid,
                gid,
                cache,
                xattr,
            }))
        }
        "disk" | "virtio-blk" | "blk" => {
            let effective_backend = backend.unwrap_or_else(|| detect_disk_backend(&src));
            let mode = disk_mode.unwrap_or(match effective_backend {
                DiskBackendKind::OverlayBd => DiskMountMode::Cow,
                DiskBackendKind::RawApfs => {
                    if read_only {
                        DiskMountMode::ReadOnly
                    } else {
                        DiskMountMode::Direct
                    }
                }
            });
            let id = id.unwrap_or_else(|| {
                let stem = src
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("data");
                sanitize_disk_id(
                    stem,
                    &format!(
                        "{}:{}",
                        src.display(),
                        dst.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
                    ),
                )
            });
            validate_disk_id(&id)?;
            Ok(MountSpec::Disk(DiskMountSpec {
                id,
                source_path: src,
                guest_path: dst,
                backend,
                mode,
                snapshot,
                fs_type,
                overlaybd_lower_layers: Vec::new(),
            }))
        }
        other => Err(format!(
            "unsupported --mount type {:?} (expected bind|disk)",
            other
        )),
    }
}

/// Convert `MountSpec` list into `nai-agent` mount directives.
pub fn mounts_to_agent_directives(mounts: &[MountSpec]) -> Vec<AgentMountDirective> {
    mounts
        .iter()
        .map(|m| match m {
            MountSpec::Bind(b) => AgentMountDirective {
                kind: AgentMountKind::VirtioFs {
                    tag: b.tag.clone(),
                    uid: b.uid,
                    gid: b.gid,
                },
                guest_path: Some(b.guest_path.clone()),
                read_only: b.read_only,
            },
            MountSpec::Disk(d) => AgentMountDirective {
                kind: AgentMountKind::VirtioBlk {
                    serial: d.id.clone(),
                    fs_type: d.fs_type.clone(),
                },
                guest_path: d.guest_path.clone(),
                read_only: d.mode == DiskMountMode::ReadOnly,
            },
        })
        .collect()
}

/// Maximum number of additional mount PCIe devices (`virtio-fs` + data `virtio-blk` + reserved slots)
/// that fit within the `vmapple` GICv2m 64-vector MSI-X budget and 31 PCIe Bus-0 slots.
pub fn max_mount_slots_for_profile(profile: MachineProfile, has_aux: bool) -> usize {
    let base_devices: usize = 2 /* root + net */
        + usize::from(has_aux)
        + match profile {
            MachineProfile::MacosHeadless => 0,
            MachineProfile::MacosGui => 2, // avp-hid + virtio-input
        };
    // Each VirtIO device (including 1-queue blk and 3-queue fs) uses 4 MSI-X vectors.
    let max_by_msix = (64usize.saturating_sub(base_devices * 4)) / 4;
    let max_by_pcie = 31usize.saturating_sub(base_devices);
    max_by_msix.min(max_by_pcie)
}

/// Validate mount specs for uniqueness, valid tags/ids, and PCIe/MSI-X hardware budget.
pub fn validate_mount_specs(
    profile: MachineProfile,
    has_aux: bool,
    mounts: &[MountSpec],
    reserved_fs_slots: u8,
) -> Result<(), String> {
    use std::collections::BTreeSet;
    let mut tags = BTreeSet::new();
    let mut disk_ids = BTreeSet::new();
    let mut guest_paths = BTreeSet::new();

    for m in mounts {
        match m {
            MountSpec::Bind(b) => {
                validate_virtiofs_tag(&b.tag)?;
                if !tags.insert(b.tag.clone()) {
                    return Err(format!("duplicate virtio-fs tag {:?}", b.tag));
                }
                if !b.guest_path.is_absolute() {
                    return Err(format!(
                        "bind mount guest path {} must be absolute",
                        b.guest_path.display()
                    ));
                }
                if !guest_paths.insert(b.guest_path.clone()) {
                    return Err(format!(
                        "duplicate guest mount path {}",
                        b.guest_path.display()
                    ));
                }
            }
            MountSpec::Disk(d) => {
                validate_disk_id(&d.id)?;
                if !disk_ids.insert(d.id.clone()) {
                    return Err(format!("duplicate virtio-blk disk id {:?}", d.id));
                }
                if let Some(ref gp) = d.guest_path {
                    if !gp.is_absolute() {
                        return Err(format!(
                            "disk mount guest path {} must be absolute",
                            gp.display()
                        ));
                    }
                    if !guest_paths.insert(gp.clone()) {
                        return Err(format!("duplicate guest mount path {}", gp.display()));
                    }
                }
            }
        }
    }

    for i in 0..reserved_fs_slots {
        let slot_tag = format!("{RESERVED_FS_SLOT_PREFIX}{i}");
        if !tags.insert(slot_tag.clone()) {
            return Err(format!(
                "explicit bind mount tag {:?} collides with reserved slot tag",
                slot_tag
            ));
        }
    }

    let total_slots = mounts.len() + reserved_fs_slots as usize;
    let budget = max_mount_slots_for_profile(profile, has_aux);
    if total_slots > budget {
        return Err(format!(
            "requested {total_slots} mount slots ({} mounts + {reserved_fs_slots} reserved), exceeding vmapple MSI-X/PCIe budget of {budget} for profile {:?}",
            mounts.len(),
            profile
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_volume_app_bundle_with_spaces_and_ro() {
        let m = parse_volume_flag(
            "/Applications/Visual Studio Code.app:/Applications/Visual Studio Code.app:ro,no-quarantine",
        )
        .unwrap();
        match m {
            MountSpec::Bind(b) => {
                assert_eq!(
                    b.host_path,
                    PathBuf::from("/Applications/Visual Studio Code.app")
                );
                assert_eq!(
                    b.guest_path,
                    PathBuf::from("/Applications/Visual Studio Code.app")
                );
                assert!(b.read_only);
                assert_eq!(b.effective_cache_mode(), FsCacheMode::Always);
                assert_eq!(b.xattr, FsXattrMode::NoQuarantine);
                assert_eq!(b.tag, "visual-studio-code.app");
                assert!(b.tag.len() <= MAX_VIRTIO_FS_TAG_LEN);
            }
            other => panic!("expected Bind, got {other:?}"),
        }
    }

    #[test]
    fn parse_volume_disk_raw_and_obd_defaults() {
        let raw = parse_volume_flag("/tmp/data.raw:/mnt/data").unwrap();
        match raw {
            MountSpec::Disk(d) => {
                assert_eq!(d.effective_backend(), DiskBackendKind::RawApfs);
                assert_eq!(d.mode, DiskMountMode::Direct);
                assert!(!d.snapshot);
                assert_eq!(d.id, "data");
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        let obd = parse_volume_flag("/tmp/layer.obd:/mnt/obd:snapshot").unwrap();
        match obd {
            MountSpec::Disk(d) => {
                assert_eq!(d.effective_backend(), DiskBackendKind::OverlayBd);
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert!(d.snapshot);
            }
            other => panic!("expected Disk, got {other:?}"),
        }
    }

    #[test]
    fn parse_structured_mount_flags() {
        let bind = parse_mount_flag(
            "type=bind,src=/host/repo,dst=/workspace,tag=work,cache=none,xattr=on,uid=501,gid=20",
        )
        .unwrap();
        match bind {
            MountSpec::Bind(b) => {
                assert_eq!(b.tag, "work");
                assert_eq!(b.uid, Some(501));
                assert_eq!(b.gid, Some(20));
                assert_eq!(b.effective_cache_mode(), FsCacheMode::None);
                assert!(!b.read_only);
            }
            other => panic!("expected Bind, got {other:?}"),
        }

        let disk =
            parse_mount_flag("type=disk,src=/tmp/vol.img,mode=cow,fs=apfs,id=scratch").unwrap();
        match disk {
            MountSpec::Disk(d) => {
                assert_eq!(d.id, "scratch");
                assert_eq!(d.guest_path, None);
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert_eq!(d.fs_type.as_deref(), Some("apfs"));
            }
            other => panic!("expected Disk, got {other:?}"),
        }
    }

    #[test]
    fn validate_budget_and_tag_truncation() {
        let long_tag = sanitize_virtiofs_tag(
            "very-long-application-bundle-name-that-exceeds-thirty-six-bytes.app",
            "seed",
        );
        assert!(long_tag.len() <= MAX_VIRTIO_FS_TAG_LEN);
        validate_virtiofs_tag(&long_tag).unwrap();

        assert_eq!(max_mount_slots_for_profile(MachineProfile::MacosGui, true), 11);
        assert_eq!(
            max_mount_slots_for_profile(MachineProfile::MacosHeadless, true),
            13
        );
        assert!(validate_mount_specs(MachineProfile::MacosGui, true, &[], 11).is_ok());
        assert!(validate_mount_specs(MachineProfile::MacosGui, true, &[], 12).is_err());
    }

    #[test]
    fn backwards_compat_vm_config_deserialization() {
        let json = r#"{
            "vm_id": "vm-1",
            "name": "legacy",
            "boot_mode": {"kind": "ambrosia", "firmware_path": "/tmp/fw"},
            "cpus": 4,
            "memory_mib": 4096,
            "root_disk": "/tmp/root.raw",
            "control_sock": "/tmp/c.sock",
            "dial_sock": "/tmp/d.sock"
        }"#;
        let cfg: VmConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.mounts.is_empty());
        assert_eq!(cfg.reserved_fs_slots, 0);
    }
}
