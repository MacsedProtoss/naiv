//! Mount specifications, snapshot mount slot metadata, and guest mount directives.

use crate::mount_parse::detect_disk_backend;
use crate::{DiskBackendKind, DiskSnapshotArtifact};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Maximum UTF-8 byte length of a VirtIO-FS mount tag (per VirtIO 1.2 §5.11.4).
pub const MAX_VIRTIO_FS_TAG_LEN: usize = 36;
/// Maximum ASCII byte length of a VirtIO-BLK serial (`VIRTIO_BLK_ID_BYTES`).
pub const MAX_VIRTIO_BLK_SERIAL_LEN: usize = 20;
/// Prefix for pre-allocated rebindable VirtIO-FS PCIe slots (`nai-slot-0`, ...).
pub const RESERVED_FS_SLOT_PREFIX: &str = "nai-slot-";
/// Reserved VirtIO-FS mount tag for the host-injected read-only `nai-tools` bundle (`bin/nai-agent`, etc.).
pub const NAI_TOOLS_VIRTIOFS_TAG: &str = "nai-tools";
/// Reserved guest mount path for `nai-tools` inside macOS/Linux/PureDarwin guests.
pub const NAI_TOOLS_GUEST_MOUNT_PATH: &str = "/opt/nai";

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

/// Host directory (or `.app` bundle or managed `dir` volume) bind mount exposed via `virtio-fs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindMountSpec {
    /// VirtIO-FS tag (`1..=36` ASCII/UTF-8 bytes, e.g. `workspace` or `nai-slot-0`).
    pub tag: String,
    /// Optional managed `dir` volume name resolved by `nai-manager`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_name: Option<String>,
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
    /// When true (managed volumes only), copy pre-existing files from `guest_path` into the volume
    /// if the volume is empty on first mount (matching Docker named/anonymous volume semantics).
    #[serde(default)]
    pub copy_up: bool,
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
    /// Optional managed volume name resolved by `nai-manager` (`Some("")` = auto-created anonymous
    /// volume; `Some("mydata")` = named volume resolved or auto-created under `<data_dir>/volumes/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_name: Option<String>,
    /// Host image path (`.raw`/`.img` or `.obd`). May be empty before `nai-manager` resolves `volume_name`.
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
    /// When true (managed volumes only), copy pre-existing files from `guest_path` into the volume
    /// if the volume is empty on first mount (matching Docker volume semantics).
    #[serde(default)]
    pub copy_up: bool,
    /// Optional numeric UID override for guest mount ownership (on APFS, implicitly enables `noowners`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Optional numeric GID override for guest mount ownership (on APFS, implicitly enables `noowners`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Ignore on-disk ownership (`MNT_IGNORE_OWNERSHIP` / `-o noowners`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_owners: bool,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_owners: bool,
    #[serde(default)]
    pub cache: Option<FsCacheMode>,
    #[serde(default)]
    pub xattr: FsXattrMode,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gid: Option<u32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_owners: bool,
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
    /// Pre-populate an empty volume from pre-existing files at `guest_path` before mounting.
    #[serde(default)]
    pub copy_up: bool,
}
