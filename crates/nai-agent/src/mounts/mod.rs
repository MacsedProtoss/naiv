//! Guest-side mount reconciliation for `virtio-fs` bind mounts and `virtio-blk` data disks.

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct MountResultItem {
    pub target: String,
    pub kind: String,
    pub ok: bool,
    pub detail: String,
}

#[cfg(target_os = "macos")]
mod disk;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod virtiofs;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(not(target_os = "macos"))]
mod unsupported;
#[cfg(not(target_os = "macos"))]
pub use unsupported::reconcile_mounts;
