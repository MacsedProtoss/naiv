//! `nai-storage`: Unified COW block-storage abstraction (`BlockBackend`) with two engines:
//! 1. `OverlayBdBackend` (default): multi-layer LSMT COW over upstream AgentENV `overlaybd`
//!    (`LSMTFile` + `open_files_ro` + `stack_files`), with automatic 4 MiB chunking,
//!    `F_FULLFSYNC` hardware flush barriers, and non-destructive `commit_with_args` export.
//! 2. `RawApfsBackend` (fallback): APFS `clonefile(2)` instant COW + 1 MiB dirty-block bitmap.

mod data_disk;
pub mod lazy_oci;
pub mod lazy_remote;
mod overlaybd;
mod raw_apfs;
pub mod shared_pool;
pub mod startup_manifest;
pub mod storaged_proto;

pub use data_disk::*;
pub use lazy_oci::*;
pub use lazy_remote::*;
pub use overlaybd::*;
pub use raw_apfs::*;
pub use shared_pool::*;
pub use startup_manifest::*;
pub use storaged_proto::*;

use anyhow::{bail, Context, Result};
use nai_protocol::DiskBackendKind;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Max single I/O chunk size to keep OverlayBD operations bounded (4 MiB).
pub const OBD_MAX_IO: usize = 4 * 1024 * 1024;

/// Result of sealing the writable upper layer into an immutable OverlayBD delta layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealResult {
    /// Upper layer had zero written or discarded sectors; no layer file was created and the stack
    /// was left unchanged.
    Empty,
    /// Upper layer was sealed to `path`, pushed onto the runtime lower stack, and reset to a fresh
    /// empty upper.
    Sealed {
        path: PathBuf,
        size_bytes: u64,
        sha256: String,
    },
}

/// Synchronous block device trait consumed by `bdif` and `virtio-blk`.
pub trait BlockBackend: Send + Sync {
    fn kind(&self) -> DiskBackendKind;
    fn capacity_bytes(&self) -> u64;
    fn sector_size(&self) -> u32;
    fn is_read_only(&self) -> bool {
        false
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()>;
    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()>;
    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        if self.is_read_only() {
            bail!("disk is read-only");
        }
        self.write_zeroes(offset, len)
    }
    fn flush(&self) -> Result<()>;

    /// Authoritative runtime ordered read-only lower layer paths/specs (bottom-to-top), including
    /// layers dynamically appended by `seal_layer()` / `restack_upper()`.
    fn lower_layers(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Update a recorded lower-layer path (e.g. after `BlobStore::ingest_file` atomically moves a
    /// freshly sealed scratch layer into `<data_dir>/blobs/sha256/<hex>`) so subsequent snapshots
    /// persist the durable immutable blob path instead of an ephemeral scratch path.
    fn repoint_lower_layer(&self, _old_path: &Path, _new_path: &Path) -> Result<bool> {
        Ok(false)
    }

    /// Export a read-only snapshot layer/clone to `dest_path` without resetting the active upper.
    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()>;

    /// Seal the active writable upper layer into `dest_path` (skipping cleanly with
    /// [`SealResult::Empty`] when no sectors were written), append it to the live read-only lower
    /// stack, and reset upper to a fresh empty layer.
    fn seal_layer(
        &self,
        _dest_path: &Path,
        _compression_override: Option<&str>,
    ) -> Result<SealResult> {
        bail!("seal_layer is not supported by {:?} backend", self.kind())
    }
}

/// Thin `BlockBackend` wrapper that records every `read_at()` virtual byte range into a
/// [`StartupTraceRecorder`] during cold-boot Startup Manifest capture (`naiv image warm` / `init`).
pub struct TracingBlockBackend {
    inner: std::sync::Arc<dyn BlockBackend>,
    recorder: std::sync::Arc<StartupTraceRecorder>,
}

impl TracingBlockBackend {
    pub fn new(
        inner: std::sync::Arc<dyn BlockBackend>,
        recorder: std::sync::Arc<StartupTraceRecorder>,
    ) -> Self {
        Self { inner, recorder }
    }
}

impl BlockBackend for TracingBlockBackend {
    fn kind(&self) -> DiskBackendKind {
        self.inner.kind()
    }

    fn capacity_bytes(&self) -> u64 {
        self.inner.capacity_bytes()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.recorder.record_read(offset, buf.len());
        self.inner.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.inner.write_at(offset, data)
    }

    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        self.inner.write_zeroes(offset, len)
    }

    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        self.inner.discard(offset, len)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn lower_layers(&self) -> Vec<PathBuf> {
        self.inner.lower_layers()
    }

    fn repoint_lower_layer(&self, old_path: &Path, new_path: &Path) -> Result<bool> {
        self.inner.repoint_lower_layer(old_path, new_path)
    }

    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()> {
        self.inner.export_snapshot_layer(dest_path)
    }

    fn seal_layer(
        &self,
        dest_path: &Path,
        compression_override: Option<&str>,
    ) -> Result<SealResult> {
        self.inner.seal_layer(dest_path, compression_override)
    }
}

impl nai_nbd::NbdBackend for OverlayBdBackend {
    fn capacity_bytes(&self) -> u64 {
        BlockBackend::capacity_bytes(self)
    }

    fn is_read_only(&self) -> bool {
        BlockBackend::is_read_only(self)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        BlockBackend::read_at(self, offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        BlockBackend::write_at(self, offset, data)
    }

    fn flush(&self) -> Result<()> {
        BlockBackend::flush(self)
    }

    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        BlockBackend::discard(self, offset, len)
    }

    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        BlockBackend::write_zeroes(self, offset, len)
    }
}

/// Issue macOS `F_FULLFSYNC` hardware flush barrier on a file descriptor.
pub fn full_fsync(file: &File) -> Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    unsafe {
        if libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) != 0 {
            return Err(std::io::Error::last_os_error()).context("F_FULLFSYNC failed");
        }
    }
    Ok(())
}

/// Durable fsync + `F_FULLFSYNC` by path.
pub fn durable_path(path: &Path) -> Result<()> {
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    full_fsync(&f)
}

/// Sync a parent directory so renames/links are crash-consistent.
pub fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Instant APFS copy-on-write clone via macOS `clonefile(2)`.
pub fn apfs_clonefile(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let c_src = CString::new(src.as_os_str().as_bytes()).context("invalid src path")?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).context("invalid dst path")?;
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        let ret = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EXDEV) {
            return Err(err).with_context(|| {
                format!("clonefile({} -> {}) failed", src.display(), dst.display())
            });
        }
    }
    std::fs::copy(src, dst).with_context(|| {
        format!(
            "fallback copy({} -> {}) failed",
            src.display(),
            dst.display()
        )
    })?;
    Ok(())
}

/// Flush and seal `disk`'s upper layer to `dest_path`, returning the canonical VMM control RPC
/// JSON payload (`sealed`, `empty`, `path`, `size_bytes`, `sha256`, `lower_layers`).
pub fn seal_layer_json(
    disk: &dyn BlockBackend,
    dest_path: &Path,
    compression: Option<&str>,
) -> Result<serde_json::Value> {
    disk.flush()?;
    let outcome = disk.seal_layer(dest_path, compression)?;
    let lower_layers: Vec<String> = disk
        .lower_layers()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    Ok(match outcome {
        SealResult::Empty => serde_json::json!({
            "sealed": false,
            "empty": true,
            "lower_layers": lower_layers,
        }),
        SealResult::Sealed {
            path,
            size_bytes,
            sha256,
        } => serde_json::json!({
            "sealed": true,
            "empty": false,
            "path": path.display().to_string(),
            "size_bytes": size_bytes,
            "sha256": sha256,
            "lower_layers": lower_layers,
        }),
    })
}

/// Repoint `old_path` -> `new_path` in `disk`'s lower-layer stack and return the VMM control RPC
/// JSON payload (`updated`, `lower_layers`).
pub fn repoint_lower_layer_json(
    disk: &dyn BlockBackend,
    old_path: &Path,
    new_path: &Path,
) -> Result<serde_json::Value> {
    let updated = disk.repoint_lower_layer(old_path, new_path)?;
    let lower_layers: Vec<String> = disk
        .lower_layers()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    Ok(serde_json::json!({
        "updated": updated,
        "lower_layers": lower_layers,
    }))
}
