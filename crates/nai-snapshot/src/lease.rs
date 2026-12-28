//! Kernel-enforced ancestor-chain `flock(LOCK_SH)` leases and crash-safe GC.
//!
//! Invariant:
//! - Every running VM holds open `File` handles with `flock(LOCK_SH)` on its entire
//!   ancestor snapshot chain (`<snap_dir>/lease.lock`).
//! - Handles are inherited by `nai-vmm` (clearing `FD_CLOEXEC`) and NEVER call `flock(LOCK_UN)`:
//!   they close automatically on process exit or crash.
//! - GC acquires `flock(LOCK_EX | LOCK_NB)` on a snapshot's `lease.lock` BEFORE scanning
//!   child references and deleting the snapshot directory, closing the TOCTOU window completely.

use anyhow::{Context, Result};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const LEASE_FILENAME: &str = "lease.lock";

/// Shared lease held across an entire ancestor chain of snapshots.
pub struct SnapshotLeaseSet {
    files: Vec<(PathBuf, File)>,
}

impl SnapshotLeaseSet {
    /// Acquire `LOCK_SH` on every snapshot directory in `ancestor_dirs`.
    pub fn acquire_shared(ancestor_dirs: &[PathBuf]) -> Result<Self> {
        let mut files = Vec::with_capacity(ancestor_dirs.len());
        for dir in ancestor_dirs {
            let lock_path = dir.join(LEASE_FILENAME);
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .with_context(|| format!("open lease lock {}", lock_path.display()))?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("flock(LOCK_SH) failed on {}", lock_path.display()));
            }
            {
                use std::os::unix::fs::MetadataExt;
                let fd_meta = file
                    .metadata()
                    .with_context(|| format!("fstat lease lock {}", lock_path.display()))?;
                let path_meta = std::fs::symlink_metadata(&lock_path)
                    .with_context(|| format!("lease lock vanished {}", lock_path.display()))?;
                anyhow::ensure!(
                    path_meta.file_type().is_file()
                        && fd_meta.dev() == path_meta.dev()
                        && fd_meta.ino() == path_meta.ino(),
                    "lease lock {} was unlinked or replaced concurrently",
                    lock_path.display()
                );
            }
            files.push((lock_path, file));
        }
        Ok(Self { files })
    }

    /// Clear `FD_CLOEXEC` on all held lease FDs so a spawned `nai-vmm` child process
    /// inherits kernel-enforced shared locks even if `nai-manager` restarts or crashes.
    pub fn clear_cloexec_for_exec(&self) -> Result<Vec<RawFd>> {
        let mut fds = Vec::with_capacity(self.files.len());
        for (path, file) in &self.files {
            let fd = file.as_raw_fd();
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("F_GETFD failed on {}", path.display()));
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("F_SETFD failed on {}", path.display()));
            }
            fds.push(fd);
        }
        Ok(fds)
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Exclusive non-blocking GC lock on a single snapshot directory.
pub struct GcExclusiveLock {
    _file: File,
}

impl GcExclusiveLock {
    /// Try `flock(LOCK_EX | LOCK_NB)`. Returns `Ok(None)` if any live VM or child holds `LOCK_SH`.
    pub fn try_acquire(snapshot_dir: &Path) -> Result<Option<Self>> {
        let lock_path = snapshot_dir.join(LEASE_FILENAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .with_context(|| format!("open lease lock {}", lock_path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            Ok(Some(Self { _file: file }))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                Ok(None)
            } else {
                Err(err).with_context(|| format!("flock(LOCK_EX|LOCK_NB) {}", lock_path.display()))
            }
        }
    }
}

/// Set `FD_CLOEXEC` on any open file descriptors (`>= 3`) inherited across `exec` without
/// `FD_CLOEXEC` (such as shared `lease.lock` FDs passed by `nai-manager`), keeping them open in
/// this VMM process while preventing helper children (e.g. `--sep-worker`) from inheriting them.
pub fn seal_inherited_fds_cloexec() -> usize {
    let Ok(entries) = std::fs::read_dir("/dev/fd") else {
        return 0;
    };
    let mut sealed = 0usize;
    for entry in entries.flatten() {
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<libc::c_int>().ok())
        else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                sealed += 1;
            }
        }
    }
    sealed
}
