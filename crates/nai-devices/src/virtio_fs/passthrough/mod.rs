//! Fd-anchored, sandboxed FUSE 7.x passthrough filesystem for `virtio-fs`.
//!
//! Security & performance properties:
//! - Anchored to a host directory via `root_fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
//! - Every path component is validated as a single filename (rejects empty, `.`, `..`, `/`, `\0`)
//!   and every traversal uses `*at` syscalls with `O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW`.
//! - Read-only mounts enforce `-EROFS` at the hypervisor boundary for every mutating opcode.
//! - Zero-copy DMA fast path for `FUSE_READ` (`pread` into guest HVA) and `FUSE_WRITE`
//!   (`pwrite` from guest HVA) with safe fallback to `GuestMemory::read_bytes`/`write_bytes`.
//! - Supports `FsCacheMode` (`Always` for `:ro` `.app` bundles, `Auto` for `:rw` repos, `None`)
//!   and `FsXattrMode` (`On`, `NoQuarantine`, `Off`).

mod dma;
mod ops_io;
mod ops_meta;
mod posix;

use crate::bus::GuestMemory;
use crate::virtio::Descriptor;
use crate::virtio_fs::errno::*;
use crate::virtio_fs::fuse_abi::*;
use anyhow::{anyhow, Context, Result};
use dma::{write_fuse_reply, DescReader, DescWriter};
use nai_protocol::{FsCacheMode, FsXattrMode};
use parking_lot::RwLock;
use posix::{
    fstat_fd, fstatat_nofollow, open_inode_at, open_rel_path_anchored, stat_key, stat_to_fuse_attr,
    validate_single_component,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const QUARANTINE_XATTR: &[u8] = b"com.apple.quarantine";
const MAX_WRITE_SIZE: u32 = 1024 * 1024; // 1 MiB
const MAX_PAGES: u16 = 256; // 1 MiB / 4 KiB
/// Minimum block size reported in `FUSE_STATFS` / `FuseAttr.blksize`.
///
/// Apple Silicon ARM64 macOS guests use a 16 KiB `PAGE_SIZE`. On macOS 26/27,
/// `AppleVirtIOFS`'s `cluster_io` / `virtiofs_vnop_strategy` breaks when
/// `FUSE_STATFS` reports a 4 KiB `bsize` (host APFS default): reads on files
/// `< 16 KiB` fail with `EIO` (driver over-requests 16 KiB and rejects the
/// short EOF reply) and reads on files `>= 16 KiB` spin forever inside
/// `virtiofs_vnop_strategy -> buf_biodone` without ever issuing `FUSE_READ`.
pub(super) const MIN_FUSE_BLOCK_SIZE: u32 = 16 * 1024;

/// Normalize host `fstatfs` block size and block counts to at least `MIN_FUSE_BLOCK_SIZE`
/// (16 KiB) for Apple Silicon `AppleVirtIOFS` compatibility while preserving reported byte capacity.
pub(crate) fn normalize_statfs_geometry(
    host_bsize: u32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
) -> (u32, u64, u64, u64) {
    let bsize = host_bsize.max(MIN_FUSE_BLOCK_SIZE);
    let scale = |count: u64| -> u64 {
        ((u128::from(count) * u128::from(host_bsize)) / u128::from(bsize)) as u64
    };
    (bsize, scale(blocks), scale(bfree), scale(bavail))
}

/// Snapshot of one active inode mapping (for same-directory snapshot restore).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotInode {
    pub ino: u64,
    pub rel_path: PathBuf,
    pub refcount: u64,
}

/// Snapshot of one open FUSE file handle (`FUSE_OPEN` / `FUSE_CREATE`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotFileHandle {
    pub fh: u64,
    pub ino: u64,
    pub rel_path: PathBuf,
    pub host_flags: i32,
}

/// Snapshot of one open FUSE directory handle (`FUSE_OPENDIR`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotDirHandle {
    pub fh: u64,
    pub inode: u64,
}

/// Serializable `virtio-fs` device state stored in `DeviceStates.virtio_fs`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VirtioFsSnapshot {
    pub tag: String,
    pub host_path: Option<PathBuf>,
    pub read_only: bool,
    pub cache_mode: FsCacheMode,
    pub xattr_mode: FsXattrMode,
    pub initialized: bool,
    pub active_minor: u32,
    pub negotiated_flags: u32,
    pub next_inode: u64,
    #[serde(default)]
    pub inodes: Vec<SnapshotInode>,
    #[serde(default)]
    pub next_fh: u64,
    #[serde(default)]
    pub file_handles: Vec<SnapshotFileHandle>,
    #[serde(default)]
    pub dir_handles: Vec<SnapshotDirHandle>,
    #[serde(default)]
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct InodeKey {
    dev: u64,
    ino: u64,
}

struct InodeData {
    ino: u64,
    fd: Arc<OwnedFd>,
    key: InodeKey,
    refcount: u64,
    is_dir: bool,
    #[allow(dead_code)]
    is_symlink: bool,
    rel_path: PathBuf,
}

struct FileHandle {
    fd: Arc<OwnedFd>,
    ino: u64,
    rel_path: PathBuf,
    host_flags: i32,
}

#[derive(Clone)]
struct DirEntrySnap {
    name: Vec<u8>,
    d_ino: u64,
    d_type: u32,
}

struct DirHandle {
    inode: u64,
    entries: Vec<DirEntrySnap>,
}

struct FsState {
    host_path: Option<PathBuf>,
    root_fd: Option<Arc<OwnedFd>>,
    read_only: bool,
    cache_mode: FsCacheMode,
    xattr_mode: FsXattrMode,
    initialized: bool,
    stale_session: bool,
    logged_statfs: bool,
    generation: u64,
    active_minor: u32,
    negotiated_flags: u32,
    inodes: HashMap<u64, InodeData>,
    by_key: HashMap<InodeKey, u64>,
    file_handles: HashMap<u64, FileHandle>,
    dir_handles: HashMap<u64, DirHandle>,
}

pub struct PassthroughFs {
    tag: String,
    state: RwLock<FsState>,
    next_inode: AtomicU64,
    next_fh: AtomicU64,
}

impl PassthroughFs {
    /// Create a passthrough filesystem bound to `host_path`, or an empty reserved slot if `None`.
    pub fn new(
        tag: impl Into<String>,
        host_path: Option<PathBuf>,
        read_only: bool,
        cache_mode: FsCacheMode,
        xattr_mode: FsXattrMode,
    ) -> Result<Self> {
        let fs = Self {
            tag: tag.into(),
            state: RwLock::new(FsState {
                host_path: None,
                root_fd: None,
                read_only,
                cache_mode,
                xattr_mode,
                initialized: false,
                stale_session: false,
                logged_statfs: false,
                generation: 0,
                active_minor: FUSE_KERNEL_MINOR_VERSION,
                negotiated_flags: 0,
                inodes: HashMap::new(),
                by_key: HashMap::new(),
                file_handles: HashMap::new(),
                dir_handles: HashMap::new(),
            }),
            next_inode: AtomicU64::new(FUSE_ROOT_ID + 1),
            next_fh: AtomicU64::new(1),
        };
        if let Some(path) = host_path {
            fs.rebind(Some(path), read_only, cache_mode, xattr_mode)?;
        }
        Ok(fs)
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn host_path(&self) -> Option<PathBuf> {
        self.state.read().host_path.clone()
    }

    pub fn is_read_only(&self) -> bool {
        self.state.read().read_only
    }

    /// Rebind this `virtio-fs` device to a new host directory (or `None` to leave unbound).
    /// Drops any prior open handles and child inodes.
    pub fn rebind(
        &self,
        host_path: Option<PathBuf>,
        read_only: bool,
        cache_mode: FsCacheMode,
        xattr_mode: FsXattrMode,
    ) -> Result<()> {
        let opened = match host_path {
            Some(ref p) => {
                let canon = std::fs::canonicalize(p)
                    .with_context(|| format!("canonicalize virtio-fs host path {}", p.display()))?;
                let cpath =
                    CString::new(canon.as_os_str().as_bytes()).context("host path contains NUL")?;
                let raw = unsafe {
                    libc::open(
                        cpath.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if raw < 0 {
                    return Err(anyhow!(
                        "open virtio-fs root {}: {}",
                        canon.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                let fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
                let st = fstat_fd(fd.as_raw_fd())
                    .map_err(|e| anyhow!("fstat virtio-fs root {}: errno {e}", canon.display()))?;
                Some((canon, fd, stat_key(&st)))
            }
            None => None,
        };

        let mut g = self.state.write();
        g.inodes.clear();
        g.by_key.clear();
        g.file_handles.clear();
        g.dir_handles.clear();
        g.read_only = read_only;
        g.cache_mode = cache_mode;
        g.xattr_mode = xattr_mode;
        g.initialized = false;
        g.stale_session = false;
        g.logged_statfs = false;
        g.generation = g.generation.saturating_add(1);

        if let Some((canon, fd, key)) = opened {
            g.host_path = Some(canon);
            g.root_fd = Some(fd.clone());
            g.inodes.insert(
                FUSE_ROOT_ID,
                InodeData {
                    ino: FUSE_ROOT_ID,
                    fd,
                    key,
                    refcount: 1,
                    is_dir: true,
                    is_symlink: false,
                    rel_path: PathBuf::new(),
                },
            );
            g.by_key.insert(key, FUSE_ROOT_ID);
        } else {
            g.host_path = None;
            g.root_fd = None;
        }
        self.next_inode
            .fetch_max(FUSE_ROOT_ID + 1, Ordering::Relaxed);
        Ok(())
    }

    /// Reset FUSE session state (called on VirtIO device reset).
    pub fn reset_session(&self) {
        self.reset_session_inner(true);
    }

    /// Reset FUSE session state on `FUSE_DESTROY`, keeping `stale_session` fenced until a fresh
    /// `FUSE_INIT` arrives so concurrent requests on another virtqueue cannot race past the fence.
    fn reset_session_for_destroy(&self) {
        self.reset_session_inner(false);
    }

    fn reset_session_inner(&self, clear_stale: bool) {
        let mut g = self.state.write();
        g.initialized = false;
        if clear_stale {
            g.stale_session = false;
        }
        g.logged_statfs = false;
        g.file_handles.clear();
        g.dir_handles.clear();
        if let Some(root) = g.inodes.remove(&FUSE_ROOT_ID) {
            let key = root.key;
            g.inodes.clear();
            g.by_key.clear();
            g.inodes.insert(FUSE_ROOT_ID, root);
            g.by_key.insert(key, FUSE_ROOT_ID);
        } else {
            g.inodes.clear();
            g.by_key.clear();
        }
    }

    /// Capture serializable state for VM snapshots.
    pub fn snapshot(&self) -> VirtioFsSnapshot {
        let g = self.state.read();
        let mut inodes: Vec<SnapshotInode> = g
            .inodes
            .values()
            .filter(|i| i.ino != FUSE_ROOT_ID)
            .map(|i| SnapshotInode {
                ino: i.ino,
                rel_path: i.rel_path.clone(),
                refcount: i.refcount,
            })
            .collect();
        inodes.sort_by_key(|i| i.ino);
        let mut file_handles: Vec<SnapshotFileHandle> = g
            .file_handles
            .iter()
            .map(|(&fh, h)| SnapshotFileHandle {
                fh,
                ino: h.ino,
                rel_path: h.rel_path.clone(),
                host_flags: h.host_flags,
            })
            .collect();
        file_handles.sort_by_key(|h| h.fh);
        let mut dir_handles: Vec<SnapshotDirHandle> = g
            .dir_handles
            .iter()
            .map(|(&fh, d)| SnapshotDirHandle { fh, inode: d.inode })
            .collect();
        dir_handles.sort_by_key(|d| d.fh);
        VirtioFsSnapshot {
            tag: self.tag.clone(),
            host_path: g.host_path.clone(),
            read_only: g.read_only,
            cache_mode: g.cache_mode,
            xattr_mode: g.xattr_mode,
            initialized: g.initialized,
            active_minor: g.active_minor,
            negotiated_flags: g.negotiated_flags,
            next_inode: self.next_inode.load(Ordering::Relaxed),
            inodes,
            next_fh: self.next_fh.load(Ordering::Relaxed),
            file_handles,
            dir_handles,
            generation: g.generation,
        }
    }

    /// Restore snapshot state. If the current binding matches `snap` (`host_path`, `read_only`,
    /// `cache_mode`, `xattr_mode`), preserve the inode table, open file/dir handles, and FUSE
    /// session flags so an already-mounted guest continues working seamlessly (including
    /// demand-paged mmap binaries on VirtIO-FS). Otherwise, keep the freshly bound directory,
    /// advance inode/handle/generation counters past `snap` to prevent ID reuse collisions, and
    /// fence the stale FUSE session with `-ESTALE` until the guest unmounts/remounts (`FUSE_INIT`).
    pub fn restore_snapshot(&self, snap: &VirtioFsSnapshot) {
        let mut g = self.state.write();
        let max_snap_fh = snap
            .file_handles
            .iter()
            .map(|h| h.fh)
            .chain(snap.dir_handles.iter().map(|d| d.fh))
            .max()
            .unwrap_or(0);
        let same_binding = g.host_path.is_some()
            && g.host_path == snap.host_path
            && g.read_only == snap.read_only
            && g.cache_mode == snap.cache_mode
            && g.xattr_mode == snap.xattr_mode;
        if !same_binding {
            // Rebound to a different host directory, unbound slot, or changed access/cache mode:
            // keep fresh root state, advance inode/fh/generation past the parent snapshot, and
            // fence stale FUSE session ops until guest sends a fresh FUSE_INIT.
            self.next_inode
                .fetch_max(snap.next_inode.max(FUSE_ROOT_ID + 1), Ordering::Relaxed);
            self.next_fh.fetch_max(
                snap.next_fh.max(max_snap_fh.saturating_add(1)).max(1),
                Ordering::Relaxed,
            );
            g.generation = g.generation.max(snap.generation).saturating_add(1);
            g.initialized = false;
            g.stale_session = snap.initialized;
            if g.stale_session {
                tracing::info!(
                    tag = %self.tag,
                    old_host_path = ?snap.host_path,
                    new_host_path = ?g.host_path,
                    old_ro = snap.read_only,
                    new_ro = g.read_only,
                    generation = g.generation,
                    "virtio-fs rebound across snapshot restore; fencing stale FUSE session until remount"
                );
            }
            return;
        }
        let Some(root_fd) = g.root_fd.clone() else {
            return;
        };
        g.initialized = snap.initialized;
        g.stale_session = false;
        g.generation = snap.generation;
        g.active_minor = snap.active_minor;
        g.negotiated_flags = snap.negotiated_flags;
        self.next_inode
            .store(snap.next_inode.max(FUSE_ROOT_ID + 1), Ordering::Relaxed);
        self.next_fh.store(
            snap.next_fh.max(max_snap_fh.saturating_add(1)).max(1),
            Ordering::Relaxed,
        );

        for item in &snap.inodes {
            if let Ok((fd, st)) = open_rel_path_anchored(root_fd.as_raw_fd(), &item.rel_path) {
                let key = stat_key(&st);
                let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                let is_symlink = (st.st_mode & libc::S_IFMT) == libc::S_IFLNK;
                g.by_key.insert(key, item.ino);
                g.inodes.insert(
                    item.ino,
                    InodeData {
                        ino: item.ino,
                        fd: Arc::new(fd),
                        key,
                        refcount: item.refcount.max(1),
                        is_dir,
                        is_symlink,
                        rel_path: item.rel_path.clone(),
                    },
                );
            }
        }

        for fh_snap in &snap.file_handles {
            let safe_flags = fh_snap.host_flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC);
            if let Ok(fd) =
                posix::open_rel_path_with_flags(root_fd.as_raw_fd(), &fh_snap.rel_path, safe_flags)
            {
                g.file_handles.insert(
                    fh_snap.fh,
                    FileHandle {
                        fd: Arc::new(fd),
                        ino: fh_snap.ino,
                        rel_path: fh_snap.rel_path.clone(),
                        host_flags: safe_flags,
                    },
                );
            }
        }

        for dh_snap in &snap.dir_handles {
            if let Some(dir_fd) = g.inodes.get(&dh_snap.inode).map(|i| i.fd.clone()) {
                let entries = posix::read_all_dir_entries(dir_fd.as_raw_fd()).unwrap_or_default();
                g.dir_handles.insert(
                    dh_snap.fh,
                    DirHandle {
                        inode: dh_snap.inode,
                        entries,
                    },
                );
            }
        }
    }

    /// Entry point invoked by `VirtioFsBackend::process_chain`.
    pub fn handle_chain(&self, chain: &[Descriptor], mem: &dyn GuestMemory) -> u32 {
        let mut reader = DescReader::new(chain, mem);
        let mut writer = DescWriter::new(chain, mem);

        let Some(in_hdr) = reader.read_struct::<FuseInHeader>() else {
            tracing::warn!(
                tag = %self.tag,
                chain_len = chain.len(),
                "virtio-fs: failed to read FuseInHeader from descriptor chain"
            );
            return 0;
        };

        // FORGET / BATCH_FORGET have no response on the wire (or empty write descriptors).
        match in_hdr.opcode {
            FUSE_FORGET => {
                if let Some(arg) = reader.read_struct::<FuseForgetIn>() {
                    self.do_forget(in_hdr.nodeid, arg.nlookup);
                }
                return 0;
            }
            FUSE_BATCH_FORGET => {
                if let Some(arg) = reader.read_struct::<FuseBatchForgetIn>() {
                    for _ in 0..arg.count.min(4096) {
                        if let Some(one) = reader.read_struct::<FuseForgetOne>() {
                            self.do_forget(one.nodeid, one.nlookup);
                        }
                    }
                }
                return 0;
            }
            _ => {}
        }

        // Fast-path FUSE_READ and FUSE_WRITE directly through zero-copy descriptor streams
        if in_hdr.opcode == FUSE_READ {
            return self.handle_read(&in_hdr, &mut reader, &mut writer);
        }
        if in_hdr.opcode == FUSE_WRITE {
            return self.handle_write(&in_hdr, &mut reader, &mut writer);
        }

        let payload_len = (in_hdr.len as usize).saturating_sub(std::mem::size_of::<FuseInHeader>());
        let payload = reader.read_vec(payload_len.min(4 * 1024 * 1024));

        let res: std::result::Result<Vec<u8>, i32> = match in_hdr.opcode {
            FUSE_INIT => self.op_init(&payload),
            FUSE_DESTROY => {
                self.reset_session_for_destroy();
                Ok(Vec::new())
            }
            FUSE_LOOKUP => self.op_lookup(in_hdr.nodeid, &payload),
            FUSE_GETATTR => self.op_getattr(in_hdr.nodeid, &payload),
            FUSE_SETATTR => self.op_setattr(in_hdr.nodeid, &payload),
            FUSE_READLINK => self.op_readlink(in_hdr.nodeid),
            FUSE_SYMLINK => self.op_symlink(in_hdr.nodeid, &payload),
            FUSE_MKNOD => self.op_mknod(in_hdr.nodeid, &payload),
            FUSE_MKDIR => self.op_mkdir(in_hdr.nodeid, &payload),
            FUSE_UNLINK => self.op_unlink(in_hdr.nodeid, &payload, false),
            FUSE_RMDIR => self.op_unlink(in_hdr.nodeid, &payload, true),
            FUSE_RENAME => self.op_rename(in_hdr.nodeid, &payload, false),
            FUSE_RENAME2 => self.op_rename(in_hdr.nodeid, &payload, true),
            FUSE_LINK => self.op_link(in_hdr.nodeid, &payload),
            FUSE_OPEN => self.op_open(in_hdr.nodeid, &payload),
            FUSE_CREATE => self.op_create(in_hdr.nodeid, &payload),
            FUSE_RELEASE => self.op_release(&payload),
            FUSE_FLUSH => self.op_flush(&payload),
            FUSE_FSYNC => self.op_fsync(&payload),
            FUSE_OPENDIR => self.op_opendir(in_hdr.nodeid),
            FUSE_READDIR => self.op_readdir(&payload, false),
            FUSE_READDIRPLUS => self.op_readdir(&payload, true),
            FUSE_RELEASEDIR => self.op_releasedir(&payload),
            FUSE_FSYNCDIR => self.op_fsyncdir(in_hdr.nodeid),
            FUSE_STATFS => self.op_statfs(),
            FUSE_ACCESS => self.op_access(in_hdr.nodeid, &payload),
            FUSE_GETXATTR => self.op_getxattr(in_hdr.nodeid, &payload),
            FUSE_LISTXATTR => self.op_listxattr(in_hdr.nodeid, &payload),
            FUSE_SETXATTR => self.op_setxattr(in_hdr.nodeid, &payload),
            FUSE_REMOVEXATTR => self.op_removexattr(in_hdr.nodeid, &payload),
            FUSE_FALLOCATE => self.op_fallocate(&payload),
            FUSE_LSEEK => self.op_lseek(&payload),
            FUSE_SYNCFS => self.op_syncfs(),
            FUSE_SETUPMAPPING | FUSE_REMOVEMAPPING => Err(-LINUX_ENOSYS),
            _ => Err(-LINUX_ENOSYS),
        };

        match res {
            Ok(body) => write_fuse_reply(&mut writer, in_hdr.unique, 0, &body),
            Err(neg_errno) => {
                if neg_errno != -LINUX_ENOENT && neg_errno != -LINUX_ENODATA {
                    tracing::debug!(
                        tag = %self.tag,
                        opcode = in_hdr.opcode,
                        unique = in_hdr.unique,
                        nodeid = in_hdr.nodeid,
                        error = neg_errno,
                        "virtio-fs fuse error reply"
                    );
                }
                write_fuse_reply(&mut writer, in_hdr.unique, neg_errno, &[])
            }
        }
    }

    // ---- Caching & attr helpers ----

    fn timeouts(cache_mode: FsCacheMode) -> (u64, u64) {
        match cache_mode {
            FsCacheMode::Always => (60, 60),
            FsCacheMode::Auto => (1, 1),
            FsCacheMode::None => (0, 0),
        }
    }

    fn open_flags_for_cache(cache_mode: FsCacheMode) -> u32 {
        match cache_mode {
            FsCacheMode::Always => FOPEN_KEEP_CACHE,
            FsCacheMode::Auto => 0,
            FsCacheMode::None => FOPEN_DIRECT_IO,
        }
    }

    fn require_bound_ro_check(&self, mutating: bool) -> std::result::Result<(), i32> {
        let g = self.state.read();
        if g.root_fd.is_none() {
            return Err(-LINUX_ENODEV);
        }
        if g.stale_session {
            return Err(-LINUX_ESTALE);
        }
        if mutating && g.read_only {
            return Err(-LINUX_EROFS);
        }
        Ok(())
    }

    /// Check bound/session state for `FUSE_GETATTR`.
    /// When a rebound slot's previous FUSE session is fenced (`stale_session`), still allow
    /// `GETATTR` on `FUSE_ROOT_ID` (with zero attr TTL) so guest `umount` can resolve the
    /// mountpoint path cleanly, while rejecting all child nodeids with `-ESTALE`.
    pub(super) fn require_bound_for_getattr(&self, nodeid: u64) -> std::result::Result<bool, i32> {
        let g = self.state.read();
        if g.root_fd.is_none() {
            return Err(-LINUX_ENODEV);
        }
        if g.stale_session {
            if nodeid == FUSE_ROOT_ID {
                return Ok(true);
            }
            return Err(-LINUX_ESTALE);
        }
        Ok(false)
    }

    fn lookup_or_insert_child(
        &self,
        parent_ino: u64,
        name: &CStr,
    ) -> std::result::Result<FuseEntryOut, i32> {
        validate_single_component(name.to_bytes())?;
        let (parent_fd, parent_rel, cache_mode, generation) = {
            let g = self.state.read();
            let p = g.inodes.get(&parent_ino).ok_or(-LINUX_ENOENT)?;
            if !p.is_dir {
                return Err(-LINUX_ENOTDIR);
            }
            (p.fd.clone(), p.rel_path.clone(), g.cache_mode, g.generation)
        };

        let st = fstatat_nofollow(parent_fd.as_raw_fd(), name)?;
        let key = stat_key(&st);
        let child_rel = parent_rel.join(OsStr::from_bytes(name.to_bytes()));

        let mut g = self.state.write();
        let nodeid = if let Some(&existing_ino) = g.by_key.get(&key) {
            if let Some(entry) = g.inodes.get_mut(&existing_ino) {
                entry.refcount = entry.refcount.saturating_add(1);
                entry.rel_path = child_rel;
            }
            existing_ino
        } else {
            let fd = open_inode_at(parent_fd.as_raw_fd(), name, &st)?;
            let ino = self.next_inode.fetch_add(1, Ordering::Relaxed);
            let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
            let is_symlink = (st.st_mode & libc::S_IFMT) == libc::S_IFLNK;
            g.by_key.insert(key, ino);
            g.inodes.insert(
                ino,
                InodeData {
                    ino,
                    fd: Arc::new(fd),
                    key,
                    refcount: 1,
                    is_dir,
                    is_symlink,
                    rel_path: child_rel,
                },
            );
            ino
        };

        let (entry_valid, attr_valid) = Self::timeouts(cache_mode);
        Ok(FuseEntryOut {
            nodeid,
            generation,
            entry_valid,
            attr_valid,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr: stat_to_fuse_attr(nodeid, &st),
        })
    }

    fn do_forget(&self, nodeid: u64, nlookup: u64) {
        if nodeid == FUSE_ROOT_ID || nlookup == 0 {
            return;
        }
        let mut g = self.state.write();
        let remove_key = if let Some(entry) = g.inodes.get_mut(&nodeid) {
            entry.refcount = entry.refcount.saturating_sub(nlookup);
            if entry.refcount == 0 {
                Some(entry.key)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(key) = remove_key {
            g.inodes.remove(&nodeid);
            if g.by_key.get(&key) == Some(&nodeid) {
                g.by_key.remove(&key);
            }
        }
    }

    fn get_dir_fd(&self, ino: u64) -> std::result::Result<Arc<OwnedFd>, i32> {
        let g = self.state.read();
        let entry = g.inodes.get(&ino).ok_or(-LINUX_ENOENT)?;
        if !entry.is_dir {
            return Err(-LINUX_ENOTDIR);
        }
        Ok(entry.fd.clone())
    }

    // ---- Core Lifecycle FUSE Opcodes ----

    fn op_init(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseInitIn>(payload).ok_or(-LINUX_EINVAL)?;
        if arg.major != FUSE_KERNEL_VERSION {
            return Err(-LINUX_EOPNOTSUPP);
        }
        let minor = arg.minor.min(FUSE_KERNEL_MINOR_VERSION);
        let want_flags = FUSE_ASYNC_READ
            | FUSE_BIG_WRITES
            | FUSE_DONT_MASK
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_ASYNC_DIO
            | FUSE_PARALLEL_DIROPS
            | FUSE_MAX_PAGES
            | FUSE_CACHE_SYMLINKS;
        let negotiated = arg.flags & want_flags;

        {
            let mut g = self.state.write();
            g.initialized = true;
            g.stale_session = false;
            g.logged_statfs = false;
            g.active_minor = minor;
            g.negotiated_flags = negotiated;
        }

        let out = FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor,
            max_readahead: arg.max_readahead.min(MAX_WRITE_SIZE),
            flags: negotiated,
            max_background: 1024,
            congestion_threshold: 768,
            max_write: MAX_WRITE_SIZE,
            time_gran: 1,
            max_pages: MAX_PAGES,
            map_alignment: 0,
            flags2: 0,
            unused: [0; 7],
        };
        tracing::info!(
            tag = %self.tag,
            in_major = arg.major,
            in_minor = arg.minor,
            in_max_readahead = arg.max_readahead,
            in_flags = format_args!("{:#x}", arg.flags),
            out_minor = minor,
            out_flags = format_args!("{:#x}", negotiated),
            out_max_write = out.max_write,
            out_max_pages = out.max_pages,
            "virtio-fs FUSE_INIT negotiated"
        );
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_statfs(&self) -> std::result::Result<Vec<u8>, i32> {
        let root_fd = self.state.read().root_fd.clone().ok_or(-LINUX_ENODEV)?;
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::fstatfs(root_fd.as_raw_fd(), &mut st) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        let (bsize, blocks, bfree, bavail) =
            normalize_statfs_geometry(st.f_bsize, st.f_blocks, st.f_bfree, st.f_bavail);
        let out = FuseStatfsOut {
            st: FuseKstatfs {
                blocks,
                bfree,
                bavail,
                files: st.f_files,
                ffree: st.f_ffree,
                bsize,
                namelen: 255,
                frsize: bsize,
                padding: 0,
                spare: [0; 6],
            },
        };
        let first_statfs = {
            let mut g = self.state.write();
            if g.logged_statfs {
                false
            } else {
                g.logged_statfs = true;
                true
            }
        };
        if first_statfs {
            tracing::info!(
                tag = %self.tag,
                bsize = out.st.bsize,
                iosize = st.f_iosize,
                blocks = out.st.blocks,
                "virtio-fs FUSE_STATFS geometry"
            );
        } else {
            tracing::debug!(
                tag = %self.tag,
                bsize = out.st.bsize,
                blocks = out.st.blocks,
                "virtio-fs FUSE_STATFS"
            );
        }
        Ok(struct_as_bytes(&out).to_vec())
    }
}
