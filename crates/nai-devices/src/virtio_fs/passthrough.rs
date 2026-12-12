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

use crate::bus::GuestMemory;
use crate::virtio::Descriptor;
use crate::virtio_fs::errno::*;
use crate::virtio_fs::fuse_abi::*;
use anyhow::{anyhow, Context, Result};
use nai_protocol::{FsCacheMode, FsXattrMode};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const QUARANTINE_XATTR: &[u8] = b"com.apple.quarantine";
const MAX_WRITE_SIZE: u32 = 1024 * 1024; // 1 MiB
const MAX_PAGES: u16 = 256; // 1 MiB / 4 KiB

/// Snapshot of one active inode mapping (for same-directory snapshot restore).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotInode {
    pub ino: u64,
    pub rel_path: PathBuf,
    pub refcount: u64,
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
                let cpath = CString::new(canon.as_os_str().as_bytes())
                    .context("host path contains NUL")?;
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
        self.next_inode.store(FUSE_ROOT_ID + 1, Ordering::Relaxed);
        Ok(())
    }

    /// Reset FUSE session state (called on VirtIO device reset or `FUSE_DESTROY`).
    pub fn reset_session(&self) {
        let mut g = self.state.write();
        g.initialized = false;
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
        }
    }

    /// Restore snapshot state. If `self.host_path()` matches `snap.host_path`, preserve the inode
    /// table and FUSE session flags so an already-mounted guest continues working seamlessly;
    /// otherwise keep the freshly bound directory (fork rebind).
    pub fn restore_snapshot(&self, snap: &VirtioFsSnapshot) {
        let current_path = self.host_path();
        if current_path.is_none() || current_path != snap.host_path {
            // Rebound to a different host directory (or unbound slot): keep fresh root state
            return;
        }
        let mut g = self.state.write();
        let Some(root_fd) = g.root_fd.clone() else {
            return;
        };
        g.initialized = snap.initialized;
        g.active_minor = snap.active_minor;
        g.negotiated_flags = snap.negotiated_flags;
        self.next_inode
            .store(snap.next_inode.max(FUSE_ROOT_ID + 1), Ordering::Relaxed);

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
    }

    /// Entry point invoked by `VirtioFsBackend::process_chain`.
    pub fn handle_chain(&self, chain: &[Descriptor], mem: &dyn GuestMemory) -> u32 {
        let mut reader = DescReader::new(chain, mem);
        let mut writer = DescWriter::new(chain, mem);

        let Some(in_hdr) = reader.read_struct::<FuseInHeader>() else {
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
                self.reset_session();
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
            Err(neg_errno) => write_fuse_reply(&mut writer, in_hdr.unique, neg_errno, &[]),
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
        if mutating && g.read_only {
            return Err(-LINUX_EROFS);
        }
        Ok(())
    }

    fn lookup_or_insert_child(
        &self,
        parent_ino: u64,
        name: &CStr,
    ) -> std::result::Result<FuseEntryOut, i32> {
        validate_single_component(name.to_bytes())?;
        let (parent_fd, parent_rel, cache_mode) = {
            let g = self.state.read();
            let p = g.inodes.get(&parent_ino).ok_or(-LINUX_ENOENT)?;
            if !p.is_dir {
                return Err(-LINUX_ENOTDIR);
            }
            (p.fd.clone(), p.rel_path.clone(), g.cache_mode)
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
            generation: 0,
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

    // ---- FUSE Opcode Implementations ----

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
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_lookup(&self, parent: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let name = extract_cstr(payload)?;
        let entry = self.lookup_or_insert_child(parent, &name)?;
        Ok(struct_as_bytes(&entry).to_vec())
    }

    fn op_getattr(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let arg = read_struct::<FuseGetattrIn>(payload);
        let (fd, cache_mode) = {
            let g = self.state.read();
            let fd = if let Some(a) = arg {
                if (a.getattr_flags & FUSE_GETATTR_FH) != 0 {
                    g.file_handles
                        .get(&a.fh)
                        .map(|h| h.fd.clone())
                        .or_else(|| g.inodes.get(&nodeid).map(|i| i.fd.clone()))
                } else {
                    g.inodes.get(&nodeid).map(|i| i.fd.clone())
                }
            } else {
                g.inodes.get(&nodeid).map(|i| i.fd.clone())
            };
            (fd.ok_or(-LINUX_ENOENT)?, g.cache_mode)
        };
        let st = fstat_fd(fd.as_raw_fd())?;
        let (_, attr_valid) = Self::timeouts(cache_mode);
        let out = FuseAttrOut {
            attr_valid,
            attr_valid_nsec: 0,
            dummy: 0,
            attr: stat_to_fuse_attr(nodeid, &st),
        };
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_setattr(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseSetattrIn>(payload).ok_or(-LINUX_EINVAL)?;

        let (root_fd, inode_fd, rel_path, fh_fd, cache_mode) = {
            let g = self.state.read();
            let root = g.root_fd.clone().ok_or(-LINUX_ENODEV)?;
            let inode = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            let fh_fd = if (arg.valid & FATTR_FH) != 0 {
                g.file_handles.get(&arg.fh).map(|h| h.fd.clone())
            } else {
                None
            };
            (
                root,
                inode.fd.clone(),
                inode.rel_path.clone(),
                fh_fd,
                g.cache_mode,
            )
        };

        // Handle truncate
        if (arg.valid & FATTR_SIZE) != 0 {
            let res = if let Some(ref f) = fh_fd {
                unsafe { libc::ftruncate(f.as_raw_fd(), arg.size as libc::off_t) }
            } else {
                let rw_fd = open_rel_path_with_flags(
                    root_fd.as_raw_fd(),
                    &rel_path,
                    libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )?;
                unsafe { libc::ftruncate(rw_fd.as_raw_fd(), arg.size as libc::off_t) }
            };
            if res != 0 {
                return Err(last_os_error_fuse());
            }
        }

        // Handle chmod
        if (arg.valid & FATTR_MODE) != 0 {
            let mode = (arg.mode & 0o7777) as libc::mode_t;
            let mut res = unsafe { libc::fchmod(inode_fd.as_raw_fd(), mode) };
            if res != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
                if let Ok((pfd, leaf)) = open_parent_and_leaf(root_fd.as_raw_fd(), &rel_path) {
                    res = unsafe {
                        libc::fchmodat(pfd.as_raw_fd(), leaf.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW)
                    };
                }
            }
            if res != 0 {
                return Err(last_os_error_fuse());
            }
        }

        // Handle chown (best-effort on unprivileged host: ignore EPERM when uid/gid match or unprivileged)
        if (arg.valid & (FATTR_UID | FATTR_GID)) != 0 {
            let uid = if (arg.valid & FATTR_UID) != 0 {
                arg.uid as libc::uid_t
            } else {
                u32::MAX as libc::uid_t
            };
            let gid = if (arg.valid & FATTR_GID) != 0 {
                arg.gid as libc::gid_t
            } else {
                u32::MAX as libc::gid_t
            };
            let res = unsafe { libc::fchown(inode_fd.as_raw_fd(), uid, gid) };
            if res != 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                // Ignore EPERM when running unprivileged host user (matches Docker/VirtioFS desktop UX)
                if err != libc::EPERM {
                    return Err(-host_errno_to_linux(err));
                }
            }
        }

        // Handle utimens
        if (arg.valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW)) != 0 {
            let atime = if (arg.valid & FATTR_ATIME_NOW) != 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_NOW,
                }
            } else if (arg.valid & FATTR_ATIME) != 0 {
                libc::timespec {
                    tv_sec: arg.atime as libc::time_t,
                    tv_nsec: arg.atimensec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                }
            };
            let mtime = if (arg.valid & FATTR_MTIME_NOW) != 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_NOW,
                }
            } else if (arg.valid & FATTR_MTIME) != 0 {
                libc::timespec {
                    tv_sec: arg.mtime as libc::time_t,
                    tv_nsec: arg.mtimensec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                }
            };
            let times = [atime, mtime];
            let mut res = unsafe { libc::futimens(inode_fd.as_raw_fd(), times.as_ptr()) };
            if res != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
                if let Ok((pfd, leaf)) = open_parent_and_leaf(root_fd.as_raw_fd(), &rel_path) {
                    res = unsafe {
                        libc::utimensat(
                            pfd.as_raw_fd(),
                            leaf.as_ptr(),
                            times.as_ptr(),
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                }
            }
            if res != 0 {
                return Err(last_os_error_fuse());
            }
        }

        let st = fstat_fd(inode_fd.as_raw_fd())?;
        let (_, attr_valid) = Self::timeouts(cache_mode);
        let out = FuseAttrOut {
            attr_valid,
            attr_valid_nsec: 0,
            dummy: 0,
            attr: stat_to_fuse_attr(nodeid, &st),
        };
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_readlink(&self, nodeid: u64) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let (root_fd, rel_path) = {
            let g = self.state.read();
            let root = g.root_fd.clone().ok_or(-LINUX_ENODEV)?;
            let inode = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            (root, inode.rel_path.clone())
        };
        let (pfd, leaf) = open_parent_and_leaf(root_fd.as_raw_fd(), &rel_path)?;
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::readlinkat(
                pfd.as_raw_fd(),
                leaf.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if n < 0 {
            return Err(last_os_error_fuse());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }

    fn op_symlink(&self, parent: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let (name, target) = extract_two_cstrs(payload)?;
        validate_single_component(name.to_bytes())?;
        let parent_fd = self.get_dir_fd(parent)?;
        let ret = unsafe { libc::symlinkat(target.as_ptr(), parent_fd.as_raw_fd(), name.as_ptr()) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        let entry = self.lookup_or_insert_child(parent, &name)?;
        Ok(struct_as_bytes(&entry).to_vec())
    }

    fn op_mknod(&self, parent: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseMknodIn>(payload).ok_or(-LINUX_EINVAL)?;
        let name = extract_cstr(&payload[std::mem::size_of::<FuseMknodIn>()..])?;
        validate_single_component(name.to_bytes())?;
        let parent_fd = self.get_dir_fd(parent)?;
        let ftype = arg.mode & (libc::S_IFMT as u32);
        let perm = (arg.mode & !arg.umask & 0o7777) as libc::mode_t;
        if ftype == (libc::S_IFREG as u32) || ftype == 0 {
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    perm as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(last_os_error_fuse());
            }
            unsafe { libc::close(fd) };
            let entry = self.lookup_or_insert_child(parent, &name)?;
            Ok(struct_as_bytes(&entry).to_vec())
        } else {
            Err(-LINUX_EOPNOTSUPP)
        }
    }

    fn op_mkdir(&self, parent: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseMkdirIn>(payload).ok_or(-LINUX_EINVAL)?;
        let name = extract_cstr(&payload[std::mem::size_of::<FuseMkdirIn>()..])?;
        validate_single_component(name.to_bytes())?;
        let parent_fd = self.get_dir_fd(parent)?;
        let mode = (arg.mode & !arg.umask & 0o7777) as libc::mode_t;
        let ret = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), name.as_ptr(), mode) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        let entry = self.lookup_or_insert_child(parent, &name)?;
        Ok(struct_as_bytes(&entry).to_vec())
    }

    fn op_unlink(&self, parent: u64, payload: &[u8], is_dir: bool) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let name = extract_cstr(payload)?;
        validate_single_component(name.to_bytes())?;
        let parent_fd = self.get_dir_fd(parent)?;
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        let ret = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), name.as_ptr(), flags) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        Ok(Vec::new())
    }

    fn op_rename(&self, olddir: u64, payload: &[u8], v2: bool) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let (newdir, flags, rest) = if v2 {
            let arg = read_struct::<FuseRename2In>(payload).ok_or(-LINUX_EINVAL)?;
            (arg.newdir, arg.flags, &payload[std::mem::size_of::<FuseRename2In>()..])
        } else {
            let arg = read_struct::<FuseRenameIn>(payload).ok_or(-LINUX_EINVAL)?;
            (arg.newdir, 0, &payload[std::mem::size_of::<FuseRenameIn>()..])
        };
        let (oldname, newname) = extract_two_cstrs(rest)?;
        validate_single_component(oldname.to_bytes())?;
        validate_single_component(newname.to_bytes())?;

        let (old_fd, old_rel, new_fd, new_rel) = {
            let g = self.state.read();
            let o = g.inodes.get(&olddir).ok_or(-LINUX_ENOENT)?;
            let n = g.inodes.get(&newdir).ok_or(-LINUX_ENOENT)?;
            if !o.is_dir || !n.is_dir {
                return Err(-LINUX_ENOTDIR);
            }
            (o.fd.clone(), o.rel_path.clone(), n.fd.clone(), n.rel_path.clone())
        };

        let moved_key = fstatat_nofollow(old_fd.as_raw_fd(), &oldname)
            .ok()
            .map(|st| stat_key(&st));

        let ret = if flags == 0 {
            unsafe {
                libc::renameat(
                    old_fd.as_raw_fd(),
                    oldname.as_ptr(),
                    new_fd.as_raw_fd(),
                    newname.as_ptr(),
                )
            }
        } else {
            #[cfg(target_os = "macos")]
            {
                let mut darwin_flags: libc::c_uint = 0;
                if (flags & RENAME_NOREPLACE) != 0 {
                    darwin_flags |= libc::RENAME_EXCL;
                }
                if (flags & RENAME_EXCHANGE) != 0 {
                    darwin_flags |= libc::RENAME_SWAP;
                }
                if (flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE)) != 0 {
                    return Err(-LINUX_EINVAL);
                }
                unsafe {
                    libc::renameatx_np(
                        old_fd.as_raw_fd(),
                        oldname.as_ptr(),
                        new_fd.as_raw_fd(),
                        newname.as_ptr(),
                        darwin_flags,
                    )
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                return Err(-LINUX_EINVAL);
            }
        };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }

        // Update tracked rel_path for moved inode (and descendants if directory)
        let old_child_rel = old_rel.join(OsStr::from_bytes(oldname.to_bytes()));
        let new_child_rel = new_rel.join(OsStr::from_bytes(newname.to_bytes()));
        let mut g = self.state.write();
        if let Some(key) = moved_key {
            if let Some(&ino) = g.by_key.get(&key) {
                if let Some(entry) = g.inodes.get_mut(&ino) {
                    entry.rel_path = new_child_rel.clone();
                }
            }
        }
        for entry in g.inodes.values_mut() {
            if let Ok(suffix) = entry.rel_path.strip_prefix(&old_child_rel) {
                entry.rel_path = if suffix.as_os_str().is_empty() {
                    new_child_rel.clone()
                } else {
                    new_child_rel.join(suffix)
                };
            }
        }

        Ok(Vec::new())
    }

    fn op_link(&self, newparent: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseLinkIn>(payload).ok_or(-LINUX_EINVAL)?;
        let newname = extract_cstr(&payload[std::mem::size_of::<FuseLinkIn>()..])?;
        validate_single_component(newname.to_bytes())?;

        let (root_fd, old_rel, new_parent_fd) = {
            let g = self.state.read();
            let root = g.root_fd.clone().ok_or(-LINUX_ENODEV)?;
            let old = g.inodes.get(&arg.oldnodeid).ok_or(-LINUX_ENOENT)?;
            let np = g.inodes.get(&newparent).ok_or(-LINUX_ENOENT)?;
            if !np.is_dir {
                return Err(-LINUX_ENOTDIR);
            }
            (root, old.rel_path.clone(), np.fd.clone())
        };
        let (old_pfd, old_leaf) = open_parent_and_leaf(root_fd.as_raw_fd(), &old_rel)?;
        let ret = unsafe {
            libc::linkat(
                old_pfd.as_raw_fd(),
                old_leaf.as_ptr(),
                new_parent_fd.as_raw_fd(),
                newname.as_ptr(),
                0,
            )
        };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        let entry = self.lookup_or_insert_child(newparent, &newname)?;
        Ok(struct_as_bytes(&entry).to_vec())
    }

    fn op_open(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseOpenIn>(payload).ok_or(-LINUX_EINVAL)?;
        let wants_write = fuse_open_flags_is_write(arg.flags);
        self.require_bound_ro_check(wants_write)?;

        let (root_fd, rel_path, cache_mode) = {
            let g = self.state.read();
            let root = g.root_fd.clone().ok_or(-LINUX_ENODEV)?;
            let inode = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            (root, inode.rel_path.clone(), g.cache_mode)
        };

        let host_flags = fuse_open_flags_to_host(arg.flags) & !(libc::O_CREAT | libc::O_EXCL);
        let fd = open_rel_path_with_flags(root_fd.as_raw_fd(), &rel_path, host_flags)?;
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.state
            .write()
            .file_handles
            .insert(fh, FileHandle { fd: Arc::new(fd) });

        let out = FuseOpenOut {
            fh,
            open_flags: Self::open_flags_for_cache(cache_mode),
            padding: 0,
        };
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_create(&self, parent: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseCreateIn>(payload).ok_or(-LINUX_EINVAL)?;
        let name = extract_cstr(&payload[std::mem::size_of::<FuseCreateIn>()..])?;
        validate_single_component(name.to_bytes())?;

        let (parent_fd, cache_mode) = {
            let g = self.state.read();
            let p = g.inodes.get(&parent).ok_or(-LINUX_ENOENT)?;
            if !p.is_dir {
                return Err(-LINUX_ENOTDIR);
            }
            (p.fd.clone(), g.cache_mode)
        };

        let host_flags = fuse_open_flags_to_host(arg.flags) | libc::O_CREAT;
        let mode = (arg.mode & !arg.umask & 0o7777) as libc::mode_t;
        let raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                name.as_ptr(),
                host_flags,
                mode as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(last_os_error_fuse());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let entry = self.lookup_or_insert_child(parent, &name)?;

        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.state
            .write()
            .file_handles
            .insert(fh, FileHandle { fd: Arc::new(fd) });

        let open_out = FuseOpenOut {
            fh,
            open_flags: Self::open_flags_for_cache(cache_mode),
            padding: 0,
        };
        let mut out = Vec::with_capacity(
            std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseOpenOut>(),
        );
        out.extend_from_slice(struct_as_bytes(&entry));
        out.extend_from_slice(struct_as_bytes(&open_out));
        Ok(out)
    }

    /// Zero-copy `FUSE_READ` directly into guest physical RAM descriptors via `pread(2)`.
    fn handle_read(
        &self,
        in_hdr: &FuseInHeader,
        reader: &mut DescReader<'_>,
        writer: &mut DescWriter<'_>,
    ) -> u32 {
        if let Err(e) = self.require_bound_ro_check(false) {
            return write_fuse_reply(writer, in_hdr.unique, e, &[]);
        }
        let Some(arg) = reader.read_struct::<FuseReadIn>() else {
            return write_fuse_reply(writer, in_hdr.unique, -LINUX_EINVAL, &[]);
        };
        let Some(fd) = self.state.read().file_handles.get(&arg.fh).map(|h| h.fd.clone()) else {
            return write_fuse_reply(writer, in_hdr.unique, -LINUX_EBADF, &[]);
        };

        // Reserve 16 bytes for FuseOutHeader, stream file data directly into subsequent writable space
        let hdr_mark = writer.reserve_header();
        let req_size = (arg.size as usize).min(writer.remaining());
        match writer.write_from_pread(fd.as_raw_fd(), arg.offset as libc::off_t, req_size) {
            Ok(bytes_read) => {
                let total_len = (std::mem::size_of::<FuseOutHeader>() + bytes_read) as u32;
                let out_hdr = FuseOutHeader {
                    len: total_len,
                    error: 0,
                    unique: in_hdr.unique,
                };
                writer.patch_header(hdr_mark, &out_hdr);
                total_len
            }
            Err(neg_errno) => {
                let out_hdr = FuseOutHeader {
                    len: std::mem::size_of::<FuseOutHeader>() as u32,
                    error: neg_errno,
                    unique: in_hdr.unique,
                };
                writer.patch_header(hdr_mark, &out_hdr);
                std::mem::size_of::<FuseOutHeader>() as u32
            }
        }
    }

    /// Zero-copy `FUSE_WRITE` directly from guest physical RAM descriptors via `pwrite(2)`.
    fn handle_write(
        &self,
        in_hdr: &FuseInHeader,
        reader: &mut DescReader<'_>,
        writer: &mut DescWriter<'_>,
    ) -> u32 {
        if let Err(e) = self.require_bound_ro_check(true) {
            return write_fuse_reply(writer, in_hdr.unique, e, &[]);
        }
        let Some(arg) = reader.read_struct::<FuseWriteIn>() else {
            return write_fuse_reply(writer, in_hdr.unique, -LINUX_EINVAL, &[]);
        };
        let Some(fd) = self.state.read().file_handles.get(&arg.fh).map(|h| h.fd.clone()) else {
            return write_fuse_reply(writer, in_hdr.unique, -LINUX_EBADF, &[]);
        };

        match reader.read_into_pwrite(fd.as_raw_fd(), arg.offset as libc::off_t, arg.size as usize) {
            Ok(written) => {
                let out = FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                };
                write_fuse_reply(writer, in_hdr.unique, 0, struct_as_bytes(&out))
            }
            Err(neg_errno) => write_fuse_reply(writer, in_hdr.unique, neg_errno, &[]),
        }
    }

    fn op_release(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseReleaseIn>(payload).ok_or(-LINUX_EINVAL)?;
        self.state.write().file_handles.remove(&arg.fh);
        Ok(Vec::new())
    }

    fn op_flush(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseFlushIn>(payload).ok_or(-LINUX_EINVAL)?;
        if self.state.read().file_handles.contains_key(&arg.fh) {
            Ok(Vec::new())
        } else {
            Err(-LINUX_EBADF)
        }
    }

    fn op_fsync(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseFsyncIn>(payload).ok_or(-LINUX_EINVAL)?;
        let fd = self
            .state
            .read()
            .file_handles
            .get(&arg.fh)
            .map(|h| h.fd.clone())
            .ok_or(-LINUX_EBADF)?;
        let ret = unsafe { libc::fsync(fd.as_raw_fd()) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        Ok(Vec::new())
    }

    fn op_opendir(&self, nodeid: u64) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let (dir_fd, cache_mode) = {
            let g = self.state.read();
            let inode = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            if !inode.is_dir {
                return Err(-LINUX_ENOTDIR);
            }
            (inode.fd.clone(), g.cache_mode)
        };

        let entries = read_all_dir_entries(dir_fd.as_raw_fd())?;
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.state
            .write()
            .dir_handles
            .insert(fh, DirHandle { inode: nodeid, entries });

        let open_flags = match cache_mode {
            FsCacheMode::Always => FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR,
            _ => 0,
        };
        let out = FuseOpenOut {
            fh,
            open_flags,
            padding: 0,
        };
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_readdir(&self, payload: &[u8], plus: bool) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let arg = read_struct::<FuseReadIn>(payload).ok_or(-LINUX_EINVAL)?;

        // Refresh directory snapshot when rewound to offset 0
        if arg.offset == 0 {
            let dir_info = {
                let g = self.state.read();
                g.dir_handles.get(&arg.fh).and_then(|dh| {
                    g.inodes.get(&dh.inode).map(|i| (dh.inode, i.fd.clone()))
                })
            };
            if let Some((_, dir_fd)) = dir_info {
                if let Ok(fresh) = read_all_dir_entries(dir_fd.as_raw_fd()) {
                    if let Some(dh) = self.state.write().dir_handles.get_mut(&arg.fh) {
                        dh.entries = fresh;
                    }
                }
            }
        }

        let (parent_ino, entries) = {
            let g = self.state.read();
            let dh = g.dir_handles.get(&arg.fh).ok_or(-LINUX_EBADF)?;
            (dh.inode, dh.entries.clone())
        };

        let max_bytes = (arg.size as usize).min(MAX_WRITE_SIZE as usize);
        let mut out = Vec::with_capacity(max_bytes.min(64 * 1024));
        let start = arg.offset as usize;

        for (idx, ent) in entries.iter().enumerate().skip(start) {
            let next_off = (idx + 1) as u64;
            if plus {
                let is_dot = ent.name == b"." || ent.name == b"..";
                let entry_out = if is_dot {
                    FuseEntryOut::default()
                } else {
                    let Ok(cname) = CString::new(ent.name.clone()) else {
                        continue;
                    };
                    match self.lookup_or_insert_child(parent_ino, &cname) {
                        Ok(e) => e,
                        Err(_) => continue,
                    }
                };
                let rec_len = fuse_dirent_align(std::mem::size_of::<FuseDirentplus>() + ent.name.len());
                if out.len() + rec_len > max_bytes {
                    if !is_dot && entry_out.nodeid != 0 {
                        self.do_forget(entry_out.nodeid, 1);
                    }
                    break;
                }
                let dp = FuseDirentplus {
                    entry_out,
                    dirent: FuseDirent {
                        ino: if is_dot { ent.d_ino } else { entry_out.nodeid },
                        off: next_off,
                        namelen: ent.name.len() as u32,
                        dtype: ent.d_type,
                    },
                };
                out.extend_from_slice(struct_as_bytes(&dp));
                out.extend_from_slice(&ent.name);
                let pad = rec_len - std::mem::size_of::<FuseDirentplus>() - ent.name.len();
                out.resize(out.len() + pad, 0);
            } else {
                let rec_len = fuse_dirent_align(std::mem::size_of::<FuseDirent>() + ent.name.len());
                if out.len() + rec_len > max_bytes {
                    break;
                }
                let d = FuseDirent {
                    ino: ent.d_ino,
                    off: next_off,
                    namelen: ent.name.len() as u32,
                    dtype: ent.d_type,
                };
                out.extend_from_slice(struct_as_bytes(&d));
                out.extend_from_slice(&ent.name);
                let pad = rec_len - std::mem::size_of::<FuseDirent>() - ent.name.len();
                out.resize(out.len() + pad, 0);
            }
        }
        Ok(out)
    }

    fn op_releasedir(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseReleaseIn>(payload).ok_or(-LINUX_EINVAL)?;
        self.state.write().dir_handles.remove(&arg.fh);
        Ok(Vec::new())
    }

    fn op_fsyncdir(&self, nodeid: u64) -> std::result::Result<Vec<u8>, i32> {
        let dir_fd = self.get_dir_fd(nodeid)?;
        let ret = unsafe { libc::fsync(dir_fd.as_raw_fd()) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        Ok(Vec::new())
    }

    fn op_statfs(&self) -> std::result::Result<Vec<u8>, i32> {
        let root_fd = self
            .state
            .read()
            .root_fd
            .clone()
            .ok_or(-LINUX_ENODEV)?;
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::fstatfs(root_fd.as_raw_fd(), &mut st) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        let out = FuseStatfsOut {
            st: FuseKstatfs {
                blocks: st.f_blocks,
                bfree: st.f_bfree,
                bavail: st.f_bavail,
                files: st.f_files,
                ffree: st.f_ffree,
                bsize: st.f_bsize,
                namelen: 255,
                frsize: st.f_bsize,
                padding: 0,
                spare: [0; 6],
            },
        };
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_access(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseAccessIn>(payload).ok_or(-LINUX_EINVAL)?;
        let wants_write = (arg.mask & (libc::W_OK as u32)) != 0;
        self.require_bound_ro_check(wants_write)?;
        if !self.state.read().inodes.contains_key(&nodeid) {
            return Err(-LINUX_ENOENT);
        }
        Ok(Vec::new())
    }

    fn op_getxattr(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let arg = read_struct::<FuseGetxattrIn>(payload).ok_or(-LINUX_EINVAL)?;
        let name = extract_cstr(&payload[std::mem::size_of::<FuseGetxattrIn>()..])?;
        let (fd, xattr_mode) = {
            let g = self.state.read();
            let i = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            (i.fd.clone(), g.xattr_mode)
        };
        match xattr_mode {
            FsXattrMode::Off => return Err(-LINUX_EOPNOTSUPP),
            FsXattrMode::NoQuarantine if name.to_bytes() == QUARANTINE_XATTR => {
                return Err(-LINUX_ENODATA);
            }
            _ => {}
        }

        #[cfg(target_os = "macos")]
        {
            if arg.size == 0 {
                let sz = unsafe {
                    libc::fgetxattr(fd.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0, 0, 0)
                };
                if sz < 0 {
                    return Err(last_os_error_fuse());
                }
                let out = FuseGetxattrOut {
                    size: sz as u32,
                    padding: 0,
                };
                Ok(struct_as_bytes(&out).to_vec())
            } else {
                let mut buf = vec![0u8; (arg.size as usize).min(MAX_WRITE_SIZE as usize)];
                let sz = unsafe {
                    libc::fgetxattr(
                        fd.as_raw_fd(),
                        name.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                        0,
                    )
                };
                if sz < 0 {
                    return Err(last_os_error_fuse());
                }
                buf.truncate(sz as usize);
                Ok(buf)
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (arg, fd);
            Err(-LINUX_EOPNOTSUPP)
        }
    }

    fn op_listxattr(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let arg = read_struct::<FuseGetxattrIn>(payload).ok_or(-LINUX_EINVAL)?;
        let (fd, xattr_mode) = {
            let g = self.state.read();
            let i = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            (i.fd.clone(), g.xattr_mode)
        };
        if xattr_mode == FsXattrMode::Off {
            return Err(-LINUX_EOPNOTSUPP);
        }

        #[cfg(target_os = "macos")]
        {
            let raw_len = unsafe { libc::flistxattr(fd.as_raw_fd(), std::ptr::null_mut(), 0, 0) };
            if raw_len < 0 {
                return Err(last_os_error_fuse());
            }
            let mut list = vec![0u8; raw_len as usize];
            if raw_len > 0 {
                let n = unsafe {
                    libc::flistxattr(
                        fd.as_raw_fd(),
                        list.as_mut_ptr() as *mut libc::c_char,
                        list.len(),
                        0,
                    )
                };
                if n < 0 {
                    return Err(last_os_error_fuse());
                }
                list.truncate(n as usize);
            }
            if xattr_mode == FsXattrMode::NoQuarantine {
                list = filter_xattr_list(&list, QUARANTINE_XATTR);
            }

            if arg.size == 0 {
                let out = FuseGetxattrOut {
                    size: list.len() as u32,
                    padding: 0,
                };
                Ok(struct_as_bytes(&out).to_vec())
            } else if (arg.size as usize) < list.len() {
                Err(-LINUX_ERANGE)
            } else {
                Ok(list)
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (arg, fd);
            Err(-LINUX_EOPNOTSUPP)
        }
    }

    fn op_setxattr(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseSetxattrIn>(payload).ok_or(-LINUX_EINVAL)?;
        let rest = &payload[std::mem::size_of::<FuseSetxattrIn>()..];
        let nul_pos = rest.iter().position(|&b| b == 0).ok_or(-LINUX_EINVAL)?;
        let name = CString::new(&rest[..nul_pos]).map_err(|_| -LINUX_EINVAL)?;
        let val = &rest[nul_pos + 1..];
        let val = &val[..val.len().min(arg.size as usize)];

        let (fd, xattr_mode) = {
            let g = self.state.read();
            let i = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            (i.fd.clone(), g.xattr_mode)
        };
        if xattr_mode == FsXattrMode::Off {
            return Err(-LINUX_EOPNOTSUPP);
        }

        #[cfg(target_os = "macos")]
        {
            let ret = unsafe {
                libc::fsetxattr(
                    fd.as_raw_fd(),
                    name.as_ptr(),
                    val.as_ptr() as *const libc::c_void,
                    val.len(),
                    0,
                    arg.flags as libc::c_int,
                )
            };
            if ret != 0 {
                return Err(last_os_error_fuse());
            }
            Ok(Vec::new())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (fd, name, val);
            Err(-LINUX_EOPNOTSUPP)
        }
    }

    fn op_removexattr(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let name = extract_cstr(payload)?;
        let (fd, xattr_mode) = {
            let g = self.state.read();
            let i = g.inodes.get(&nodeid).ok_or(-LINUX_ENOENT)?;
            (i.fd.clone(), g.xattr_mode)
        };
        if xattr_mode == FsXattrMode::Off {
            return Err(-LINUX_EOPNOTSUPP);
        }

        #[cfg(target_os = "macos")]
        {
            let ret = unsafe { libc::fremovexattr(fd.as_raw_fd(), name.as_ptr(), 0) };
            if ret != 0 {
                return Err(last_os_error_fuse());
            }
            Ok(Vec::new())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (fd, name);
            Err(-LINUX_EOPNOTSUPP)
        }
    }

    fn op_fallocate(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let arg = read_struct::<FuseFallocateIn>(payload).ok_or(-LINUX_EINVAL)?;
        if arg.mode != 0 {
            return Err(-LINUX_EOPNOTSUPP);
        }
        let fd = self
            .state
            .read()
            .file_handles
            .get(&arg.fh)
            .map(|h| h.fd.clone())
            .ok_or(-LINUX_EBADF)?;
        let st = fstat_fd(fd.as_raw_fd())?;
        let target = arg.offset.checked_add(arg.length).ok_or(-LINUX_EFBIG)?;
        if target > st.st_size as u64 {
            let ret = unsafe { libc::ftruncate(fd.as_raw_fd(), target as libc::off_t) };
            if ret != 0 {
                return Err(last_os_error_fuse());
            }
        }
        Ok(Vec::new())
    }

    fn op_lseek(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let arg = read_struct::<FuseLseekIn>(payload).ok_or(-LINUX_EINVAL)?;
        let fd = self
            .state
            .read()
            .file_handles
            .get(&arg.fh)
            .map(|h| h.fd.clone())
            .ok_or(-LINUX_EBADF)?;
        let off = unsafe {
            libc::lseek(
                fd.as_raw_fd(),
                arg.offset as libc::off_t,
                arg.whence as libc::c_int,
            )
        };
        if off < 0 {
            return Err(last_os_error_fuse());
        }
        let out = FuseLseekOut { offset: off as u64 };
        Ok(struct_as_bytes(&out).to_vec())
    }

    fn op_syncfs(&self) -> std::result::Result<Vec<u8>, i32> {
        let root_fd = self
            .state
            .read()
            .root_fd
            .clone()
            .ok_or(-LINUX_ENODEV)?;
        let _ = unsafe { libc::fsync(root_fd.as_raw_fd()) };
        Ok(Vec::new())
    }

    fn get_dir_fd(&self, ino: u64) -> std::result::Result<Arc<OwnedFd>, i32> {
        let g = self.state.read();
        let entry = g.inodes.get(&ino).ok_or(-LINUX_ENOENT)?;
        if !entry.is_dir {
            return Err(-LINUX_ENOTDIR);
        }
        Ok(entry.fd.clone())
    }
}

// ============================================================================
// Fd-Anchored Syscall Helpers & Path Safety
// ============================================================================

fn validate_single_component(bytes: &[u8]) -> std::result::Result<(), i32> {
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        return Err(-LINUX_EINVAL);
    }
    Ok(())
}

fn extract_cstr(bytes: &[u8]) -> std::result::Result<CString, i32> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    CString::new(&bytes[..end]).map_err(|_| -LINUX_EINVAL)
}

fn extract_two_cstrs(bytes: &[u8]) -> std::result::Result<(CString, CString), i32> {
    let first_nul = bytes.iter().position(|&b| b == 0).ok_or(-LINUX_EINVAL)?;
    let first = CString::new(&bytes[..first_nul]).map_err(|_| -LINUX_EINVAL)?;
    let rest = &bytes[first_nul + 1..];
    let second_nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let second = CString::new(&rest[..second_nul]).map_err(|_| -LINUX_EINVAL)?;
    Ok((first, second))
}

fn filter_xattr_list(raw: &[u8], drop_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() || entry == drop_name {
            continue;
        }
        out.extend_from_slice(entry);
        out.push(0);
    }
    out
}

fn fstat_fd(fd: RawFd) -> std::result::Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstat(fd, &mut st) };
    if ret != 0 {
        return Err(last_os_error_fuse());
    }
    Ok(st)
}

fn fstatat_nofollow(dirfd: RawFd, name: &CStr) -> std::result::Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if ret != 0 {
        return Err(last_os_error_fuse());
    }
    Ok(st)
}

fn stat_key(st: &libc::stat) -> InodeKey {
    InodeKey {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    }
}

fn stat_to_fuse_attr(ino: u64, st: &libc::stat) -> FuseAttr {
    FuseAttr {
        ino,
        size: st.st_size as u64,
        blocks: st.st_blocks as u64,
        atime: st.st_atime as u64,
        mtime: st.st_mtime as u64,
        ctime: st.st_ctime as u64,
        atimensec: st.st_atime_nsec as u32,
        mtimensec: st.st_mtime_nsec as u32,
        ctimensec: st.st_ctime_nsec as u32,
        mode: st.st_mode as u32,
        nlink: st.st_nlink as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        rdev: st.st_rdev as u32,
        blksize: st.st_blksize as u32,
        flags: 0,
    }
}

fn open_inode_at(dirfd: RawFd, name: &CStr, st: &libc::stat) -> std::result::Result<OwnedFd, i32> {
    let ftype = st.st_mode & libc::S_IFMT;
    let raw = if ftype == libc::S_IFDIR {
        unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        }
    } else if ftype == libc::S_IFLNK {
        #[cfg(target_os = "macos")]
        {
            unsafe {
                libc::openat(
                    dirfd,
                    name.as_ptr(),
                    libc::O_SYMLINK | libc::O_EVTONLY | libc::O_CLOEXEC,
                )
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            unsafe { libc::openat(dirfd, name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) }
        }
    } else if ftype == libc::S_IFREG {
        let fd = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            fd
        } else {
            #[cfg(target_os = "macos")]
            {
                unsafe {
                    libc::openat(
                        dirfd,
                        name.as_ptr(),
                        libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                fd
            }
        }
    } else {
        #[cfg(target_os = "macos")]
        {
            unsafe {
                libc::openat(
                    dirfd,
                    name.as_ptr(),
                    libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            unsafe { libc::openat(dirfd, name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) }
        }
    };
    if raw < 0 {
        return Err(last_os_error_fuse());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Safely walk `rel_path` component-by-component starting at `root_fd`, never following symlinks,
/// returning the parent directory `OwnedFd` and final single-component `CString`.
fn open_parent_and_leaf(
    root_fd: RawFd,
    rel_path: &Path,
) -> std::result::Result<(OwnedFd, CString), i32> {
    let mut comps: Vec<CString> = Vec::new();
    for c in rel_path.components() {
        match c {
            Component::Normal(s) => {
                validate_single_component(s.as_bytes())?;
                comps.push(CString::new(s.as_bytes()).map_err(|_| -LINUX_EINVAL)?);
            }
            _ => return Err(-LINUX_EINVAL),
        }
    }
    let leaf = comps.pop().ok_or(-LINUX_EINVAL)?;
    let dup_root = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_root < 0 {
        return Err(last_os_error_fuse());
    }
    let mut cur = unsafe { OwnedFd::from_raw_fd(dup_root) };
    for dir in comps {
        let next = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            return Err(last_os_error_fuse());
        }
        cur = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok((cur, leaf))
}

fn open_rel_path_with_flags(
    root_fd: RawFd,
    rel_path: &Path,
    flags: libc::c_int,
) -> std::result::Result<OwnedFd, i32> {
    if rel_path.as_os_str().is_empty() {
        let dup = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(last_os_error_fuse());
        }
        return Ok(unsafe { OwnedFd::from_raw_fd(dup) });
    }
    let (pfd, leaf) = open_parent_and_leaf(root_fd, rel_path)?;
    let raw = unsafe { libc::openat(pfd.as_raw_fd(), leaf.as_ptr(), flags) };
    if raw < 0 {
        return Err(last_os_error_fuse());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn open_rel_path_anchored(
    root_fd: RawFd,
    rel_path: &Path,
) -> std::result::Result<(OwnedFd, libc::stat), i32> {
    let (pfd, leaf) = open_parent_and_leaf(root_fd, rel_path)?;
    let st = fstatat_nofollow(pfd.as_raw_fd(), &leaf)?;
    let fd = open_inode_at(pfd.as_raw_fd(), &leaf, &st)?;
    Ok((fd, st))
}

fn read_all_dir_entries(dir_fd: RawFd) -> std::result::Result<Vec<DirEntrySnap>, i32> {
    let dup = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(last_os_error_fuse());
    }
    unsafe {
        libc::lseek(dup, 0, libc::SEEK_SET);
    }
    let dirp = unsafe { libc::fdopendir(dup) };
    if dirp.is_null() {
        unsafe { libc::close(dup) };
        return Err(last_os_error_fuse());
    }
    let mut entries = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }
            .to_bytes()
            .to_vec();
        let d_ino = unsafe { (*ent).d_ino };
        let d_type = unsafe { (*ent).d_type as u32 };
        entries.push(DirEntrySnap {
            name,
            d_ino,
            d_type,
        });
    }
    unsafe { libc::closedir(dirp) };
    Ok(entries)
}

// ============================================================================
// Zero-Copy Scatter-Gather Descriptor Streams
// ============================================================================

struct DescReader<'a> {
    chain: &'a [Descriptor],
    mem: &'a dyn GuestMemory,
    idx: usize,
    off: usize,
}

impl<'a> DescReader<'a> {
    fn new(chain: &'a [Descriptor], mem: &'a dyn GuestMemory) -> Self {
        let mut r = Self {
            chain,
            mem,
            idx: 0,
            off: 0,
        };
        r.advance_to_readable();
        r
    }

    fn advance_to_readable(&mut self) {
        while self.idx < self.chain.len() {
            let d = &self.chain[self.idx];
            if d.is_write_only() {
                self.idx = self.chain.len();
                return;
            }
            if self.off < d.len as usize {
                return;
            }
            self.idx += 1;
            self.off = 0;
        }
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> bool {
        while !dst.is_empty() {
            self.advance_to_readable();
            if self.idx >= self.chain.len() {
                return false;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(dst.len());
            if self
                .mem
                .read_bytes(d.addr + self.off as u64, &mut dst[..take])
                .is_err()
            {
                return false;
            }
            self.off += take;
            dst = &mut dst[take..];
        }
        true
    }

    fn read_struct<T: Copy + Default>(&mut self) -> Option<T> {
        let mut buf = vec![0u8; std::mem::size_of::<T>()];
        if !self.read_exact(&mut buf) {
            return None;
        }
        read_struct::<T>(&buf)
    }

    fn read_vec(&mut self, max_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(max_len.min(4096));
        let mut rem = max_len;
        while rem > 0 {
            self.advance_to_readable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(rem);
            let old = out.len();
            out.resize(old + take, 0);
            if self
                .mem
                .read_bytes(d.addr + self.off as u64, &mut out[old..])
                .is_err()
            {
                out.truncate(old);
                break;
            }
            self.off += take;
            rem -= take;
        }
        out
    }

    /// Zero-copy `pwrite` directly from readable descriptors (falls back to scratch buffer if HVA unavailable).
    fn read_into_pwrite(
        &mut self,
        fd: RawFd,
        mut file_off: libc::off_t,
        mut rem: usize,
    ) -> std::result::Result<usize, i32> {
        let mut total = 0usize;
        let mut scratch = Vec::new();
        while rem > 0 {
            self.advance_to_readable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(rem);
            let gpa = d.addr + self.off as u64;

            let n = if let Some(ptr) = self.mem.translate_hva(gpa, take) {
                unsafe { libc::pwrite(fd, ptr as *const libc::c_void, take, file_off) }
            } else {
                scratch.resize(take, 0);
                if self.mem.read_bytes(gpa, &mut scratch[..take]).is_err() {
                    return Err(-LINUX_EFAULT);
                }
                unsafe { libc::pwrite(fd, scratch.as_ptr() as *const libc::c_void, take, file_off) }
            };
            if n < 0 {
                return Err(last_os_error_fuse());
            }
            let n = n as usize;
            self.off += n;
            file_off += n as libc::off_t;
            total += n;
            rem -= n;
            if n == 0 {
                break;
            }
        }
        Ok(total)
    }
}

struct HeaderMark {
    idx: usize,
    off: usize,
}

struct DescWriter<'a> {
    chain: &'a [Descriptor],
    mem: &'a dyn GuestMemory,
    idx: usize,
    off: usize,
    written: usize,
}

impl<'a> DescWriter<'a> {
    fn new(chain: &'a [Descriptor], mem: &'a dyn GuestMemory) -> Self {
        let first_write = chain
            .iter()
            .position(|d| d.is_write_only())
            .unwrap_or(chain.len());
        Self {
            chain,
            mem,
            idx: first_write,
            off: 0,
            written: 0,
        }
    }

    fn advance_to_writable(&mut self) {
        while self.idx < self.chain.len() {
            let d = &self.chain[self.idx];
            if !d.is_write_only() {
                self.idx += 1;
                self.off = 0;
                continue;
            }
            if self.off < d.len as usize {
                return;
            }
            self.idx += 1;
            self.off = 0;
        }
    }

    fn remaining(&self) -> usize {
        let mut rem = 0usize;
        for (i, d) in self.chain.iter().enumerate().skip(self.idx) {
            if !d.is_write_only() {
                continue;
            }
            let start = if i == self.idx { self.off } else { 0 };
            rem += (d.len as usize).saturating_sub(start);
        }
        rem
    }

    fn write_all(&mut self, mut src: &[u8]) -> usize {
        let mut total = 0usize;
        while !src.is_empty() {
            self.advance_to_writable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(src.len());
            if self
                .mem
                .write_bytes(d.addr + self.off as u64, &src[..take])
                .is_err()
            {
                break;
            }
            self.off += take;
            self.written += take;
            total += take;
            src = &src[take..];
        }
        total
    }

    fn reserve_header(&mut self) -> HeaderMark {
        self.advance_to_writable();
        let mark = HeaderMark {
            idx: self.idx,
            off: self.off,
        };
        let zero = [0u8; std::mem::size_of::<FuseOutHeader>()];
        self.write_all(&zero);
        mark
    }

    fn patch_header(&self, mark: HeaderMark, hdr: &FuseOutHeader) {
        let mut src = struct_as_bytes(hdr);
        let mut idx = mark.idx;
        let mut off = mark.off;
        while !src.is_empty() && idx < self.chain.len() {
            let d = &self.chain[idx];
            if !d.is_write_only() {
                idx += 1;
                off = 0;
                continue;
            }
            let avail = (d.len as usize).saturating_sub(off);
            if avail == 0 {
                idx += 1;
                off = 0;
                continue;
            }
            let take = avail.min(src.len());
            let _ = self.mem.write_bytes(d.addr + off as u64, &src[..take]);
            off += take;
            src = &src[take..];
        }
    }

    /// Zero-copy `pread` directly into writable descriptors (falls back to scratch buffer if HVA unavailable).
    fn write_from_pread(
        &mut self,
        fd: RawFd,
        mut file_off: libc::off_t,
        mut rem: usize,
    ) -> std::result::Result<usize, i32> {
        let mut total = 0usize;
        let mut scratch = Vec::new();
        while rem > 0 {
            self.advance_to_writable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(rem);
            let gpa = d.addr + self.off as u64;

            let n = if let Some(ptr) = self.mem.translate_hva(gpa, take) {
                unsafe { libc::pread(fd, ptr as *mut libc::c_void, take, file_off) }
            } else {
                scratch.resize(take, 0);
                let r = unsafe {
                    libc::pread(fd, scratch.as_mut_ptr() as *mut libc::c_void, take, file_off)
                };
                if r > 0
                    && self
                        .mem
                        .write_bytes(gpa, &scratch[..r as usize])
                        .is_err()
                {
                    return Err(-LINUX_EFAULT);
                }
                r
            };
            if n < 0 {
                return Err(last_os_error_fuse());
            }
            let n = n as usize;
            if n == 0 {
                break; // EOF
            }
            self.off += n;
            self.written += n;
            file_off += n as libc::off_t;
            total += n;
            rem -= n;
            if n < take {
                break; // Short read / EOF
            }
        }
        Ok(total)
    }
}

fn write_fuse_reply(writer: &mut DescWriter<'_>, unique: u64, error: i32, body: &[u8]) -> u32 {
    let hdr = FuseOutHeader {
        len: (std::mem::size_of::<FuseOutHeader>() + body.len()) as u32,
        error,
        unique,
    };
    let mut n = writer.write_all(struct_as_bytes(&hdr));
    if !body.is_empty() {
        n += writer.write_all(body);
    }
    n as u32
}
