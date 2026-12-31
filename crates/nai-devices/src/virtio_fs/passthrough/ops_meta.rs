//! Metadata, namespace, directory, symlink, and extended-attribute FUSE opcodes.

#[cfg(target_os = "macos")]
use super::posix::filter_xattr_list;
use super::posix::{
    extract_cstr, extract_two_cstrs, fstat_fd, fstatat_nofollow, open_parent_and_leaf,
    open_rel_path_with_flags, read_all_dir_entries, stat_key, stat_to_fuse_attr,
    validate_single_component,
};
use super::{DirHandle, PassthroughFs, MAX_WRITE_SIZE, QUARANTINE_XATTR};
use crate::virtio_fs::errno::*;
use crate::virtio_fs::fuse_abi::*;
use nai_protocol::{FsCacheMode, FsXattrMode};
use std::ffi::{CString, OsStr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::Ordering;

impl PassthroughFs {
    pub(super) fn op_lookup(
        &self,
        parent: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let name = extract_cstr(payload)?;
        let entry = self.lookup_or_insert_child(parent, &name)?;
        Ok(struct_as_bytes(&entry).to_vec())
    }

    pub(super) fn op_getattr(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
        let stale_root = self.require_bound_for_getattr(nodeid)?;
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
        let attr_valid = if stale_root {
            0
        } else {
            Self::timeouts(cache_mode).1
        };
        let out = FuseAttrOut {
            attr_valid,
            attr_valid_nsec: 0,
            dummy: 0,
            attr: stat_to_fuse_attr(nodeid, &st),
        };
        Ok(struct_as_bytes(&out).to_vec())
    }

    pub(super) fn op_setattr(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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
                        libc::fchmodat(
                            pfd.as_raw_fd(),
                            leaf.as_ptr(),
                            mode,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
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

    pub(super) fn op_readlink(&self, nodeid: u64) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_symlink(
        &self,
        parent: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_mknod(
        &self,
        parent: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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
                    libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_WRONLY
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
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

    pub(super) fn op_mkdir(
        &self,
        parent: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_unlink(
        &self,
        parent: u64,
        payload: &[u8],
        is_dir: bool,
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_rename(
        &self,
        olddir: u64,
        payload: &[u8],
        v2: bool,
    ) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(true)?;
        let (newdir, flags, rest) = if v2 {
            let arg = read_struct::<FuseRename2In>(payload).ok_or(-LINUX_EINVAL)?;
            (
                arg.newdir,
                arg.flags,
                &payload[std::mem::size_of::<FuseRename2In>()..],
            )
        } else {
            let arg = read_struct::<FuseRenameIn>(payload).ok_or(-LINUX_EINVAL)?;
            (
                arg.newdir,
                0,
                &payload[std::mem::size_of::<FuseRenameIn>()..],
            )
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
            (
                o.fd.clone(),
                o.rel_path.clone(),
                n.fd.clone(),
                n.rel_path.clone(),
            )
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

    pub(super) fn op_link(
        &self,
        newparent: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_opendir(&self, nodeid: u64) -> std::result::Result<Vec<u8>, i32> {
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
        self.state.write().dir_handles.insert(
            fh,
            DirHandle {
                inode: nodeid,
                entries,
            },
        );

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

    pub(super) fn op_readdir(
        &self,
        payload: &[u8],
        plus: bool,
    ) -> std::result::Result<Vec<u8>, i32> {
        self.require_bound_ro_check(false)?;
        let arg = read_struct::<FuseReadIn>(payload).ok_or(-LINUX_EINVAL)?;

        // Refresh directory snapshot when rewound to offset 0
        if arg.offset == 0 {
            let dir_info = {
                let g = self.state.read();
                g.dir_handles
                    .get(&arg.fh)
                    .and_then(|dh| g.inodes.get(&dh.inode).map(|i| (dh.inode, i.fd.clone())))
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
                let rec_len =
                    fuse_dirent_align(std::mem::size_of::<FuseDirentplus>() + ent.name.len());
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

    pub(super) fn op_releasedir(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseReleaseIn>(payload).ok_or(-LINUX_EINVAL)?;
        self.state.write().dir_handles.remove(&arg.fh);
        Ok(Vec::new())
    }

    pub(super) fn op_fsyncdir(&self, nodeid: u64) -> std::result::Result<Vec<u8>, i32> {
        let dir_fd = self.get_dir_fd(nodeid)?;
        let ret = unsafe { libc::fsync(dir_fd.as_raw_fd()) };
        if ret != 0 {
            return Err(last_os_error_fuse());
        }
        Ok(Vec::new())
    }

    pub(super) fn op_access(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseAccessIn>(payload).ok_or(-LINUX_EINVAL)?;
        let wants_write = (arg.mask & (libc::W_OK as u32)) != 0;
        self.require_bound_ro_check(wants_write)?;
        if !self.state.read().inodes.contains_key(&nodeid) {
            return Err(-LINUX_ENOENT);
        }
        Ok(Vec::new())
    }

    pub(super) fn op_getxattr(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_listxattr(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_setxattr(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_removexattr(
        &self,
        nodeid: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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
}
