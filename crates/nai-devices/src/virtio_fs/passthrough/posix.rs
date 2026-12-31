//! Fd-anchored POSIX syscall helpers & path safety utilities.

use super::{DirEntrySnap, InodeKey, MIN_FUSE_BLOCK_SIZE};
use crate::virtio_fs::errno::{last_os_error_fuse, LINUX_EINVAL};
use crate::virtio_fs::fuse_abi::FuseAttr;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

pub(super) fn validate_single_component(bytes: &[u8]) -> std::result::Result<(), i32> {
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

pub(super) fn extract_cstr(bytes: &[u8]) -> std::result::Result<CString, i32> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    CString::new(&bytes[..end]).map_err(|_| -LINUX_EINVAL)
}

pub(super) fn extract_two_cstrs(bytes: &[u8]) -> std::result::Result<(CString, CString), i32> {
    let first_nul = bytes.iter().position(|&b| b == 0).ok_or(-LINUX_EINVAL)?;
    let first = CString::new(&bytes[..first_nul]).map_err(|_| -LINUX_EINVAL)?;
    let rest = &bytes[first_nul + 1..];
    let second_nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let second = CString::new(&rest[..second_nul]).map_err(|_| -LINUX_EINVAL)?;
    Ok((first, second))
}

pub(super) fn filter_xattr_list(raw: &[u8], drop_name: &[u8]) -> Vec<u8> {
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

pub(super) fn fstat_fd(fd: RawFd) -> std::result::Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstat(fd, &mut st) };
    if ret != 0 {
        return Err(last_os_error_fuse());
    }
    Ok(st)
}

pub(super) fn fstatat_nofollow(dirfd: RawFd, name: &CStr) -> std::result::Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if ret != 0 {
        return Err(last_os_error_fuse());
    }
    Ok(st)
}

pub(super) fn stat_key(st: &libc::stat) -> InodeKey {
    InodeKey {
        dev: st.st_dev as u64,
        ino: st.st_ino,
    }
}

pub(super) fn stat_to_fuse_attr(ino: u64, st: &libc::stat) -> FuseAttr {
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
        blksize: (st.st_blksize as u32).max(MIN_FUSE_BLOCK_SIZE),
        flags: 0,
    }
}

pub(super) fn open_inode_at(
    dirfd: RawFd,
    name: &CStr,
    st: &libc::stat,
) -> std::result::Result<OwnedFd, i32> {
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
            unsafe {
                libc::openat(
                    dirfd,
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }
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
            unsafe {
                libc::openat(
                    dirfd,
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }
        }
    };
    if raw < 0 {
        return Err(last_os_error_fuse());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Safely walk `rel_path` component-by-component starting at `root_fd`, never following symlinks,
/// returning the parent directory `OwnedFd` and final single-component `CString`.
pub(super) fn open_parent_and_leaf(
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

pub(super) fn open_rel_path_with_flags(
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

pub(super) fn open_rel_path_anchored(
    root_fd: RawFd,
    rel_path: &Path,
) -> std::result::Result<(OwnedFd, libc::stat), i32> {
    let (pfd, leaf) = open_parent_and_leaf(root_fd, rel_path)?;
    let st = fstatat_nofollow(pfd.as_raw_fd(), &leaf)?;
    let fd = open_inode_at(pfd.as_raw_fd(), &leaf, &st)?;
    Ok((fd, st))
}

pub(super) fn read_all_dir_entries(dir_fd: RawFd) -> std::result::Result<Vec<DirEntrySnap>, i32> {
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
