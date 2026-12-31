//! File handle and I/O FUSE opcodes (including zero-copy `FUSE_READ`/`FUSE_WRITE`).

use super::dma::{write_fuse_reply, DescReader, DescWriter};
use super::posix::{extract_cstr, fstat_fd, open_rel_path_with_flags, validate_single_component};
use super::{FileHandle, PassthroughFs};
use crate::virtio_fs::errno::*;
use crate::virtio_fs::fuse_abi::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::Ordering;
use std::sync::Arc;

impl PassthroughFs {
    pub(super) fn op_open(&self, nodeid: u64, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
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
        self.state.write().file_handles.insert(
            fh,
            FileHandle {
                fd: Arc::new(fd),
                ino: nodeid,
                rel_path,
                host_flags: host_flags & !libc::O_TRUNC,
            },
        );

        let out = FuseOpenOut {
            fh,
            open_flags: Self::open_flags_for_cache(cache_mode),
            padding: 0,
        };
        tracing::debug!(
            tag = %self.tag,
            nodeid,
            fh,
            fuse_flags = format_args!("{:#x}", arg.flags),
            open_flags = format_args!("{:#x}", out.open_flags),
            wants_write,
            "virtio-fs FUSE_OPEN"
        );
        Ok(struct_as_bytes(&out).to_vec())
    }

    pub(super) fn op_create(
        &self,
        parent: u64,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, i32> {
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

        let rel_path = self
            .state
            .read()
            .inodes
            .get(&entry.nodeid)
            .map(|i| i.rel_path.clone())
            .unwrap_or_default();
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.state.write().file_handles.insert(
            fh,
            FileHandle {
                fd: Arc::new(fd),
                ino: entry.nodeid,
                rel_path,
                host_flags: host_flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC),
            },
        );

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
    pub(super) fn handle_read(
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
        let Some(fd) = self
            .state
            .read()
            .file_handles
            .get(&arg.fh)
            .map(|h| h.fd.clone())
        else {
            return write_fuse_reply(writer, in_hdr.unique, -LINUX_EBADF, &[]);
        };

        // Reserve 16 bytes for FuseOutHeader, stream file data directly into subsequent writable space
        let hdr_mark = writer.reserve_header();
        let writer_rem = writer.remaining();
        let req_size = (arg.size as usize).min(writer_rem);
        match writer.write_from_pread(fd.as_raw_fd(), arg.offset as libc::off_t, req_size) {
            Ok(bytes_read) => {
                let total_len = (std::mem::size_of::<FuseOutHeader>() + bytes_read) as u32;
                let out_hdr = FuseOutHeader {
                    len: total_len,
                    error: 0,
                    unique: in_hdr.unique,
                };
                writer.patch_header(hdr_mark, &out_hdr);
                tracing::debug!(
                    tag = %self.tag,
                    nodeid = in_hdr.nodeid,
                    fh = arg.fh,
                    offset = arg.offset,
                    arg_size = arg.size,
                    writer_rem,
                    bytes_read,
                    total_len,
                    "virtio-fs FUSE_READ ok"
                );
                total_len
            }
            Err(neg_errno) => {
                tracing::warn!(
                    tag = %self.tag,
                    nodeid = in_hdr.nodeid,
                    fh = arg.fh,
                    offset = arg.offset,
                    arg_size = arg.size,
                    writer_rem,
                    error = neg_errno,
                    "virtio-fs FUSE_READ failed"
                );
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
    pub(super) fn handle_write(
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
        let Some(fd) = self
            .state
            .read()
            .file_handles
            .get(&arg.fh)
            .map(|h| h.fd.clone())
        else {
            return write_fuse_reply(writer, in_hdr.unique, -LINUX_EBADF, &[]);
        };

        match reader.read_into_pwrite(fd.as_raw_fd(), arg.offset as libc::off_t, arg.size as usize)
        {
            Ok(written) => {
                tracing::debug!(
                    tag = %self.tag,
                    nodeid = in_hdr.nodeid,
                    fh = arg.fh,
                    offset = arg.offset,
                    arg_size = arg.size,
                    written,
                    "virtio-fs FUSE_WRITE ok"
                );
                let out = FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                };
                write_fuse_reply(writer, in_hdr.unique, 0, struct_as_bytes(&out))
            }
            Err(neg_errno) => {
                tracing::warn!(
                    tag = %self.tag,
                    nodeid = in_hdr.nodeid,
                    fh = arg.fh,
                    offset = arg.offset,
                    arg_size = arg.size,
                    error = neg_errno,
                    "virtio-fs FUSE_WRITE failed"
                );
                write_fuse_reply(writer, in_hdr.unique, neg_errno, &[])
            }
        }
    }

    pub(super) fn op_release(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseReleaseIn>(payload).ok_or(-LINUX_EINVAL)?;
        self.state.write().file_handles.remove(&arg.fh);
        Ok(Vec::new())
    }

    pub(super) fn op_flush(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
        let arg = read_struct::<FuseFlushIn>(payload).ok_or(-LINUX_EINVAL)?;
        if self.state.read().file_handles.contains_key(&arg.fh) {
            Ok(Vec::new())
        } else {
            Err(-LINUX_EBADF)
        }
    }

    pub(super) fn op_fsync(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_fallocate(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_lseek(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, i32> {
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

    pub(super) fn op_syncfs(&self) -> std::result::Result<Vec<u8>, i32> {
        let root_fd = self.state.read().root_fd.clone().ok_or(-LINUX_ENODEV)?;
        let _ = unsafe { libc::fsync(root_fd.as_raw_fd()) };
        Ok(Vec::new())
    }
}
