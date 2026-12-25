//! Direct-to-OverlayBD APFS engine backed by PureDarwin `libapfsrw` (`apfsrw_open_io`,
//! `apfsrw_mkcontainer_io`, `apfsrw_batch_begin_fast`, `apfsrw_stat_inode_fast`, `apfsrw_read_range`).
//!
//! Zero backing raw files:
//! - Writes buffer in `WriteBackObd` (`BTreeMap<u64, [u8; 4096]>`) and flush once after
//!   `apfsrw_batch_end` in contiguous multi-MiB extents.
//! - Direct B-tree scanning (`scan_apfs_tree`) uses `apfsrw_list_dir_by_id` + `apfsrw_stat_inode_fast`
//!   (single B-tree lookup per inode, zero `resolve_path`).
//! - Unpacking streams large files in 1 MiB chunks via `apfsrw_read_range` (bounded RAM, Zip-Slip safe).

use crate::gpt::{find_apfs_partition, write_apfs_gpt, ApfsPartitionLayout};
use crate::ops::{validate_entry_name, EntryKind, EntryStat, FsOp};
use crate::unpack::UnpackStats;
use anyhow::{ensure, Context, Result};
use nai_storage::BlockBackend;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const APFSRW_OK: c_int = 0;
const APFSRW_ENOENT: c_int = -4;
const APFSRW_ECOMPRESSED: c_int = -7;
const APFSRW_EEXIST: c_int = -10;
const APFSRW_SLOT_CONTAINER: u32 = 0xffff_ffff;
const APFSRW_VOL_CASE_SENSITIVE: u32 = 0x01;
const APFSRW_ROOT_FILEID: u64 = 2;

const APFSRW_ATTR_MODE: u32 = 0x01;
const APFSRW_ATTR_MTIME: u32 = 0x10;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

const APFS_BLK: u64 = 4096;
const SINGLE_SHOT_MAX_BYTES: u64 = 4 * 1024 * 1024;
const STREAM_READ_CHUNK: usize = 1024 * 1024;
const MAX_COALESCE_BLOCKS: usize = 1024; // 4 MiB contiguous write_at chunks

#[repr(C)]
struct ApfsrwHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct ApfsrwIoOps {
    read: extern "C" fn(ctx: *mut c_void, buf: *mut c_void, n: usize, off: u64) -> c_int,
    write: extern "C" fn(ctx: *mut c_void, buf: *const c_void, n: usize, off: u64) -> c_int,
    sync: Option<extern "C" fn(ctx: *mut c_void) -> c_int>,
    discard: Option<extern "C" fn(ctx: *mut c_void, off: u64, n: u64) -> c_int>,
}

#[repr(C)]
#[derive(Default)]
struct ApfsrwInodeInfo {
    file_id: u64,
    size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    bsd_flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    crtime_ns: u64,
}

#[repr(C)]
#[derive(Default)]
struct ApfsrwVolumeInfo {
    block_size: u32,
    block_count: u64,
    xid: u64,
    fs_oid: u64,
    fs_paddr: u64,
    root_tree_oid: u64,
    root_tree_paddr: u64,
    volume_omap_tree_paddr: u64,
    next_obj_id: u64,
    num_files: u64,
    num_directories: u64,
}

#[repr(C)]
#[derive(Default)]
struct ApfsrwFileStat {
    file_id: u64,
    stream_id: u64,
    size: u64,
    num_extents: u64,
    num_holes: u64,
    extent_bytes: u64,
    first_phys_block: u64,
    first_extent_len: u64,
    compression_type: u32,
    inline_bytes: u32,
    compressed_size: u64,
    mode: u16,
    nlink: u32,
    uid: u32,
    gid: u32,
    bsd_flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    crtime_ns: u64,
}

#[repr(C)]
#[derive(Default)]
struct ApfsrwAttr {
    mask: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    bsd_flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    crtime_ns: u64,
}

#[repr(C)]
struct ApfsrwDirent {
    file_id: u64,
    dtype: u8,
    name: [c_char; 256],
}

extern "C" {
    fn apfsrw_open_io(
        ops: *const ApfsrwIoOps,
        ctx: *mut c_void,
        image_blocks: u64,
        writable: c_int,
        xid: u64,
        vol_slot: u32,
        out: *mut *mut ApfsrwHandle,
    ) -> c_int;
    fn apfsrw_mkcontainer_io(
        ops: *const ApfsrwIoOps,
        ctx: *mut c_void,
        block_count: u64,
        uuid: *const u8,
    ) -> c_int;
    fn apfsrw_create_volume_flags(
        fs: *mut ApfsrwHandle,
        name: *const c_char,
        role: u16,
        uuid: *const u8,
        flags: u32,
        slot_out: *mut u32,
    ) -> c_int;
    fn apfsrw_fixup_mkapfs(fs: *mut ApfsrwHandle) -> c_int;
    fn apfsrw_close(fs: *mut ApfsrwHandle);
    fn apfsrw_strerror(err: c_int) -> *const c_char;
    fn apfsrw_get_volume_info(fs: *mut ApfsrwHandle, info: *mut ApfsrwVolumeInfo) -> c_int;
    fn apfsrw_stat_file(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        out: *mut ApfsrwFileStat,
    ) -> c_int;
    fn apfsrw_stat_inode(fs: *mut ApfsrwHandle, file_id: u64, out: *mut ApfsrwInodeInfo) -> c_int;
    fn apfsrw_list_dir_by_id(
        fs: *mut ApfsrwHandle,
        dir_id: u64,
        cb: extern "C" fn(*const ApfsrwDirent, *mut c_void) -> c_int,
        ctx: *mut c_void,
    ) -> c_int;
    fn apfsrw_batch_begin_fast(fs: *mut ApfsrwHandle) -> c_int;
    fn apfsrw_batch_end(fs: *mut ApfsrwHandle) -> c_int;
    fn apfsrw_mkdir(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> c_int;
    fn apfsrw_create_file(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        data: *const c_void,
        size: usize,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> c_int;
    fn apfsrw_write_range(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        off: u64,
        data: *const c_void,
        len: usize,
    ) -> c_int;
    fn apfsrw_unlink(fs: *mut ApfsrwHandle, path: *const c_char) -> c_int;
    fn apfsrw_symlink(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        target: *const c_char,
        uid: u32,
        gid: u32,
    ) -> c_int;
    fn apfsrw_setattr(fs: *mut ApfsrwHandle, path: *const c_char, attr: *const ApfsrwAttr)
        -> c_int;
    fn apfsrw_read_file(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        data_out: *mut *mut u8,
        size_out: *mut usize,
    ) -> c_int;
    fn apfsrw_read_file_range_by_id(
        fs: *mut ApfsrwHandle,
        file_id: u64,
        off: u64,
        buf: *mut c_void,
        len: usize,
        got_out: *mut usize,
    ) -> c_int;
    fn apfsrw_readlink(
        fs: *mut ApfsrwHandle,
        path: *const c_char,
        buf: *mut c_char,
        bufsize: usize,
        len_out: *mut usize,
    ) -> c_int;
}

struct ObdIoCtx<'a> {
    backend: &'a dyn BlockBackend,
    part_offset: u64,
    is_fresh_init: bool,
    dirty: RefCell<BTreeMap<u64, [u8; 4096]>>,
    discarded: RefCell<BTreeSet<u64>>,
    read_bytes: AtomicU64,
    write_bytes: AtomicU64,
    discard_bytes: AtomicU64,
}

impl<'a> ObdIoCtx<'a> {
    fn new(backend: &'a dyn BlockBackend, part_offset: u64, is_fresh_init: bool) -> Self {
        Self {
            backend,
            part_offset,
            is_fresh_init,
            dirty: RefCell::new(BTreeMap::new()),
            discarded: RefCell::new(BTreeSet::new()),
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        }
    }

    fn flush_to_backend(&self) -> Result<()> {
        let dirty = self.dirty.borrow();
        let mut iter = dirty.iter().peekable();
        let mut run_buf: Vec<u8> = Vec::with_capacity(MAX_COALESCE_BLOCKS * APFS_BLK as usize);
        while let Some((&start_blk, first_data)) = iter.next() {
            run_buf.clear();
            run_buf.extend_from_slice(first_data);
            let mut next_blk = start_blk + 1;
            let mut count = 1usize;
            while count < MAX_COALESCE_BLOCKS {
                match iter.peek() {
                    Some((&blk, _)) if blk == next_blk => {
                        let (_, data) = iter.next().unwrap();
                        run_buf.extend_from_slice(data);
                        next_blk += 1;
                        count += 1;
                    }
                    _ => break,
                }
            }
            let off = self.part_offset + start_blk * APFS_BLK;
            self.backend.write_at(off, &run_buf)?;
            self.write_bytes
                .fetch_add(run_buf.len() as u64, Ordering::Relaxed);
        }
        drop(dirty);

        if !self.is_fresh_init {
            let discarded = self.discarded.borrow();
            let mut diter = discarded.iter().copied().peekable();
            while let Some(start_blk) = diter.next() {
                let mut end_blk = start_blk + 1;
                while let Some(&blk) = diter.peek() {
                    if blk == end_blk && (end_blk - start_blk) < (MAX_COALESCE_BLOCKS as u64) {
                        diter.next();
                        end_blk += 1;
                    } else {
                        break;
                    }
                }
                let off = self.part_offset + start_blk * APFS_BLK;
                let len = ((end_blk - start_blk) * APFS_BLK) as usize;
                let _ = self.backend.discard(off, len);
                self.discard_bytes.fetch_add(len as u64, Ordering::Relaxed);
            }
        }

        self.backend.flush()?;
        Ok(())
    }
}

extern "C" fn obd_io_read(ctx: *mut c_void, buf: *mut c_void, n: usize, off: u64) -> c_int {
    let io = unsafe { &*(ctx as *const ObdIoCtx<'_>) };
    let dst = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, n) };

    if !off.is_multiple_of(APFS_BLK) || !(n as u64).is_multiple_of(APFS_BLK) {
        if io.backend.read_at(io.part_offset + off, dst).is_err() {
            return -1;
        }
        io.read_bytes.fetch_add(n as u64, Ordering::Relaxed);
        return 0;
    }

    let start_blk = off / APFS_BLK;
    let nblks = (n as u64) / APFS_BLK;
    let dirty = io.dirty.borrow();
    let discarded = io.discarded.borrow();

    let mut i = 0u64;
    while i < nblks {
        let blk = start_blk + i;
        let dst_off = (i * APFS_BLK) as usize;
        if let Some(cached) = dirty.get(&blk) {
            dst[dst_off..dst_off + APFS_BLK as usize].copy_from_slice(cached);
            i += 1;
        } else if io.is_fresh_init || discarded.contains(&blk) {
            dst[dst_off..dst_off + APFS_BLK as usize].fill(0);
            i += 1;
        } else {
            let run_start = i;
            let mut run_end = i + 1;
            while run_end < nblks {
                let b = start_blk + run_end;
                if dirty.contains_key(&b) || discarded.contains(&b) {
                    break;
                }
                run_end += 1;
            }
            let byte_off = io.part_offset + (start_blk + run_start) * APFS_BLK;
            let byte_len = ((run_end - run_start) * APFS_BLK) as usize;
            if io
                .backend
                .read_at(byte_off, &mut dst[dst_off..dst_off + byte_len])
                .is_err()
            {
                return -1;
            }
            io.read_bytes.fetch_add(byte_len as u64, Ordering::Relaxed);
            i = run_end;
        }
    }
    0
}

extern "C" fn obd_io_write(ctx: *mut c_void, buf: *const c_void, n: usize, off: u64) -> c_int {
    let io = unsafe { &*(ctx as *const ObdIoCtx<'_>) };
    let src = unsafe { std::slice::from_raw_parts(buf as *const u8, n) };

    if !off.is_multiple_of(APFS_BLK) || !(n as u64).is_multiple_of(APFS_BLK) {
        return if io.backend.write_at(io.part_offset + off, src).is_ok() {
            0
        } else {
            -1
        };
    }

    let start_blk = off / APFS_BLK;
    let nblks = (n as u64) / APFS_BLK;
    let mut dirty = io.dirty.borrow_mut();
    let mut discarded = io.discarded.borrow_mut();
    for i in 0..nblks {
        let blk = start_blk + i;
        let s = (i * APFS_BLK) as usize;
        let mut page = [0u8; 4096];
        page.copy_from_slice(&src[s..s + 4096]);
        dirty.insert(blk, page);
        discarded.remove(&blk);
    }
    0
}

extern "C" fn obd_io_sync(_ctx: *mut c_void) -> c_int {
    0
}

extern "C" fn obd_io_discard(ctx: *mut c_void, off: u64, n: u64) -> c_int {
    let io = unsafe { &*(ctx as *const ObdIoCtx<'_>) };
    if !off.is_multiple_of(APFS_BLK) || !n.is_multiple_of(APFS_BLK) {
        return 0;
    }
    let start_blk = off / APFS_BLK;
    let nblks = n / APFS_BLK;
    let mut dirty = io.dirty.borrow_mut();
    let mut discarded = io.discarded.borrow_mut();
    for i in 0..nblks {
        let blk = start_blk + i;
        let was_dirty_in_batch = dirty.remove(&blk).is_some();
        if !io.is_fresh_init && !was_dirty_in_batch {
            discarded.insert(blk);
        }
    }
    0
}

static OBD_IO_OPS: ApfsrwIoOps = ApfsrwIoOps {
    read: obd_io_read,
    write: obd_io_write,
    sync: Some(obd_io_sync),
    discard: Some(obd_io_discard),
};

fn apfs_err(what: &str, path: &str, code: c_int) -> anyhow::Error {
    let msg = unsafe {
        let p = apfsrw_strerror(code);
        if p.is_null() {
            "unknown"
        } else {
            CStr::from_ptr(p).to_str().unwrap_or("unknown")
        }
    };
    anyhow::anyhow!("libapfsrw {what} ({path}) failed: {msg} ({code})")
}

#[derive(Clone, Copy, Debug)]
pub struct ApfsApplyStats {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub discard_bytes: u64,
}

fn ensure_parent_dirs(
    fs: *mut ApfsrwHandle,
    apfs_path: &str,
    known_dirs: &mut HashSet<String>,
) -> Result<()> {
    let mut cur = String::new();
    let parts: Vec<&str> = apfs_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    for comp in &parts[..parts.len() - 1] {
        cur.push('/');
        cur.push_str(comp);
        if known_dirs.contains(&cur) {
            continue;
        }
        let cpath = CString::new(cur.as_str())?;
        let mut st = ApfsrwFileStat::default();
        let rc = unsafe { apfsrw_stat_file(fs, cpath.as_ptr(), &mut st) };
        if rc != APFSRW_OK {
            let mrc = unsafe { apfsrw_mkdir(fs, cpath.as_ptr(), S_IFDIR | 0o755, 0, 0) };
            if mrc != APFSRW_OK && mrc != APFSRW_EEXIST {
                return Err(apfs_err("mkdir(parent)", &cur, mrc));
            }
        }
        known_dirs.insert(cur.clone());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn put_file_optimized(
    fs: *mut ApfsrwHandle,
    fs_path: &str,
    host_path: &Path,
    mode: u16,
    mtime_ns: u64,
    replace_if_exists: bool,
    known_dirs: &mut HashSet<String>,
    scratch_buf: &mut Vec<u8>,
) -> Result<()> {
    ensure_parent_dirs(fs, fs_path, known_dirs)?;
    let cpath = CString::new(fs_path)?;
    if replace_if_exists {
        let mut st = ApfsrwFileStat::default();
        if unsafe { apfsrw_stat_file(fs, cpath.as_ptr(), &mut st) } == APFSRW_OK {
            let rc = unsafe { apfsrw_unlink(fs, cpath.as_ptr()) };
            if rc != APFSRW_OK {
                return Err(apfs_err("unlink(replace)", fs_path, rc));
            }
        }
    }

    let mut f =
        File::open(host_path).with_context(|| format!("open host file {}", host_path.display()))?;
    let file_len = f.metadata()?.len();
    let full_mode = S_IFREG | (mode & 0o777);

    if file_len <= SINGLE_SHOT_MAX_BYTES {
        scratch_buf.clear();
        scratch_buf.reserve(file_len as usize);
        f.read_to_end(scratch_buf)?;
        let data_ptr = if scratch_buf.is_empty() {
            std::ptr::null()
        } else {
            scratch_buf.as_ptr() as *const c_void
        };
        let rc = unsafe {
            apfsrw_create_file(
                fs,
                cpath.as_ptr(),
                data_ptr,
                scratch_buf.len(),
                full_mode,
                0,
                0,
            )
        };
        if rc != APFSRW_OK {
            return Err(apfs_err("create_file", fs_path, rc));
        }
    } else {
        let rc =
            unsafe { apfsrw_create_file(fs, cpath.as_ptr(), std::ptr::null(), 0, full_mode, 0, 0) };
        if rc != APFSRW_OK {
            return Err(apfs_err("create_file(large)", fs_path, rc));
        }

        scratch_buf.resize(1024 * 1024, 0);
        let mut off = 0u64;
        loop {
            let n = f.read(scratch_buf)?;
            if n == 0 {
                break;
            }
            let wrc = unsafe {
                apfsrw_write_range(
                    fs,
                    cpath.as_ptr(),
                    off,
                    scratch_buf.as_ptr() as *const c_void,
                    n,
                )
            };
            if wrc != APFSRW_OK {
                return Err(apfs_err("write_range", fs_path, wrc));
            }
            off += n as u64;
        }
    }

    if mtime_ns > 0 {
        let attr = ApfsrwAttr {
            mask: APFSRW_ATTR_MODE | APFSRW_ATTR_MTIME,
            mode: mode & 0o777,
            mtime_ns,
            ..Default::default()
        };
        let src = unsafe { apfsrw_setattr(fs, cpath.as_ptr(), &attr) };
        if src != APFSRW_OK {
            return Err(apfs_err("setattr", fs_path, src));
        }
    }
    Ok(())
}

fn apply_ops_in_batch(
    fs: *mut ApfsrwHandle,
    ops: &[FsOp],
    commit_now_ns: u64,
    replace_existing: bool,
) -> Result<ApfsrwVolumeInfo> {
    let rc = unsafe { apfsrw_batch_begin_fast(fs) };
    if rc != APFSRW_OK {
        return Err(apfs_err("batch_begin_fast", "/", rc));
    }

    let mut known_dirs: HashSet<String> = HashSet::with_capacity(256);
    let mut scratch_buf: Vec<u8> = Vec::with_capacity(256 * 1024);

    let apply_res: Result<()> = (|| {
        for op in ops {
            match op {
                FsOp::Mkdir { path, mode } => {
                    if known_dirs.contains(path) {
                        continue;
                    }
                    ensure_parent_dirs(fs, path, &mut known_dirs)?;
                    let cpath = CString::new(path.as_str())?;
                    let mrc = unsafe {
                        apfsrw_mkdir(fs, cpath.as_ptr(), S_IFDIR | (*mode & 0o777), 0, 0)
                    };
                    if mrc != APFSRW_OK && mrc != APFSRW_EEXIST {
                        return Err(apfs_err("mkdir", path, mrc));
                    }
                    known_dirs.insert(path.clone());
                }
                FsOp::Put {
                    path,
                    src,
                    mode,
                    mtime_sec,
                    mtime_nsec,
                } => {
                    let mtime_ns = if *mtime_sec > 0 {
                        mtime_sec
                            .saturating_mul(1_000_000_000)
                            .saturating_add(u64::from(*mtime_nsec))
                    } else {
                        commit_now_ns
                    };
                    put_file_optimized(
                        fs,
                        path,
                        src,
                        *mode,
                        mtime_ns,
                        replace_existing,
                        &mut known_dirs,
                        &mut scratch_buf,
                    )?;
                }
                FsOp::Symlink { path, target } => {
                    ensure_parent_dirs(fs, path, &mut known_dirs)?;
                    let cpath = CString::new(path.as_str())?;
                    if replace_existing {
                        let mut st = ApfsrwFileStat::default();
                        if unsafe { apfsrw_stat_file(fs, cpath.as_ptr(), &mut st) } == APFSRW_OK {
                            let _ = unsafe { apfsrw_unlink(fs, cpath.as_ptr()) };
                        }
                    }
                    let ctgt = CString::new(target.as_str())?;
                    let lrc = unsafe { apfsrw_symlink(fs, cpath.as_ptr(), ctgt.as_ptr(), 0, 0) };
                    if lrc != APFSRW_OK {
                        return Err(apfs_err("symlink", path, lrc));
                    }
                }
                FsOp::Delete { path } => {
                    let cpath = CString::new(path.as_str())?;
                    let urc = unsafe { apfsrw_unlink(fs, cpath.as_ptr()) };
                    if urc != APFSRW_OK && urc != APFSRW_ENOENT {
                        return Err(apfs_err("unlink", path, urc));
                    }
                    known_dirs.remove(path);
                }
                FsOp::CleanupDir { .. } => {}
            }
        }
        Ok(())
    })();

    let end_rc = unsafe { apfsrw_batch_end(fs) };
    apply_res?;
    if end_rc != APFSRW_OK {
        return Err(apfs_err("batch_end", "/", end_rc));
    }

    let mut vi = ApfsrwVolumeInfo::default();
    let irc = unsafe { apfsrw_get_volume_info(fs, &mut vi) };
    if irc != APFSRW_OK {
        return Err(apfs_err("get_volume_info", "/", irc));
    }
    Ok(vi)
}

pub fn init_apfs_on_backend(
    backend: &dyn BlockBackend,
    vol_name: &str,
    ops: &[FsOp],
    now_sec: u64,
) -> Result<(ApfsPartitionLayout, ApfsApplyStats)> {
    let layout = write_apfs_gpt(backend, vol_name)?;
    let commit_now_ns = now_sec.saturating_mul(1_000_000_000);
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, true);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let cuuid = *uuid::Uuid::new_v4().as_bytes();
    let rc =
        unsafe { apfsrw_mkcontainer_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, cuuid.as_ptr()) };
    if rc != APFSRW_OK {
        return Err(apfs_err("mkcontainer_io", vol_name, rc));
    }

    let mut c_handle: *mut ApfsrwHandle = std::ptr::null_mut();
    let rc = unsafe {
        apfsrw_open_io(
            &OBD_IO_OPS,
            ctx_ptr,
            layout.apfs_blocks,
            1,
            0,
            APFSRW_SLOT_CONTAINER,
            &mut c_handle,
        )
    };
    if rc != APFSRW_OK {
        return Err(apfs_err("open_io(container)", vol_name, rc));
    }
    let cname = CString::new(vol_name)?;
    let vuuid = *uuid::Uuid::new_v4().as_bytes();
    let mut slot: u32 = 0;
    let vrc = unsafe {
        apfsrw_create_volume_flags(
            c_handle,
            cname.as_ptr(),
            0,
            vuuid.as_ptr(),
            APFSRW_VOL_CASE_SENSITIVE,
            &mut slot,
        )
    };
    unsafe { apfsrw_close(c_handle) };
    if vrc != APFSRW_OK {
        return Err(apfs_err("create_volume_flags", vol_name, vrc));
    }

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe {
        apfsrw_open_io(
            &OBD_IO_OPS,
            ctx_ptr,
            layout.apfs_blocks,
            1,
            0,
            slot,
            &mut fs,
        )
    };
    if orc != APFSRW_OK {
        return Err(apfs_err("open_io(vol)", vol_name, orc));
    }

    let res = (|| -> Result<ApfsrwVolumeInfo> {
        let frc = unsafe { apfsrw_fixup_mkapfs(fs) };
        if frc != APFSRW_OK {
            return Err(apfs_err("fixup_mkapfs", vol_name, frc));
        }
        apply_ops_in_batch(fs, ops, commit_now_ns, false)
    })();
    unsafe { apfsrw_close(fs) };
    let _vi = res?;
    io_ctx.flush_to_backend()?;

    Ok((
        layout,
        ApfsApplyStats {
            read_bytes: io_ctx.read_bytes.load(Ordering::Relaxed),
            write_bytes: io_ctx.write_bytes.load(Ordering::Relaxed),
            discard_bytes: io_ctx.discard_bytes.load(Ordering::Relaxed),
        },
    ))
}

pub fn apply_apfs_ops_on_backend(
    backend: &dyn BlockBackend,
    ops: &[FsOp],
    now_sec: u64,
) -> Result<ApfsApplyStats> {
    let layout = find_apfs_partition(backend)?;
    let commit_now_ns = now_sec.saturating_mul(1_000_000_000);
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 1, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("open_io(incremental)", "/", orc));
    }

    let res = apply_ops_in_batch(fs, ops, commit_now_ns, true);
    unsafe { apfsrw_close(fs) };
    let _vi = res?;
    io_ctx.flush_to_backend()?;

    Ok(ApfsApplyStats {
        read_bytes: io_ctx.read_bytes.load(Ordering::Relaxed),
        write_bytes: io_ctx.write_bytes.load(Ordering::Relaxed),
        discard_bytes: io_ctx.discard_bytes.load(Ordering::Relaxed),
    })
}

pub fn verify_apfs_on_backend(backend: &dyn BlockBackend) -> Result<(u64, u64, u64)> {
    let layout = find_apfs_partition(backend)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 0, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("verify open_io(ro)", "/", orc));
    }
    let mut vi = ApfsrwVolumeInfo::default();
    let irc = unsafe { apfsrw_get_volume_info(fs, &mut vi) };
    unsafe { apfsrw_close(fs) };
    if irc != APFSRW_OK {
        return Err(apfs_err("verify get_volume_info", "/", irc));
    }
    Ok((vi.xid, vi.num_files, vi.num_directories))
}

extern "C" fn collect_dirents_cb(ent: *const ApfsrwDirent, ctx: *mut c_void) -> c_int {
    let out = unsafe { &mut *(ctx as *mut Vec<(String, u64, u8)>) };
    let e = unsafe { &*ent };
    let name = unsafe { CStr::from_ptr(e.name.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    if name != "." && name != ".." {
        out.push((name, e.file_id, e.dtype));
    }
    0
}

fn readlink_apfs(fs: *mut ApfsrwHandle, apfs_path: &str) -> Result<String> {
    let cpath = CString::new(apfs_path)?;
    let mut buf = vec![0u8; 4096];
    let mut len: usize = 0;
    let rc = unsafe {
        apfsrw_readlink(
            fs,
            cpath.as_ptr(),
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut len,
        )
    };
    if rc != APFSRW_OK {
        return Err(apfs_err("readlink", apfs_path, rc));
    }
    Ok(std::str::from_utf8(&buf[..len])
        .with_context(|| format!("non-UTF-8 symlink target at {apfs_path}"))?
        .to_string())
}

fn stream_apfs_file_to_writer(
    fs: *mut ApfsrwHandle,
    apfs_path: &str,
    file_id: u64,
    file_size: u64,
    writer: &mut dyn Write,
) -> Result<u64> {
    if file_size == 0 {
        return Ok(0);
    }
    let mut buf = vec![0u8; STREAM_READ_CHUNK.min(file_size as usize)];
    let mut off = 0u64;
    while off < file_size {
        let mut got: usize = 0;
        let rc = unsafe {
            apfsrw_read_file_range_by_id(
                fs,
                file_id,
                off,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                &mut got,
            )
        };
        if rc == APFSRW_ECOMPRESSED {
            let cpath = CString::new(apfs_path)?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            let mut sz: usize = 0;
            let rrc = unsafe { apfsrw_read_file(fs, cpath.as_ptr(), &mut ptr, &mut sz) };
            if rrc != APFSRW_OK {
                return Err(apfs_err("read_file(decmpfs)", apfs_path, rrc));
            }
            let wres = if sz > 0 && !ptr.is_null() {
                let s = unsafe { std::slice::from_raw_parts(ptr, sz) };
                writer.write_all(s)
            } else {
                Ok(())
            };
            if !ptr.is_null() {
                unsafe { libc::free(ptr as *mut c_void) };
            }
            wres?;
            return Ok(sz as u64);
        }
        if rc != APFSRW_OK {
            return Err(apfs_err("read_file_range_by_id", apfs_path, rc));
        }
        if got == 0 {
            break;
        }
        writer.write_all(&buf[..got])?;
        off += got as u64;
    }
    Ok(off)
}

/// Directly scan an APFS subtree (`subpath`) via `apfsrw_list_dir_by_id` + `apfsrw_stat_inode`
/// (single B-tree lookup per inode, zero `resolve_path`) for single-source-of-truth diffing.
pub fn scan_apfs_tree(
    backend: &dyn BlockBackend,
    subpath: &str,
) -> Result<Option<BTreeMap<String, EntryStat>>> {
    let layout = find_apfs_partition(backend)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 0, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("scan open_io(ro)", subpath, orc));
    }

    fn walk_dir_id(
        fs: *mut ApfsrwHandle,
        dir_id: u64,
        abs_prefix: &str,
        rel_prefix: &str,
        out: &mut BTreeMap<String, EntryStat>,
    ) -> Result<()> {
        let mut entries: Vec<(String, u64, u8)> = Vec::new();
        let lrc = unsafe {
            apfsrw_list_dir_by_id(
                fs,
                dir_id,
                collect_dirents_cb,
                (&mut entries as *mut Vec<(String, u64, u8)>) as *mut c_void,
            )
        };
        if lrc != APFSRW_OK {
            return Err(apfs_err("scan list_dir_by_id", abs_prefix, lrc));
        }
        for (name, fid, dtype) in entries {
            validate_entry_name(&name)?;
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let abs = if abs_prefix == "/" {
                format!("/{name}")
            } else {
                format!("{abs_prefix}/{name}")
            };
            let mut ii = ApfsrwInodeInfo::default();
            let src = unsafe { apfsrw_stat_inode(fs, fid, &mut ii) };
            if src != APFSRW_OK {
                return Err(apfs_err("scan stat_inode", &abs, src));
            }
            let mtime_sec = ii.mtime_ns / 1_000_000_000;
            let mtime_nsec = (ii.mtime_ns % 1_000_000_000) as u32;
            match dtype {
                DT_DIR => {
                    out.insert(
                        rel.clone(),
                        EntryStat {
                            kind: EntryKind::Dir,
                            mode: ii.mode & 0o777,
                            size: 0,
                            mtime_sec,
                            mtime_nsec,
                            symlink_target: None,
                        },
                    );
                    walk_dir_id(fs, fid, &abs, &rel, out)?;
                }
                DT_LNK => {
                    let tgt = readlink_apfs(fs, &abs)?;
                    out.insert(
                        rel,
                        EntryStat {
                            kind: EntryKind::Symlink,
                            mode: 0o777,
                            size: tgt.len() as u64,
                            mtime_sec,
                            mtime_nsec,
                            symlink_target: Some(tgt),
                        },
                    );
                }
                DT_REG => {
                    out.insert(
                        rel,
                        EntryStat {
                            kind: EntryKind::File,
                            mode: ii.mode & 0o777,
                            size: ii.size,
                            mtime_sec,
                            mtime_nsec,
                            symlink_target: None,
                        },
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    let res = (|| -> Result<Option<BTreeMap<String, EntryStat>>> {
        let root_id = if subpath == "/" {
            APFSRW_ROOT_FILEID
        } else {
            let csub = CString::new(subpath)?;
            let mut st = ApfsrwFileStat::default();
            let rc = unsafe { apfsrw_stat_file(fs, csub.as_ptr(), &mut st) };
            if rc != APFSRW_OK || (st.mode & S_IFMT) != S_IFDIR {
                return Ok(None);
            }
            st.file_id
        };
        let mut out = BTreeMap::new();
        walk_dir_id(fs, root_id, subpath, "", &mut out)?;
        Ok(Some(out))
    })();

    unsafe { apfsrw_close(fs) };
    res
}

pub fn read_apfs_file_to_writer(
    backend: &dyn BlockBackend,
    subpath: &str,
    writer: &mut dyn Write,
) -> Result<u64> {
    let layout = find_apfs_partition(backend)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 0, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("read open_io(ro)", subpath, orc));
    }

    let res = (|| -> Result<u64> {
        let csub = CString::new(subpath)?;
        let mut st = ApfsrwFileStat::default();
        let rc = unsafe { apfsrw_stat_file(fs, csub.as_ptr(), &mut st) };
        if rc != APFSRW_OK {
            return Err(apfs_err("read stat_file", subpath, rc));
        }
        ensure!(
            (st.mode & S_IFMT) == S_IFREG,
            "APFS path '{subpath}' is not a regular file"
        );
        stream_apfs_file_to_writer(fs, subpath, st.file_id, st.size, writer)
    })();

    unsafe { apfsrw_close(fs) };
    res
}

pub fn unpack_apfs_from_backend(
    backend: &dyn BlockBackend,
    subpath: &str,
    out_dir: &Path,
) -> Result<UnpackStats> {
    let layout = find_apfs_partition(backend)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 0, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("unpack open_io(ro)", subpath, orc));
    }

    fn extract_file_by_id(
        fs: *mut ApfsrwHandle,
        fid: u64,
        apfs_path: &str,
        dst_path: &Path,
        stats: &mut UnpackStats,
    ) -> Result<()> {
        let mut ii = ApfsrwInodeInfo::default();
        let src = unsafe { apfsrw_stat_inode(fs, fid, &mut ii) };
        if src != APFSRW_OK {
            return Err(apfs_err("unpack stat_inode", apfs_path, src));
        }
        if let Some(p) = dst_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut out_f = File::create(dst_path)?;
        let written = stream_apfs_file_to_writer(fs, apfs_path, fid, ii.size, &mut out_f)?;
        out_f.flush()?;
        drop(out_f);

        let perm = std::fs::Permissions::from_mode(u32::from(ii.mode & 0o777));
        std::fs::set_permissions(dst_path, perm)?;
        if ii.mtime_ns > 0 {
            let ts = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ii.mtime_ns);
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(dst_path) {
                let _ = f.set_modified(ts);
            }
        }
        stats.files += 1;
        stats.bytes += written;
        Ok(())
    }

    fn extract_dir_by_id(
        fs: *mut ApfsrwHandle,
        dir_id: u64,
        apfs_dir: &str,
        dst_dir: &Path,
        stats: &mut UnpackStats,
    ) -> Result<()> {
        std::fs::create_dir_all(dst_dir)?;
        let mut entries: Vec<(String, u64, u8)> = Vec::new();
        let lrc = unsafe {
            apfsrw_list_dir_by_id(
                fs,
                dir_id,
                collect_dirents_cb,
                (&mut entries as *mut Vec<(String, u64, u8)>) as *mut c_void,
            )
        };
        if lrc != APFSRW_OK {
            return Err(apfs_err("unpack list_dir_by_id", apfs_dir, lrc));
        }
        for (name, fid, dtype) in entries {
            validate_entry_name(&name)?;
            let child_apfs = if apfs_dir == "/" {
                format!("/{name}")
            } else {
                format!("{apfs_dir}/{name}")
            };
            let child_dst = dst_dir.join(&name);
            match dtype {
                DT_DIR => {
                    stats.dirs += 1;
                    extract_dir_by_id(fs, fid, &child_apfs, &child_dst, stats)?;
                }
                DT_REG => extract_file_by_id(fs, fid, &child_apfs, &child_dst, stats)?,
                DT_LNK => {
                    let target = readlink_apfs(fs, &child_apfs)?;
                    if let Some(p) = child_dst.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    if child_dst.symlink_metadata().is_ok() {
                        let _ = std::fs::remove_file(&child_dst);
                    }
                    symlink(&target, &child_dst)?;
                    stats.symlinks += 1;
                }
                _ => {}
            }
        }
        Ok(())
    }

    let res = (|| -> Result<UnpackStats> {
        let mut stats = UnpackStats::default();
        if subpath == "/" {
            extract_dir_by_id(fs, APFSRW_ROOT_FILEID, "/", out_dir, &mut stats)?;
            return Ok(stats);
        }
        let csub = CString::new(subpath)?;
        let mut st = ApfsrwFileStat::default();
        let rc = unsafe { apfsrw_stat_file(fs, csub.as_ptr(), &mut st) };
        if rc != APFSRW_OK {
            return Err(apfs_err("unpack stat_file", subpath, rc));
        }
        let ftype = st.mode & S_IFMT;
        if ftype == S_IFDIR {
            extract_dir_by_id(fs, st.file_id, subpath, out_dir, &mut stats)?;
        } else if ftype == S_IFLNK {
            let fname = subpath.rsplit('/').next().unwrap_or("link");
            validate_entry_name(fname)?;
            std::fs::create_dir_all(out_dir)?;
            let target = readlink_apfs(fs, subpath)?;
            let dst = out_dir.join(fname);
            if dst.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(&dst);
            }
            symlink(&target, &dst)?;
            stats.symlinks += 1;
        } else {
            let fname = subpath.rsplit('/').next().unwrap_or("file");
            validate_entry_name(fname)?;
            std::fs::create_dir_all(out_dir)?;
            extract_file_by_id(fs, st.file_id, subpath, &out_dir.join(fname), &mut stats)?;
        }
        Ok(stats)
    })();

    unsafe { apfsrw_close(fs) };
    res
}

fn apply_tar_entries_in_batch<R: Read>(
    fs: *mut ApfsrwHandle,
    reader: R,
    dest_prefix: &str,
    now_sec: u64,
    replace_existing: bool,
) -> Result<(ApfsrwVolumeInfo, usize)> {
    use crate::tar_stream::{classify_tar_entry_path, TarPathAction};
    use tar::{Archive, EntryType};

    let rc = unsafe { apfsrw_batch_begin_fast(fs) };
    if rc != APFSRW_OK {
        return Err(apfs_err("batch_begin_fast(tar)", "/", rc));
    }

    let mut known_dirs: HashSet<String> = HashSet::with_capacity(256);
    let mut scratch_buf: Vec<u8> = Vec::with_capacity(256 * 1024);
    let mut applied = 0usize;

    let apply_res: Result<()> = (|| {
        if dest_prefix != "/" {
            ensure_parent_dirs(fs, dest_prefix, &mut known_dirs)?;
            let cdest = CString::new(dest_prefix)?;
            let mrc = unsafe { apfsrw_mkdir(fs, cdest.as_ptr(), S_IFDIR | 0o755, 0, 0) };
            if mrc != APFSRW_OK && mrc != APFSRW_EEXIST {
                return Err(apfs_err("mkdir(dest)", dest_prefix, mrc));
            }
            known_dirs.insert(dest_prefix.to_string());
        }

        let mut archive = Archive::new(reader);
        for entry_res in archive.entries().context("read tar entries")? {
            let mut entry = entry_res.context("read tar entry header")?;
            let entry_type = entry.header().entry_type();
            let raw_path = entry.path().context("read tar entry path")?.into_owned();
            let mode = entry.header().mode().unwrap_or(0o644) as u16;
            let mtime_sec = entry.header().mtime().unwrap_or(now_sec);
            let mtime_ns = if mtime_sec > 0 {
                mtime_sec.saturating_mul(1_000_000_000)
            } else {
                now_sec.saturating_mul(1_000_000_000)
            };
            let entry_size = entry.size();

            match classify_tar_entry_path(&raw_path, dest_prefix)? {
                TarPathAction::Skip => continue,
                TarPathAction::Whiteout(target_path) => {
                    let cpath = CString::new(target_path.as_str())?;
                    let urc = unsafe { apfsrw_unlink(fs, cpath.as_ptr()) };
                    if urc != APFSRW_OK && urc != APFSRW_ENOENT {
                        return Err(apfs_err("unlink(tar-wh)", &target_path, urc));
                    }
                    known_dirs.remove(&target_path);
                    applied += 1;
                }
                TarPathAction::Normal(fs_path) => match entry_type {
                    EntryType::Directory => {
                        if known_dirs.contains(&fs_path) {
                            continue;
                        }
                        ensure_parent_dirs(fs, &fs_path, &mut known_dirs)?;
                        let cpath = CString::new(fs_path.as_str())?;
                        let mrc = unsafe {
                            apfsrw_mkdir(fs, cpath.as_ptr(), S_IFDIR | (mode & 0o777), 0, 0)
                        };
                        if mrc != APFSRW_OK && mrc != APFSRW_EEXIST {
                            return Err(apfs_err("mkdir(tar)", &fs_path, mrc));
                        }
                        known_dirs.insert(fs_path);
                        applied += 1;
                    }
                    EntryType::Symlink => {
                        let link_tgt = entry
                            .link_name()?
                            .context("tar symlink missing link target")?
                            .into_owned();
                        let tgt_str = link_tgt.to_str().context("non-UTF-8 tar symlink target")?;
                        ensure_parent_dirs(fs, &fs_path, &mut known_dirs)?;
                        let cpath = CString::new(fs_path.as_str())?;
                        if replace_existing {
                            let mut st = ApfsrwFileStat::default();
                            if unsafe { apfsrw_stat_file(fs, cpath.as_ptr(), &mut st) } == APFSRW_OK
                            {
                                let _ = unsafe { apfsrw_unlink(fs, cpath.as_ptr()) };
                            }
                        }
                        let ctgt = CString::new(tgt_str)?;
                        let lrc =
                            unsafe { apfsrw_symlink(fs, cpath.as_ptr(), ctgt.as_ptr(), 0, 0) };
                        if lrc != APFSRW_OK {
                            return Err(apfs_err("symlink(tar)", &fs_path, lrc));
                        }
                        applied += 1;
                    }
                    EntryType::Regular | EntryType::Continuous => {
                        ensure_parent_dirs(fs, &fs_path, &mut known_dirs)?;
                        let cpath = CString::new(fs_path.as_str())?;
                        if replace_existing {
                            let mut st = ApfsrwFileStat::default();
                            if unsafe { apfsrw_stat_file(fs, cpath.as_ptr(), &mut st) } == APFSRW_OK
                            {
                                let rc = unsafe { apfsrw_unlink(fs, cpath.as_ptr()) };
                                if rc != APFSRW_OK {
                                    return Err(apfs_err("unlink(tar-replace)", &fs_path, rc));
                                }
                            }
                        }
                        let full_mode = S_IFREG | (mode & 0o777);
                        if entry_size <= SINGLE_SHOT_MAX_BYTES {
                            scratch_buf.clear();
                            scratch_buf.reserve(entry_size as usize);
                            entry.read_to_end(&mut scratch_buf)?;
                            let ptr = if scratch_buf.is_empty() {
                                std::ptr::null()
                            } else {
                                scratch_buf.as_ptr() as *const c_void
                            };
                            let rc = unsafe {
                                apfsrw_create_file(
                                    fs,
                                    cpath.as_ptr(),
                                    ptr,
                                    scratch_buf.len(),
                                    full_mode,
                                    0,
                                    0,
                                )
                            };
                            if rc != APFSRW_OK {
                                return Err(apfs_err("create_file(tar)", &fs_path, rc));
                            }
                        } else {
                            let rc = unsafe {
                                apfsrw_create_file(
                                    fs,
                                    cpath.as_ptr(),
                                    std::ptr::null(),
                                    0,
                                    full_mode,
                                    0,
                                    0,
                                )
                            };
                            if rc != APFSRW_OK {
                                return Err(apfs_err("create_file(tar-large)", &fs_path, rc));
                            }
                            scratch_buf.resize(1024 * 1024, 0);
                            let mut off = 0u64;
                            loop {
                                let n = entry.read(&mut scratch_buf)?;
                                if n == 0 {
                                    break;
                                }
                                let wrc = unsafe {
                                    apfsrw_write_range(
                                        fs,
                                        cpath.as_ptr(),
                                        off,
                                        scratch_buf.as_ptr() as *const c_void,
                                        n,
                                    )
                                };
                                if wrc != APFSRW_OK {
                                    return Err(apfs_err("write_range(tar)", &fs_path, wrc));
                                }
                                off += n as u64;
                            }
                        }
                        if mtime_ns > 0 {
                            let attr = ApfsrwAttr {
                                mask: APFSRW_ATTR_MODE | APFSRW_ATTR_MTIME,
                                mode: mode & 0o777,
                                mtime_ns,
                                ..Default::default()
                            };
                            let src = unsafe { apfsrw_setattr(fs, cpath.as_ptr(), &attr) };
                            if src != APFSRW_OK {
                                return Err(apfs_err("setattr(tar)", &fs_path, src));
                            }
                        }
                        applied += 1;
                    }
                    _ => {}
                },
            }
        }
        Ok(())
    })();

    let end_rc = unsafe { apfsrw_batch_end(fs) };
    apply_res?;
    if end_rc != APFSRW_OK {
        return Err(apfs_err("batch_end(tar)", "/", end_rc));
    }
    let mut vi = ApfsrwVolumeInfo::default();
    let irc = unsafe { apfsrw_get_volume_info(fs, &mut vi) };
    if irc != APFSRW_OK {
        return Err(apfs_err("get_volume_info(tar)", "/", irc));
    }
    Ok((vi, applied))
}

/// Format a brand-new GPT+APFS disk directly from a streaming `tar` input (zero `/tmp` files!).
pub fn init_apfs_tar_on_backend<R: Read>(
    backend: &dyn BlockBackend,
    vol_name: &str,
    reader: R,
    dest_prefix: &str,
    now_sec: u64,
) -> Result<(ApfsPartitionLayout, ApfsApplyStats, usize)> {
    let layout = write_apfs_gpt(backend, vol_name)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, true);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let cuuid = *uuid::Uuid::new_v4().as_bytes();
    let rc =
        unsafe { apfsrw_mkcontainer_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, cuuid.as_ptr()) };
    if rc != APFSRW_OK {
        return Err(apfs_err("mkcontainer_io", vol_name, rc));
    }

    let mut c_handle: *mut ApfsrwHandle = std::ptr::null_mut();
    let rc = unsafe {
        apfsrw_open_io(
            &OBD_IO_OPS,
            ctx_ptr,
            layout.apfs_blocks,
            1,
            0,
            APFSRW_SLOT_CONTAINER,
            &mut c_handle,
        )
    };
    if rc != APFSRW_OK {
        return Err(apfs_err("open_io(container)", vol_name, rc));
    }
    let cname = CString::new(vol_name)?;
    let vuuid = *uuid::Uuid::new_v4().as_bytes();
    let mut slot: u32 = 0;
    let vrc = unsafe {
        apfsrw_create_volume_flags(
            c_handle,
            cname.as_ptr(),
            0,
            vuuid.as_ptr(),
            APFSRW_VOL_CASE_SENSITIVE,
            &mut slot,
        )
    };
    unsafe { apfsrw_close(c_handle) };
    if vrc != APFSRW_OK {
        return Err(apfs_err("create_volume_flags", vol_name, vrc));
    }

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe {
        apfsrw_open_io(
            &OBD_IO_OPS,
            ctx_ptr,
            layout.apfs_blocks,
            1,
            0,
            slot,
            &mut fs,
        )
    };
    if orc != APFSRW_OK {
        return Err(apfs_err("open_io(vol)", vol_name, orc));
    }
    let res = (|| -> Result<(ApfsrwVolumeInfo, usize)> {
        let frc = unsafe { apfsrw_fixup_mkapfs(fs) };
        if frc != APFSRW_OK {
            return Err(apfs_err("fixup_mkapfs", vol_name, frc));
        }
        apply_tar_entries_in_batch(fs, reader, dest_prefix, now_sec, false)
    })();
    unsafe { apfsrw_close(fs) };
    let (_vi, applied) = res?;
    io_ctx.flush_to_backend()?;

    Ok((
        layout,
        ApfsApplyStats {
            read_bytes: io_ctx.read_bytes.load(Ordering::Relaxed),
            write_bytes: io_ctx.write_bytes.load(Ordering::Relaxed),
            discard_bytes: io_ctx.discard_bytes.load(Ordering::Relaxed),
        },
        applied,
    ))
}

/// Apply a streaming `tar` delta (with OCI `.wh.` whiteouts) directly onto an existing APFS backend
/// without creating any `/tmp` files!
pub fn apply_apfs_tar_on_backend<R: Read>(
    backend: &dyn BlockBackend,
    reader: R,
    dest_prefix: &str,
    now_sec: u64,
) -> Result<(ApfsApplyStats, usize)> {
    let layout = find_apfs_partition(backend)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 1, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("open_io(tar-inc)", "/", orc));
    }
    let res = apply_tar_entries_in_batch(fs, reader, dest_prefix, now_sec, true);
    unsafe { apfsrw_close(fs) };
    let (_vi, applied) = res?;
    if applied > 0 {
        io_ctx.flush_to_backend()?;
    }

    Ok((
        ApfsApplyStats {
            read_bytes: io_ctx.read_bytes.load(Ordering::Relaxed),
            write_bytes: io_ctx.write_bytes.load(Ordering::Relaxed),
            discard_bytes: io_ctx.discard_bytes.load(Ordering::Relaxed),
        },
        applied,
    ))
}

/// Stream an APFS subtree directly out as a standard PAX `tar` archive (symmetric to `--tar`).
pub fn unpack_apfs_to_tar<W: Write>(
    backend: &dyn BlockBackend,
    subpath: &str,
    writer: W,
) -> Result<UnpackStats> {
    use tar::{Builder, EntryType, Header};

    let layout = find_apfs_partition(backend)?;
    let mut io_ctx = ObdIoCtx::new(backend, layout.part_offset_bytes, false);
    let ctx_ptr = (&mut io_ctx as *mut ObdIoCtx<'_>) as *mut c_void;

    let mut fs: *mut ApfsrwHandle = std::ptr::null_mut();
    let orc = unsafe { apfsrw_open_io(&OBD_IO_OPS, ctx_ptr, layout.apfs_blocks, 0, 0, 0, &mut fs) };
    if orc != APFSRW_OK {
        return Err(apfs_err("unpack-tar open_io(ro)", subpath, orc));
    }

    fn emit_dir<W: Write>(
        fs: *mut ApfsrwHandle,
        dir_id: u64,
        apfs_dir: &str,
        rel_prefix: &str,
        tb: &mut Builder<W>,
        stats: &mut UnpackStats,
    ) -> Result<()> {
        let mut entries: Vec<(String, u64, u8)> = Vec::new();
        let lrc = unsafe {
            apfsrw_list_dir_by_id(
                fs,
                dir_id,
                collect_dirents_cb,
                (&mut entries as *mut Vec<(String, u64, u8)>) as *mut c_void,
            )
        };
        if lrc != APFSRW_OK {
            return Err(apfs_err("unpack-tar list_dir_by_id", apfs_dir, lrc));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, fid, dtype) in entries {
            validate_entry_name(&name)?;
            let child_apfs = if apfs_dir == "/" {
                format!("/{name}")
            } else {
                format!("{apfs_dir}/{name}")
            };
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let mut ii = ApfsrwInodeInfo::default();
            let src = unsafe { apfsrw_stat_inode(fs, fid, &mut ii) };
            if src != APFSRW_OK {
                return Err(apfs_err("unpack-tar stat_inode", &child_apfs, src));
            }
            let mtime = ii.mtime_ns / 1_000_000_000;
            match dtype {
                DT_DIR => {
                    let mut h = Header::new_gnu();
                    h.set_entry_type(EntryType::Directory);
                    h.set_mode(u32::from(ii.mode & 0o777));
                    h.set_size(0);
                    h.set_mtime(mtime);
                    h.set_cksum();
                    tb.append_data(&mut h, &rel, std::io::empty())?;
                    stats.dirs += 1;
                    emit_dir(fs, fid, &child_apfs, &rel, tb, stats)?;
                }
                DT_LNK => {
                    let tgt = readlink_apfs(fs, &child_apfs)?;
                    let mut h = Header::new_gnu();
                    h.set_entry_type(EntryType::Symlink);
                    h.set_mode(0o777);
                    h.set_size(0);
                    h.set_mtime(mtime);
                    tb.append_link(&mut h, &rel, &tgt)?;
                    stats.symlinks += 1;
                }
                DT_REG => {
                    let mut data = Vec::with_capacity(ii.size.min(4 * 1024 * 1024) as usize);
                    stream_apfs_file_to_writer(fs, &child_apfs, fid, ii.size, &mut data)?;
                    let mut h = Header::new_gnu();
                    h.set_entry_type(EntryType::Regular);
                    h.set_mode(u32::from(ii.mode & 0o777));
                    h.set_size(data.len() as u64);
                    h.set_mtime(mtime);
                    h.set_cksum();
                    tb.append_data(&mut h, &rel, &data[..])?;
                    stats.files += 1;
                    stats.bytes += data.len() as u64;
                }
                _ => {}
            }
        }
        Ok(())
    }

    let res = (|| -> Result<UnpackStats> {
        let mut stats = UnpackStats::default();
        let mut tb = Builder::new(writer);
        let root_id = if subpath == "/" {
            APFSRW_ROOT_FILEID
        } else {
            let csub = CString::new(subpath)?;
            let mut st = ApfsrwFileStat::default();
            let rc = unsafe { apfsrw_stat_file(fs, csub.as_ptr(), &mut st) };
            if rc != APFSRW_OK {
                return Err(apfs_err("unpack-tar stat_file", subpath, rc));
            }
            st.file_id
        };
        emit_dir(fs, root_id, subpath, "", &mut tb, &mut stats)?;
        tb.finish()?;
        Ok(stats)
    })();

    unsafe { apfsrw_close(fs) };
    res
}
