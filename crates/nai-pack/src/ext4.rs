//! Direct-to-OverlayBD ext4 engine backed by `mke2fs` (cold `L0` fast path) and `libext2fs`
//! (`csrc/obd_ext2fs.c` custom `struct_io_manager` over `OverlayBdBackend`).

use crate::ops::{validate_entry_name, EntryKind, EntryStat, FsOp};
use crate::unpack::UnpackStats;
use anyhow::{bail, ensure, Context, Result};
use nai_storage::BlockBackend;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug)]
pub struct Ext4ApplyStats {
    pub inodes_used: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub discard_bytes: u64,
}

fn find_e2fsprogs_bin(name: &str) -> PathBuf {
    for prefix in [
        std::env::var("E2FSPROGS_DIR").ok(),
        Some("/opt/homebrew/opt/e2fsprogs".to_string()),
        Some("/usr/local/opt/e2fsprogs".to_string()),
        Some("/usr".to_string()),
    ]
    .into_iter()
    .flatten()
    {
        for sub in ["sbin", "bin"] {
            let p = PathBuf::from(&prefix).join(sub).join(name);
            if p.is_file() {
                return p;
            }
        }
    }
    PathBuf::from(name)
}

/// Build a clean ext4 `L0` base image from `stage_dir` using `mke2fs -d` and import it directly
/// into a sealed zstd OverlayBD layer at `dest_obd`.
pub fn build_ext4_base_layer(
    stage_dir: &Path,
    virtual_size_bytes: u64,
    dest_obd: &Path,
    work_dir: &Path,
    label: &str,
) -> Result<()> {
    let raw_path = work_dir.join("ext4-base.raw");
    if raw_path.exists() {
        let _ = std::fs::remove_file(&raw_path);
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&raw_path)
        .with_context(|| format!("create sparse ext4 raw {}", raw_path.display()))?;
    f.set_len(virtual_size_bytes)?;
    drop(f);

    let mke2fs = find_e2fsprogs_bin("mke2fs");
    let uuid = uuid::Uuid::new_v4().to_string();
    let vol_label = &label[..label.len().min(16)];
    let out = Command::new(&mke2fs)
        .args([
            "-q",
            "-t",
            "ext4",
            "-L",
            vol_label,
            "-U",
            &uuid,
            "-i",
            "32768",
            "-J",
            "size=16",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0",
            "-d",
        ])
        .arg(stage_dir)
        .arg(&raw_path)
        .output()
        .with_context(|| format!("invoke {}", mke2fs.display()))?;
    ensure!(
        out.status.success(),
        "mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );

    run_e2fsck_raw(&raw_path)?;
    nai_storage::import_raw_to_layer(&raw_path, dest_obd, "zstd")
        .context("import ext4 L0 raw into OverlayBD layer")?;
    let _ = std::fs::remove_file(&raw_path);
    Ok(())
}

pub fn run_e2fsck_raw(raw_path: &Path) -> Result<()> {
    let e2fsck = find_e2fsprogs_bin("e2fsck");
    let out = Command::new(&e2fsck)
        .args(["-f", "-n"])
        .arg(raw_path)
        .output()
        .with_context(|| format!("invoke {}", e2fsck.display()))?;
    if !out.status.success() {
        bail!(
            "e2fsck -fn {} failed (exit {:?}):\n{}\n{}",
            raw_path.display(),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(has_libext2fs)]
mod ffi {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_void};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    const S_IFMT: u16 = 0o170000;
    const S_IFDIR: u16 = 0o040000;
    const S_IFREG: u16 = 0o100000;
    const S_IFLNK: u16 = 0o120000;

    #[repr(C)]
    struct ObdExt4Handle {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct ObdExt2fsIoOps {
        read: extern "C" fn(ctx: *mut c_void, buf: *mut c_void, n: usize, off: u64) -> c_int,
        write: extern "C" fn(ctx: *mut c_void, buf: *const c_void, n: usize, off: u64) -> c_int,
        flush: extern "C" fn(ctx: *mut c_void) -> c_int,
        discard: extern "C" fn(ctx: *mut c_void, off: u64, n: u64) -> c_int,
        size_bytes: u64,
        ctx: *mut c_void,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ObdExt4StatOut {
        ino: u32,
        mode: u16,
        size: u64,
        mtime_sec: u64,
    }

    extern "C" {
        fn obd_ext4_open(
            ops: *const ObdExt2fsIoOps,
            writable: c_int,
            out: *mut *mut ObdExt4Handle,
        ) -> c_int;
        fn obd_ext4_close(h: *mut ObdExt4Handle) -> c_int;
        fn obd_ext4_mkdir(
            h: *mut ObdExt4Handle,
            abs_path: *const c_char,
            mode: u16,
            mtime_sec: u64,
        ) -> c_int;
        fn obd_ext4_unlink(h: *mut ObdExt4Handle, abs_path: *const c_char, now_sec: u64) -> c_int;
        fn obd_ext4_put_file(
            h: *mut ObdExt4Handle,
            abs_path: *const c_char,
            host_path: *const c_char,
            mode: u16,
            mtime_sec: u64,
        ) -> c_int;
        fn obd_ext4_symlink(
            h: *mut ObdExt4Handle,
            abs_path: *const c_char,
            target: *const c_char,
            mtime_sec: u64,
        ) -> c_int;
        fn obd_ext4_verify_fs(
            h: *mut ObdExt4Handle,
            require_git_head: c_int,
            out_inodes_used: *mut u64,
        ) -> c_int;
        fn obd_ext4_stat(
            h: *mut ObdExt4Handle,
            abs_path: *const c_char,
            out: *mut ObdExt4StatOut,
        ) -> c_int;
        fn obd_ext4_stat_ino(h: *mut ObdExt4Handle, ino: u32, out: *mut ObdExt4StatOut) -> c_int;
        fn obd_ext4_list_dir_by_ino(
            h: *mut ObdExt4Handle,
            dir_ino: u32,
            cb: extern "C" fn(*const c_char, u32, *mut c_void) -> c_int,
            ctx: *mut c_void,
        ) -> c_int;
        fn obd_ext4_extract_file(
            h: *mut ObdExt4Handle,
            ino: u32,
            host_path: *const c_char,
        ) -> c_int;
        fn obd_ext4_stream_file(
            h: *mut ObdExt4Handle,
            ino: u32,
            cb: extern "C" fn(*const u8, usize, *mut c_void) -> c_int,
            ctx: *mut c_void,
        ) -> c_int;
        fn obd_ext4_readlink(
            h: *mut ObdExt4Handle,
            ino: u32,
            buf: *mut c_char,
            buf_len: usize,
        ) -> c_int;
        fn obd_ext4_strerror(code: c_int) -> *const c_char;
    }

    struct IoCtx<'a> {
        backend: &'a dyn BlockBackend,
        read_bytes: AtomicU64,
        write_bytes: AtomicU64,
        discard_bytes: AtomicU64,
    }

    extern "C" fn io_read(ctx: *mut c_void, buf: *mut c_void, n: usize, off: u64) -> c_int {
        let io = unsafe { &*(ctx as *const IoCtx<'_>) };
        let dst = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, n) };
        match io.backend.read_at(off, dst) {
            Ok(()) => {
                io.read_bytes.fetch_add(n as u64, Ordering::Relaxed);
                0
            }
            Err(_) => -1,
        }
    }

    extern "C" fn io_write(ctx: *mut c_void, buf: *const c_void, n: usize, off: u64) -> c_int {
        let io = unsafe { &*(ctx as *const IoCtx<'_>) };
        let src = unsafe { std::slice::from_raw_parts(buf as *const u8, n) };
        match io.backend.write_at(off, src) {
            Ok(()) => {
                io.write_bytes.fetch_add(n as u64, Ordering::Relaxed);
                0
            }
            Err(_) => -1,
        }
    }

    extern "C" fn io_flush(ctx: *mut c_void) -> c_int {
        let io = unsafe { &*(ctx as *const IoCtx<'_>) };
        if io.backend.flush().is_ok() {
            0
        } else {
            -1
        }
    }

    extern "C" fn io_discard(ctx: *mut c_void, off: u64, n: u64) -> c_int {
        let io = unsafe { &*(ctx as *const IoCtx<'_>) };
        if let Ok(len) = usize::try_from(n) {
            let _ = io.backend.discard(off, len);
            io.discard_bytes.fetch_add(n, Ordering::Relaxed);
        }
        0
    }

    fn make_io_ops(io_ctx: &mut IoCtx<'_>) -> ObdExt2fsIoOps {
        ObdExt2fsIoOps {
            read: io_read,
            write: io_write,
            flush: io_flush,
            discard: io_discard,
            size_bytes: io_ctx.backend.capacity_bytes(),
            ctx: (io_ctx as *mut IoCtx<'_>) as *mut c_void,
        }
    }

    fn ext4_err(what: &str, path: &str, code: c_int) -> anyhow::Error {
        let msg = unsafe {
            let p = obd_ext4_strerror(code);
            if p.is_null() {
                "unknown"
            } else {
                CStr::from_ptr(p).to_str().unwrap_or("unknown")
            }
        };
        anyhow::anyhow!("libext2fs {what} ({path}) failed: {msg} ({code})")
    }

    extern "C" fn list_ino_cb(name: *const c_char, ino: u32, ctx: *mut c_void) -> c_int {
        let entries = unsafe { &mut *(ctx as *mut Vec<(String, u32)>) };
        let s = unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned();
        entries.push((s, ino));
        0
    }

    fn readlink_ino(h: *mut ObdExt4Handle, ino: u32, path_hint: &str) -> Result<String> {
        let mut buf = vec![0u8; 4096];
        let rrc = unsafe { obd_ext4_readlink(h, ino, buf.as_mut_ptr() as *mut c_char, buf.len()) };
        if rrc != 0 {
            return Err(ext4_err("readlink", path_hint, rrc));
        }
        let target = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
            .to_str()
            .with_context(|| format!("non-UTF-8 ext4 symlink at {path_hint}"))?;
        Ok(target.to_string())
    }

    pub fn apply_ext4_ops_on_backend(
        backend: &dyn BlockBackend,
        ops: &[FsOp],
        now_sec: u64,
    ) -> Result<Ext4ApplyStats> {
        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 1, &mut h) };
        if rc != 0 {
            return Err(ext4_err("open(rw)", "/", rc));
        }

        let res = (|| -> Result<u64> {
            for op in ops {
                match op {
                    FsOp::Mkdir { path, mode } => {
                        let cp = CString::new(path.as_str())?;
                        let r = unsafe { obd_ext4_mkdir(h, cp.as_ptr(), *mode, now_sec) };
                        if r != 0 {
                            return Err(ext4_err("mkdir", path, r));
                        }
                    }
                    FsOp::Put {
                        path,
                        src,
                        mode,
                        mtime_sec,
                        ..
                    } => {
                        let cp = CString::new(path.as_str())?;
                        let hp = CString::new(src.to_str().context("non-UTF-8 host file path")?)?;
                        let ts = if *mtime_sec > 0 { *mtime_sec } else { now_sec };
                        let r =
                            unsafe { obd_ext4_put_file(h, cp.as_ptr(), hp.as_ptr(), *mode, ts) };
                        if r != 0 {
                            return Err(ext4_err("put_file", path, r));
                        }
                    }
                    FsOp::Symlink { path, target } => {
                        let cp = CString::new(path.as_str())?;
                        let ct = CString::new(target.as_str())?;
                        let r = unsafe { obd_ext4_symlink(h, cp.as_ptr(), ct.as_ptr(), now_sec) };
                        if r != 0 {
                            return Err(ext4_err("symlink", path, r));
                        }
                    }
                    FsOp::Delete { path } => {
                        let cp = CString::new(path.as_str())?;
                        let r = unsafe { obd_ext4_unlink(h, cp.as_ptr(), now_sec) };
                        if r != 0 {
                            return Err(ext4_err("unlink", path, r));
                        }
                    }
                    FsOp::CleanupDir { .. } => {}
                }
            }
            let mut inodes_used = 0u64;
            let vrc = unsafe { obd_ext4_verify_fs(h, 0, &mut inodes_used) };
            if vrc != 0 {
                return Err(ext4_err("verify_fs", "/", vrc));
            }
            Ok(inodes_used)
        })();

        let crc = unsafe { obd_ext4_close(h) };
        let inodes_used = res?;
        if crc != 0 {
            return Err(ext4_err("close", "/", crc));
        }
        backend.flush()?;

        Ok(Ext4ApplyStats {
            inodes_used,
            read_bytes: io_ctx.read_bytes.load(Ordering::Relaxed),
            write_bytes: io_ctx.write_bytes.load(Ordering::Relaxed),
            discard_bytes: io_ctx.discard_bytes.load(Ordering::Relaxed),
        })
    }

    pub fn verify_ext4_on_backend(backend: &dyn BlockBackend) -> Result<u64> {
        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 0, &mut h) };
        if rc != 0 {
            return Err(ext4_err("verify open(ro)", "/", rc));
        }
        let mut inodes_used = 0u64;
        let vrc = unsafe { obd_ext4_verify_fs(h, 0, &mut inodes_used) };
        unsafe { obd_ext4_close(h) };
        if vrc != 0 {
            return Err(ext4_err("verify_fs", "/", vrc));
        }
        Ok(inodes_used)
    }

    /// Directly scan an ext4 subtree (`subpath`) using inode-indexed reads (`obd_ext4_list_dir_by_ino`
    /// + `obd_ext4_stat_ino`) for single-source-of-truth incremental directory diffing.
    /// Returns `Ok(None)` when `subpath` does not yet exist on the disk.
    pub fn scan_ext4_tree(
        backend: &dyn BlockBackend,
        subpath: &str,
    ) -> Result<Option<BTreeMap<String, EntryStat>>> {
        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 0, &mut h) };
        if rc != 0 {
            return Err(ext4_err("scan open(ro)", subpath, rc));
        }

        fn walk_ino(
            h: *mut ObdExt4Handle,
            dir_ino: u32,
            rel_prefix: &str,
            out: &mut BTreeMap<String, EntryStat>,
        ) -> Result<()> {
            let mut entries: Vec<(String, u32)> = Vec::new();
            let lrc = unsafe {
                obd_ext4_list_dir_by_ino(
                    h,
                    dir_ino,
                    list_ino_cb,
                    (&mut entries as *mut Vec<(String, u32)>) as *mut c_void,
                )
            };
            if lrc != 0 {
                return Err(ext4_err("scan list_dir", rel_prefix, lrc));
            }
            for (name, ino) in entries {
                validate_entry_name(&name)?;
                let rel = if rel_prefix.is_empty() {
                    name
                } else {
                    format!("{rel_prefix}/{name}")
                };
                let mut st = ObdExt4StatOut::default();
                let src = unsafe { obd_ext4_stat_ino(h, ino, &mut st) };
                if src != 0 {
                    return Err(ext4_err("scan stat_ino", &rel, src));
                }
                let ftype = st.mode & S_IFMT;
                if ftype == S_IFDIR {
                    out.insert(
                        rel.clone(),
                        EntryStat {
                            kind: EntryKind::Dir,
                            mode: st.mode & 0o777,
                            size: 0,
                            mtime_sec: st.mtime_sec,
                            mtime_nsec: 0,
                            symlink_target: None,
                        },
                    );
                    walk_ino(h, ino, &rel, out)?;
                } else if ftype == S_IFLNK {
                    let tgt = readlink_ino(h, ino, &rel)?;
                    out.insert(
                        rel,
                        EntryStat {
                            kind: EntryKind::Symlink,
                            mode: 0o777,
                            size: tgt.len() as u64,
                            mtime_sec: st.mtime_sec,
                            mtime_nsec: 0,
                            symlink_target: Some(tgt),
                        },
                    );
                } else if ftype == S_IFREG {
                    out.insert(
                        rel,
                        EntryStat {
                            kind: EntryKind::File,
                            mode: st.mode & 0o777,
                            size: st.size,
                            mtime_sec: st.mtime_sec,
                            mtime_nsec: 0,
                            symlink_target: None,
                        },
                    );
                }
            }
            Ok(())
        }

        let res = (|| -> Result<Option<BTreeMap<String, EntryStat>>> {
            let cp = CString::new(subpath)?;
            let mut root_st = ObdExt4StatOut::default();
            let src = unsafe { obd_ext4_stat(h, cp.as_ptr(), &mut root_st) };
            if src != 0 {
                return Ok(None);
            }
            if (root_st.mode & S_IFMT) != S_IFDIR {
                return Ok(None);
            }
            let mut out = BTreeMap::new();
            walk_ino(h, root_st.ino, "", &mut out)?;
            Ok(Some(out))
        })();

        unsafe { obd_ext4_close(h) };
        res
    }

    pub fn read_ext4_file_to_writer(
        backend: &dyn BlockBackend,
        subpath: &str,
        writer: &mut dyn Write,
    ) -> Result<u64> {
        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 0, &mut h) };
        if rc != 0 {
            return Err(ext4_err("read open(ro)", subpath, rc));
        }

        struct WriteCtx<'a> {
            w: &'a mut dyn Write,
            total: u64,
            err: Option<std::io::Error>,
        }

        extern "C" fn chunk_cb(data: *const u8, len: usize, ctx: *mut c_void) -> c_int {
            let wc = unsafe { &mut *(ctx as *mut WriteCtx<'_>) };
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            if let Err(e) = wc.w.write_all(slice) {
                wc.err = Some(e);
                return -1;
            }
            wc.total += len as u64;
            0
        }

        let res = (|| -> Result<u64> {
            let cp = CString::new(subpath)?;
            let mut st = ObdExt4StatOut::default();
            let src = unsafe { obd_ext4_stat(h, cp.as_ptr(), &mut st) };
            if src != 0 {
                return Err(ext4_err("read stat", subpath, src));
            }
            ensure!(
                (st.mode & S_IFMT) == S_IFREG,
                "ext4 path '{subpath}' is not a regular file"
            );
            let mut wc = WriteCtx {
                w: writer,
                total: 0,
                err: None,
            };
            let erc = unsafe {
                obd_ext4_stream_file(
                    h,
                    st.ino,
                    chunk_cb,
                    (&mut wc as *mut WriteCtx<'_>) as *mut c_void,
                )
            };
            if let Some(e) = wc.err {
                return Err(e.into());
            }
            if erc != 0 {
                return Err(ext4_err("stream_file", subpath, erc));
            }
            Ok(wc.total)
        })();

        unsafe { obd_ext4_close(h) };
        res
    }

    pub fn unpack_ext4_from_backend(
        backend: &dyn BlockBackend,
        subpath: &str,
        out_dir: &Path,
    ) -> Result<UnpackStats> {
        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 0, &mut h) };
        if rc != 0 {
            return Err(ext4_err("unpack open(ro)", subpath, rc));
        }

        fn extract_ino(
            h: *mut ObdExt4Handle,
            ino: u32,
            st: &ObdExt4StatOut,
            path_hint: &str,
            dst_path: &Path,
            stats: &mut UnpackStats,
        ) -> Result<()> {
            let ftype = st.mode & S_IFMT;
            if ftype == S_IFDIR {
                std::fs::create_dir_all(dst_path)?;
                let mut entries: Vec<(String, u32)> = Vec::new();
                let lrc = unsafe {
                    obd_ext4_list_dir_by_ino(
                        h,
                        ino,
                        list_ino_cb,
                        (&mut entries as *mut Vec<(String, u32)>) as *mut c_void,
                    )
                };
                if lrc != 0 {
                    return Err(ext4_err("unpack list_dir", path_hint, lrc));
                }
                for (name, child_ino) in entries {
                    validate_entry_name(&name)?;
                    let mut cst = ObdExt4StatOut::default();
                    let csrc = unsafe { obd_ext4_stat_ino(h, child_ino, &mut cst) };
                    if csrc != 0 {
                        return Err(ext4_err("unpack stat_ino", &name, csrc));
                    }
                    if (cst.mode & S_IFMT) == S_IFDIR {
                        stats.dirs += 1;
                    }
                    let child_hint = if path_hint == "/" {
                        format!("/{name}")
                    } else {
                        format!("{path_hint}/{name}")
                    };
                    extract_ino(
                        h,
                        child_ino,
                        &cst,
                        &child_hint,
                        &dst_path.join(&name),
                        stats,
                    )?;
                }
            } else if ftype == S_IFLNK {
                let target = readlink_ino(h, ino, path_hint)?;
                if let Some(p) = dst_path.parent() {
                    std::fs::create_dir_all(p)?;
                }
                if dst_path.symlink_metadata().is_ok() {
                    let _ = std::fs::remove_file(dst_path);
                }
                symlink(&target, dst_path)?;
                stats.symlinks += 1;
            } else if ftype == S_IFREG {
                if let Some(p) = dst_path.parent() {
                    std::fs::create_dir_all(p)?;
                }
                let host_c =
                    CString::new(dst_path.to_str().context("non-UTF-8 output file path")?)?;
                let erc = unsafe { obd_ext4_extract_file(h, ino, host_c.as_ptr()) };
                if erc != 0 {
                    return Err(ext4_err("unpack extract_file", path_hint, erc));
                }
                let perm = std::fs::Permissions::from_mode(u32::from(st.mode & 0o777));
                std::fs::set_permissions(dst_path, perm)?;
                if st.mtime_sec > 0 {
                    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_secs(st.mtime_sec);
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(dst_path) {
                        let _ = f.set_modified(ts);
                    }
                }
                stats.files += 1;
                stats.bytes += st.size;
            }
            Ok(())
        }

        let res = (|| -> Result<UnpackStats> {
            let mut stats = UnpackStats::default();
            let cp = CString::new(subpath)?;
            let mut st = ObdExt4StatOut::default();
            let src = unsafe { obd_ext4_stat(h, cp.as_ptr(), &mut st) };
            if src != 0 {
                return Err(ext4_err("unpack stat", subpath, src));
            }
            if (st.mode & S_IFMT) == S_IFDIR {
                extract_ino(h, st.ino, &st, subpath, out_dir, &mut stats)?;
            } else {
                let fname = subpath.rsplit('/').next().unwrap_or("file");
                validate_entry_name(fname)?;
                std::fs::create_dir_all(out_dir)?;
                extract_ino(h, st.ino, &st, subpath, &out_dir.join(fname), &mut stats)?;
            }
            Ok(stats)
        })();

        unsafe { obd_ext4_close(h) };
        res
    }
    #[repr(C)]
    struct ObdExt4StreamWriter {
        _private: [u8; 0],
    }

    extern "C" {
        fn obd_ext4_stream_begin(
            h: *mut ObdExt4Handle,
            abs_path: *const c_char,
            mode: u16,
            mtime_sec: u64,
            out: *mut *mut ObdExt4StreamWriter,
        ) -> c_int;
        fn obd_ext4_stream_write(w: *mut ObdExt4StreamWriter, buf: *const u8, len: usize) -> c_int;
        fn obd_ext4_stream_finish(w: *mut ObdExt4StreamWriter) -> c_int;
    }

    /// Apply a streaming `tar` archive (with OCI `.wh.` whiteouts) directly onto an ext4 backend
    /// without creating any `/tmp` files!
    pub fn apply_ext4_tar_on_backend<R: std::io::Read>(
        backend: &dyn BlockBackend,
        reader: R,
        dest_prefix: &str,
        now_sec: u64,
    ) -> Result<(Ext4ApplyStats, usize)> {
        use crate::tar_stream::{classify_tar_entry_path, TarPathAction};
        use tar::{Archive, EntryType};

        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 1, &mut h) };
        if rc != 0 {
            return Err(ext4_err("open(rw-tar)", "/", rc));
        }

        let mut applied = 0usize;
        let res = (|| -> Result<u64> {
            if dest_prefix != "/" {
                let cp = CString::new(dest_prefix)?;
                let r = unsafe { obd_ext4_mkdir(h, cp.as_ptr(), 0o755, now_sec) };
                if r != 0 {
                    return Err(ext4_err("mkdir(tar-dest)", dest_prefix, r));
                }
            }
            let mut archive = Archive::new(reader);
            let mut buf = vec![0u8; 256 * 1024];
            for entry_res in archive.entries().context("read tar entries")? {
                let mut entry = entry_res.context("read tar entry header")?;
                let entry_type = entry.header().entry_type();
                let raw_path = entry.path().context("read tar entry path")?.into_owned();
                let mode = entry.header().mode().unwrap_or(0o644) as u16;
                let mtime_sec = entry.header().mtime().unwrap_or(now_sec);

                match classify_tar_entry_path(&raw_path, dest_prefix)? {
                    TarPathAction::Skip => continue,
                    TarPathAction::Whiteout(target_path) => {
                        let cp = CString::new(target_path.as_str())?;
                        let r = unsafe { obd_ext4_unlink(h, cp.as_ptr(), now_sec) };
                        if r != 0 {
                            return Err(ext4_err("unlink(tar-wh)", &target_path, r));
                        }
                        applied += 1;
                    }
                    TarPathAction::Normal(fs_path) => match entry_type {
                        EntryType::Directory => {
                            let cp = CString::new(fs_path.as_str())?;
                            let r =
                                unsafe { obd_ext4_mkdir(h, cp.as_ptr(), mode & 0o777, mtime_sec) };
                            if r != 0 {
                                return Err(ext4_err("mkdir(tar)", &fs_path, r));
                            }
                            applied += 1;
                        }
                        EntryType::Symlink => {
                            let link_tgt = entry
                                .link_name()?
                                .context("tar symlink missing link target")?
                                .into_owned();
                            let tgt_str =
                                link_tgt.to_str().context("non-UTF-8 tar symlink target")?;
                            let cp = CString::new(fs_path.as_str())?;
                            let ct = CString::new(tgt_str)?;
                            let r =
                                unsafe { obd_ext4_symlink(h, cp.as_ptr(), ct.as_ptr(), mtime_sec) };
                            if r != 0 {
                                return Err(ext4_err("symlink(tar)", &fs_path, r));
                            }
                            applied += 1;
                        }
                        EntryType::Regular | EntryType::Continuous => {
                            let cp = CString::new(fs_path.as_str())?;
                            let mut w: *mut ObdExt4StreamWriter = std::ptr::null_mut();
                            let brc = unsafe {
                                obd_ext4_stream_begin(
                                    h,
                                    cp.as_ptr(),
                                    mode & 0o777,
                                    mtime_sec,
                                    &mut w,
                                )
                            };
                            if brc != 0 {
                                return Err(ext4_err("stream_begin(tar)", &fs_path, brc));
                            }
                            let wres: Result<()> = (|| {
                                loop {
                                    let n = std::io::Read::read(&mut entry, &mut buf)?;
                                    if n == 0 {
                                        break;
                                    }
                                    let wrc = unsafe { obd_ext4_stream_write(w, buf.as_ptr(), n) };
                                    if wrc != 0 {
                                        return Err(ext4_err("stream_write(tar)", &fs_path, wrc));
                                    }
                                }
                                Ok(())
                            })();
                            let frc = unsafe { obd_ext4_stream_finish(w) };
                            wres?;
                            if frc != 0 {
                                return Err(ext4_err("stream_finish(tar)", &fs_path, frc));
                            }
                            applied += 1;
                        }
                        _ => {}
                    },
                }
            }
            let mut inodes_used = 0u64;
            let vrc = unsafe { obd_ext4_verify_fs(h, 0, &mut inodes_used) };
            if vrc != 0 {
                return Err(ext4_err("verify_fs(tar)", "/", vrc));
            }
            Ok(inodes_used)
        })();

        let crc = unsafe { obd_ext4_close(h) };
        let inodes_used = res?;
        if crc != 0 {
            return Err(ext4_err("close(tar)", "/", crc));
        }
        if applied > 0 {
            backend.flush()?;
        }

        Ok((
            Ext4ApplyStats {
                inodes_used,
                read_bytes: io_ctx.read_bytes.load(Ordering::Relaxed),
                write_bytes: io_ctx.write_bytes.load(Ordering::Relaxed),
                discard_bytes: io_ctx.discard_bytes.load(Ordering::Relaxed),
            },
            applied,
        ))
    }

    pub fn unpack_ext4_to_tar<W: Write>(
        backend: &dyn BlockBackend,
        subpath: &str,
        writer: W,
    ) -> Result<UnpackStats> {
        use tar::{Builder, EntryType, Header};

        let mut io_ctx = IoCtx {
            backend,
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
        };
        let io_ops = make_io_ops(&mut io_ctx);
        let mut h: *mut ObdExt4Handle = std::ptr::null_mut();
        let rc = unsafe { obd_ext4_open(&io_ops, 0, &mut h) };
        if rc != 0 {
            return Err(ext4_err("unpack-tar open(ro)", subpath, rc));
        }

        struct VecCtx {
            buf: Vec<u8>,
        }
        extern "C" fn collect_chunk(data: *const u8, len: usize, ctx: *mut c_void) -> c_int {
            let vc = unsafe { &mut *(ctx as *mut VecCtx) };
            let s = unsafe { std::slice::from_raw_parts(data, len) };
            vc.buf.extend_from_slice(s);
            0
        }

        fn emit_dir<W: Write>(
            h: *mut ObdExt4Handle,
            dir_ino: u32,
            rel_prefix: &str,
            tb: &mut Builder<W>,
            stats: &mut UnpackStats,
        ) -> Result<()> {
            let mut entries: Vec<(String, u32)> = Vec::new();
            let lrc = unsafe {
                obd_ext4_list_dir_by_ino(
                    h,
                    dir_ino,
                    list_ino_cb,
                    (&mut entries as *mut Vec<(String, u32)>) as *mut c_void,
                )
            };
            if lrc != 0 {
                return Err(ext4_err("unpack-tar list_dir", rel_prefix, lrc));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, ino) in entries {
                validate_entry_name(&name)?;
                let rel = if rel_prefix.is_empty() {
                    name
                } else {
                    format!("{rel_prefix}/{name}")
                };
                let mut st = ObdExt4StatOut::default();
                let src = unsafe { obd_ext4_stat_ino(h, ino, &mut st) };
                if src != 0 {
                    return Err(ext4_err("unpack-tar stat_ino", &rel, src));
                }
                let ftype = st.mode & S_IFMT;
                if ftype == S_IFDIR {
                    let mut hdr = Header::new_gnu();
                    hdr.set_entry_type(EntryType::Directory);
                    hdr.set_mode(u32::from(st.mode & 0o777));
                    hdr.set_size(0);
                    hdr.set_mtime(st.mtime_sec);
                    hdr.set_cksum();
                    tb.append_data(&mut hdr, &rel, std::io::empty())?;
                    stats.dirs += 1;
                    emit_dir(h, ino, &rel, tb, stats)?;
                } else if ftype == S_IFLNK {
                    let tgt = readlink_ino(h, ino, &rel)?;
                    let mut hdr = Header::new_gnu();
                    hdr.set_entry_type(EntryType::Symlink);
                    hdr.set_mode(0o777);
                    hdr.set_size(0);
                    hdr.set_mtime(st.mtime_sec);
                    tb.append_link(&mut hdr, &rel, &tgt)?;
                    stats.symlinks += 1;
                } else if ftype == S_IFREG {
                    let mut vc = VecCtx {
                        buf: Vec::with_capacity(st.size.min(4 * 1024 * 1024) as usize),
                    };
                    let erc = unsafe {
                        obd_ext4_stream_file(
                            h,
                            ino,
                            collect_chunk,
                            (&mut vc as *mut VecCtx) as *mut c_void,
                        )
                    };
                    if erc != 0 {
                        return Err(ext4_err("unpack-tar stream_file", &rel, erc));
                    }
                    let mut hdr = Header::new_gnu();
                    hdr.set_entry_type(EntryType::Regular);
                    hdr.set_mode(u32::from(st.mode & 0o777));
                    hdr.set_size(vc.buf.len() as u64);
                    hdr.set_mtime(st.mtime_sec);
                    hdr.set_cksum();
                    tb.append_data(&mut hdr, &rel, &vc.buf[..])?;
                    stats.files += 1;
                    stats.bytes += vc.buf.len() as u64;
                }
            }
            Ok(())
        }

        let res = (|| -> Result<UnpackStats> {
            let mut stats = UnpackStats::default();
            let mut tb = Builder::new(writer);
            let cp = CString::new(subpath)?;
            let mut st = ObdExt4StatOut::default();
            let src = unsafe { obd_ext4_stat(h, cp.as_ptr(), &mut st) };
            if src != 0 {
                return Err(ext4_err("unpack-tar stat", subpath, src));
            }
            emit_dir(h, st.ino, "", &mut tb, &mut stats)?;
            tb.finish()?;
            Ok(stats)
        })();

        unsafe { obd_ext4_close(h) };
        res
    }
}

#[cfg(not(has_libext2fs))]
mod ffi {
    use super::*;
    pub fn apply_ext4_ops_on_backend(
        _backend: &dyn BlockBackend,
        _ops: &[FsOp],
        _now_sec: u64,
    ) -> Result<Ext4ApplyStats> {
        bail!("nai-pack was built without libext2fs; install e2fsprogs/libext2fs-dev and rebuild")
    }
    pub fn apply_ext4_tar_on_backend<R: std::io::Read>(
        _backend: &dyn BlockBackend,
        _reader: R,
        _dest_prefix: &str,
        _now_sec: u64,
    ) -> Result<(Ext4ApplyStats, usize)> {
        bail!("nai-pack was built without libext2fs")
    }
    pub fn verify_ext4_on_backend(_backend: &dyn BlockBackend) -> Result<u64> {
        bail!("nai-pack was built without libext2fs")
    }
    pub fn scan_ext4_tree(
        _backend: &dyn BlockBackend,
        _subpath: &str,
    ) -> Result<Option<BTreeMap<String, EntryStat>>> {
        bail!("nai-pack was built without libext2fs")
    }
    pub fn read_ext4_file_to_writer(
        _backend: &dyn BlockBackend,
        _subpath: &str,
        _writer: &mut dyn Write,
    ) -> Result<u64> {
        bail!("nai-pack was built without libext2fs")
    }
    pub fn unpack_ext4_from_backend(
        _backend: &dyn BlockBackend,
        _subpath: &str,
        _out_dir: &Path,
    ) -> Result<UnpackStats> {
        bail!("nai-pack was built without libext2fs")
    }
    pub fn unpack_ext4_to_tar<W: Write>(
        _backend: &dyn BlockBackend,
        _subpath: &str,
        _writer: W,
    ) -> Result<UnpackStats> {
        bail!("nai-pack was built without libext2fs")
    }
}

pub use ffi::{
    apply_ext4_ops_on_backend, apply_ext4_tar_on_backend, read_ext4_file_to_writer, scan_ext4_tree,
    unpack_ext4_from_backend, unpack_ext4_to_tar, verify_ext4_on_backend,
};
