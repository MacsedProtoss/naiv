//! Bidirectional streaming file/directory transfer (`stat_path`, `cp_download`, `cp_upload`,
//! `cp_get_file`, `cp_put_file`, `copy_from_path`) for `nai-agent`.
//!
//! Implemented in-process in pure Rust across
//! Linux, macOS, and iOS — zero platform `#[cfg]` macros and zero external CLI forks.

use crate::exec::resolve_user_spec;
use crate::{send_json_line, sys, AgentResp};
use anyhow::{bail, Context, Result};
use nai_protocol::{AgentCopyFromPathParams, AgentPathStat};
use std::io::{BufReader, Read as StdRead, Write as StdWrite};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CP_IO_BUF_BYTES: usize = 256 * 1024;
const CP_PIPELINE_SLOTS: usize = 8;

#[derive(Clone, Copy, Default)]
struct EntryAttrs {
    owner: Option<(u32, u32)>,
    chmod: Option<(u32, u32)>,
    strip_quarantine: bool,
}

/// Inspect a path inside the guest without failing when it does not exist.
pub(crate) fn stat_guest_path(path: &str, follow_link: bool) -> AgentPathStat {
    let p = Path::new(path);
    let meta = if follow_link {
        std::fs::metadata(p)
    } else {
        std::fs::symlink_metadata(p)
    };
    let basename = p.file_name().and_then(|s| s.to_str()).map(str::to_string);
    let (parent_exists, parent_is_dir) = match p.parent() {
        Some(par) if !par.as_os_str().is_empty() => match std::fs::metadata(par) {
            Ok(pm) => (Some(true), Some(pm.is_dir())),
            Err(_) => (Some(false), Some(false)),
        },
        _ => (Some(true), Some(true)),
    };
    match meta {
        Ok(md) => AgentPathStat {
            exists: true,
            is_dir: md.is_dir(),
            is_file: md.is_file(),
            is_symlink: md.file_type().is_symlink(),
            size: md.len(),
            mode: md.mode(),
            basename,
            parent_exists,
            parent_is_dir,
            raw_file_cp: true,
        },
        Err(_) => AgentPathStat {
            exists: false,
            is_dir: false,
            is_file: false,
            is_symlink: false,
            size: 0,
            mode: 0,
            basename,
            parent_exists,
            parent_is_dir,
            raw_file_cp: true,
        },
    }
}

/// Fast-path single-file download (`op: "cp_get_file"`): streams raw bytes directly from guest disk
/// over a pipelined 256 KiB channel into `TcpStream`.
pub(crate) async fn handle_cp_get_file(mut client: TcpStream, path: &str, follow_link: bool) {
    let _ = client.set_nodelay(true);
    let stat = stat_guest_path(path, follow_link);
    if !stat.exists {
        let _ = send_json_line(
            &mut client,
            &AgentResp::err(format!("no such file or directory: {path}")),
        )
        .await;
        return;
    }
    if !stat.is_file || (!follow_link && stat.is_symlink) {
        let _ = send_json_line(
            &mut client,
            &AgentResp::err("not_regular_file: use cp_download tar stream"),
        )
        .await;
        return;
    }

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            let _ = send_json_line(&mut client, &AgentResp::err(format!("open {path}: {e}"))).await;
            return;
        }
    };

    let mut ok = AgentResp::ok_empty();
    ok.stat = Some(stat);
    if send_json_line(&mut client, &ok).await.is_err() {
        return;
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(CP_PIPELINE_SLOTS);
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut f = file;
        loop {
            let mut buf = vec![0u8; CP_IO_BUF_BYTES];
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    buf.truncate(n);
                    if tx.blocking_send(Ok(buf)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    });

    while let Some(item) = rx.recv().await {
        match item {
            Ok(chunk) => {
                if client.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    drop(rx);
    let _ = client.shutdown().await;
    let _ = reader_task.await;
}

/// Fast-path single-file upload (`op: "cp_put_file"`): streams raw bytes directly from `TcpStream`
/// through a pipelined 256 KiB channel onto guest disk.
pub(crate) async fn handle_cp_put_file(
    mut client: TcpStream,
    initial_buf: Vec<u8>,
    path: &str,
    expected_size: Option<u64>,
    mode: Option<u32>,
    _archive: bool,
    user: Option<&str>,
) {
    let _ = client.set_nodelay(true);
    let target = PathBuf::from(path);
    if target.is_dir() {
        let _ = send_json_line(
            &mut client,
            &AgentResp::err(format!(
                "destination path '{}' is a directory",
                target.display()
            )),
        )
        .await;
        return;
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    if !parent.is_dir() {
        let _ = send_json_line(
            &mut client,
            &AgentResp::err(format!(
                "destination parent directory '{}' does not exist",
                parent.display()
            )),
        )
        .await;
        return;
    }

    let resolved_user = match user {
        Some(spec) => match resolve_user_spec(spec) {
            Ok(u) => Some(u),
            Err(e) => {
                let _ = send_json_line(&mut client, &AgentResp::err(e.to_string())).await;
                return;
            }
        },
        None => None,
    };

    let file = match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&target)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!("create '{}': {e}", target.display())),
            )
            .await;
            return;
        }
    };
    if let Some(m) = mode {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777));
    }
    if let Some(ref u) = resolved_user {
        unsafe {
            let _ = libc::fchown(file.as_raw_fd(), u.uid, u.gid);
        }
    }

    if send_json_line(&mut client, &AgentResp::ok_empty())
        .await
        .is_err()
    {
        return;
    }

    let (mut sock_r, mut sock_w) = client.into_split();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(CP_PIPELINE_SLOTS);
    let writer_task = tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
        let mut f = file;
        let mut written = 0u64;
        while let Some(chunk) = rx.blocking_recv() {
            f.write_all(&chunk)?;
            written += chunk.len() as u64;
        }
        Ok(written)
    });

    let mut read_err: Option<String> = None;
    let mut total_read = 0u64;
    if !initial_buf.is_empty() {
        let send_slice = match expected_size {
            Some(lim) => {
                let take = (lim as usize).min(initial_buf.len());
                initial_buf[..take].to_vec()
            }
            None => initial_buf,
        };
        total_read += send_slice.len() as u64;
        if tx.send(send_slice).await.is_err() {
            read_err = Some("disk writer stopped early".to_string());
        }
    }

    if read_err.is_none() {
        loop {
            if let Some(lim) = expected_size {
                if total_read >= lim {
                    break;
                }
            }
            let max_chunk = match expected_size {
                Some(lim) => ((lim - total_read) as usize).min(CP_IO_BUF_BYTES),
                None => CP_IO_BUF_BYTES,
            };
            let mut buf = vec![0u8; max_chunk];
            match sock_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.truncate(n);
                    total_read += n as u64;
                    if tx.send(buf).await.is_err() {
                        read_err = Some("disk writer stopped early".to_string());
                        break;
                    }
                }
                Err(e) => {
                    read_err = Some(format!("read cp_put_file stream: {e}"));
                    break;
                }
            }
        }
    }
    drop(tx);

    let write_res = writer_task
        .await
        .map_err(|e| format!("writer task join: {e}"))
        .and_then(|r| r.map_err(|e| format!("write '{}': {e}", target.display())));

    let resp = match (read_err, write_res) {
        (Some(err), _) => AgentResp::err(err),
        (None, Err(err)) => AgentResp::err(err),
        (None, Ok(written)) => {
            if let Some(exp) = expected_size {
                if written != exp {
                    AgentResp::err(format!(
                        "truncated cp_put_file upload: expected {exp} bytes, wrote {written}"
                    ))
                } else {
                    AgentResp::ok_empty()
                }
            } else {
                AgentResp::ok_empty()
            }
        }
    };
    if let Ok(mut line) = serde_json::to_vec(&resp) {
        line.push(b'\n');
        let _ = sock_w.write_all(&line).await;
        let _ = sock_w.flush().await;
    }
}

/// Stream a tar archive of `path` to the client after sending a JSON header line with `stat`.
pub(crate) async fn handle_cp_download(mut client: TcpStream, path: &str, follow_link: bool) {
    let _ = client.set_nodelay(true);
    let stat = stat_guest_path(path, follow_link);
    if !stat.exists {
        let _ = send_json_line(
            &mut client,
            &AgentResp::err(format!("no such file or directory: {path}")),
        )
        .await;
        return;
    }

    let p = Path::new(path);
    let (parent_dir, entry_name): (PathBuf, String) = if p == Path::new("/") {
        (PathBuf::from("/"), ".".to_string())
    } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
        let parent = p
            .parent()
            .filter(|par| !par.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (parent.to_path_buf(), name.to_string())
    } else {
        (p.to_path_buf(), ".".to_string())
    };

    let mut ok = AgentResp::ok_empty();
    ok.stat = Some(stat);
    if send_json_line(&mut client, &ok).await.is_err() {
        return;
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(CP_PIPELINE_SLOTS);
    struct ChanWriter {
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        buf: Vec<u8>,
    }
    impl StdWrite for ChanWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            while self.buf.len() >= CP_IO_BUF_BYTES {
                let chunk: Vec<u8> = self.buf.drain(..CP_IO_BUF_BYTES).collect();
                self.tx
                    .blocking_send(chunk)
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            if !self.buf.is_empty() {
                let chunk = std::mem::take(&mut self.buf);
                self.tx
                    .blocking_send(chunk)
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            }
            Ok(())
        }
    }

    let pack_task = tokio::task::spawn_blocking(move || -> Result<()> {
        let cw = ChanWriter {
            tx,
            buf: Vec::with_capacity(CP_IO_BUF_BYTES),
        };
        let mut builder = tar::Builder::new(cw);
        builder.follow_symlinks(follow_link);
        let src_target = parent_dir.join(&entry_name);
        let md = if follow_link {
            std::fs::metadata(&src_target)?
        } else {
            std::fs::symlink_metadata(&src_target)?
        };
        if entry_name == "." {
            builder.append_dir_all(".", &parent_dir)?;
        } else if md.is_dir() {
            builder.append_dir_all(&entry_name, &src_target)?;
        } else {
            builder.append_path_with_name(&src_target, &entry_name)?;
        }
        let mut cw = builder.into_inner()?;
        cw.flush()?;
        Ok(())
    });

    while let Some(chunk) = rx.recv().await {
        if client.write_all(&chunk).await.is_err() {
            break;
        }
    }
    // On disconnect a full channel can strand the producer in blocking_send.
    drop(rx);
    let _ = pack_task.await;
    let _ = client.shutdown().await;
}

/// Receive a tar/tar.gz/tar.zst stream from the client, extract into `dest_dir`,
/// and send a final JSON `AgentResp` status line.
pub(crate) async fn handle_cp_upload(
    mut client: TcpStream,
    initial_buf: Vec<u8>,
    dest_dir: &str,
    archive: bool,
    user: Option<&str>,
) {
    let _ = client.set_nodelay(true);
    let dest = Path::new(dest_dir);
    if !dest.is_dir() {
        if let Err(e) = std::fs::create_dir_all(dest) {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!(
                    "create destination directory '{}' failed: {e}",
                    dest.display()
                )),
            )
            .await;
            return;
        }
    }

    let resolved_user = match user {
        Some(spec) => match resolve_user_spec(spec) {
            Ok(u) => Some(u),
            Err(e) => {
                let _ = send_json_line(&mut client, &AgentResp::err(e.to_string())).await;
                return;
            }
        },
        None => None,
    };

    if send_json_line(&mut client, &AgentResp::ok_empty())
        .await
        .is_err()
    {
        return;
    }

    let (sock_r, mut sock_w) = client.into_split();
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(CP_PIPELINE_SLOTS);
    struct ChanReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        cur: Vec<u8>,
        pos: usize,
    }
    impl StdRead for ChanReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            while self.pos >= self.cur.len() {
                match self.rx.recv() {
                    Ok(next) if !next.is_empty() => {
                        self.cur = next;
                        self.pos = 0;
                    }
                    Ok(_) => continue,
                    Err(_) => return Ok(0),
                }
            }
            let n = out.len().min(self.cur.len() - self.pos);
            out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let dest_owned = dest.to_path_buf();
    let attrs = EntryAttrs {
        owner: resolved_user.map(|u| (u.uid, u.gid)),
        ..EntryAttrs::default()
    };
    let unpack_task = tokio::task::spawn_blocking(move || -> Result<()> {
        let reader = BufReader::new(ChanReader {
            rx,
            cur: Vec::new(),
            pos: 0,
        });
        unpack_tar_auto(reader, &dest_owned, archive, attrs)
    });

    let mut input = AsyncReadExt::chain(std::io::Cursor::new(initial_buf), sock_r);
    let mut buf = vec![0u8; CP_IO_BUF_BYTES];
    let mut stream_err: Option<std::io::Error> = None;
    loop {
        match input.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
            Err(e) => {
                stream_err = Some(e);
                break;
            }
        }
    }
    drop(tx);

    let final_resp = match (stream_err, unpack_task.await) {
        (None, Ok(Ok(()))) => AgentResp::ok_empty(),
        (Some(e), _) => AgentResp::err(format!("stream upload error: {e}")),
        (None, Ok(Err(e))) => AgentResp::err(format!("tar extract failed: {e:#}")),
        (None, Err(e)) => AgentResp::err(format!("tar unpack panicked: {e}")),
    };
    if let Ok(mut out) = serde_json::to_vec(&final_resp) {
        out.push(b'\n');
        let _ = sock_w.write_all(&out).await;
        let _ = sock_w.flush().await;
    }
}

fn lchown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let c_p = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let rc = unsafe { libc::lchown(c_p.as_ptr(), uid, gid) };
    if rc != 0 {
        bail!(
            "lchown '{}' {uid}:{gid} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Parse an octal mode string (e.g. `0644` or `755`) and return `(file_mode, dir_mode)` where
/// `dir_mode` adds search (`+X`) bits for any class that has read permission.
fn parse_chmod_modes(mode: &str) -> Result<(u32, u32)> {
    let trimmed = mode.trim();
    let file_bits = u32::from_str_radix(trimmed, 8)
        .with_context(|| format!("expected octal chmod mode, got '{mode}'"))?;
    let exec_from_read = (file_bits & 0o444) >> 2;
    Ok((file_bits & 0o7777, (file_bits | exec_from_read) & 0o7777))
}

fn apply_entry_attrs(path: &Path, ft: std::fs::FileType, attrs: EntryAttrs) -> Result<()> {
    if let Some((uid, gid)) = attrs.owner {
        lchown_path(path, uid, gid)?;
    }
    if !ft.is_symlink() {
        if let Some((file_bits, dir_bits)) = attrs.chmod {
            let bits = if ft.is_dir() { dir_bits } else { file_bits };
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
                .with_context(|| format!("chmod {:04o} '{}'", bits, path.display()))?;
        }
    }
    if attrs.strip_quarantine {
        sys::strip_quarantine(path);
    }
    Ok(())
}

fn copy_entry_in_process(src: &Path, dst: &Path, attrs: EntryAttrs) -> Result<()> {
    let meta =
        std::fs::symlink_metadata(src).with_context(|| format!("stat '{}'", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target =
            std::fs::read_link(src).with_context(|| format!("readlink '{}'", src.display()))?;
        if let Ok(m) = std::fs::symlink_metadata(dst) {
            if !m.is_dir() {
                let _ = std::fs::remove_file(dst);
            }
        }
        std::os::unix::fs::symlink(&target, dst)
            .with_context(|| format!("symlink '{}' -> '{}'", dst.display(), target.display()))?;
    } else if ft.is_dir() {
        std::fs::create_dir_all(dst).with_context(|| format!("mkdir '{}'", dst.display()))?;
        let _ = std::fs::set_permissions(dst, meta.permissions());
        for entry in
            std::fs::read_dir(src).with_context(|| format!("readdir '{}'", src.display()))?
        {
            let entry = entry?;
            copy_entry_in_process(&entry.path(), &dst.join(entry.file_name()), attrs)?;
        }
    } else {
        if let Ok(m) = std::fs::symlink_metadata(dst) {
            if !m.is_dir() {
                let _ = std::fs::remove_file(dst);
            }
        }
        std::fs::copy(src, dst)
            .with_context(|| format!("copy '{}' -> '{}'", src.display(), dst.display()))?;
        let _ = std::fs::set_permissions(dst, meta.permissions());
    }
    apply_entry_attrs(dst, ft, attrs)
}

/// Normalize and validate an archive entry path so extraction and post-unpack attribute updates
/// share one path rule: leading `/` and `.` components are stripped, `..` / prefix components
/// are rejected, and an empty normalized path (`"."` / `"/"`) returns `Ok(None)`.
fn validated_archive_rel_path(raw: &Path) -> Result<Option<PathBuf>> {
    use std::path::Component;

    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(seg) if !seg.is_empty() => clean.push(seg),
            Component::Normal(_) => {}
            Component::ParentDir | Component::Prefix(_) => {
                bail!("unsafe archive entry path '{}'", raw.display());
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

/// Ensure every intermediate directory component under `dst` on the way to `rel` is a real
/// directory (not a symlink) before creating parents or unpacking an archive entry.
fn ensure_real_parent_dirs(dst: &Path, rel: &Path) -> Result<PathBuf> {
    let mut cur = dst.to_path_buf();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            cur.push(comp);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        bail!(
                            "refusing to unpack through non-directory ancestor '{}'",
                            cur.display()
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&cur)
                        .with_context(|| format!("mkdir '{}'", cur.display()))?;
                }
                Err(e) => return Err(e).with_context(|| format!("stat '{}'", cur.display())),
            }
        }
    }
    Ok(cur.join(
        rel.file_name()
            .ok_or_else(|| anyhow::anyhow!("missing archive entry filename"))?,
    ))
}

fn unpack_tar_auto(
    mut reader: impl StdRead,
    dst: &Path,
    archive: bool,
    attrs: EntryAttrs,
) -> Result<()> {
    // TCP may split even the magic bytes. Replay the entire prefix, including for plain tar.
    let mut prefix = Vec::with_capacity(6);
    reader.by_ref().take(6).read_to_end(&mut prefix)?;
    let input = StdRead::chain(prefix.as_slice(), reader);
    let stream: Box<dyn StdRead + '_> = match prefix.as_slice() {
        [0x1f, 0x8b, ..] => Box::new(flate2::read::GzDecoder::new(input)),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Box::new(zstd::stream::read::Decoder::new(input)?),
        [0xfd, b'7', b'z', b'X', b'Z', 0] => Box::new(lzma_rust2::XzReader::new(input, true)),
        [b'B', b'Z', b'h', ..] => Box::new(bzip2::read::BzDecoder::new(input)),
        _ => Box::new(input),
    };

    let mut ar = tar::Archive::new(stream);
    ar.set_preserve_permissions(true);
    ar.set_unpack_xattrs(archive);
    ar.set_preserve_ownerships(
        archive && attrs.owner.is_none() && nix::unistd::Uid::effective().is_root(),
    );
    ar.set_overwrite(true);
    let mut deferred_dirs = Vec::new();
    for entry_res in ar.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let Some(rel) = validated_archive_rel_path(&raw_path)? else {
            continue;
        };
        let dst_p = ensure_real_parent_dirs(dst, &rel)?;
        if entry.header().entry_type().is_hard_link() {
            let raw_link = entry
                .link_name()?
                .ok_or_else(|| anyhow::anyhow!("hardlink missing target"))?
                .into_owned();
            let Some(link_rel) = validated_archive_rel_path(&raw_link)? else {
                bail!("invalid hardlink target '{}'", raw_link.display());
            };
            let target_p = ensure_real_parent_dirs(dst, &link_rel)?;
            if let Ok(m) = std::fs::symlink_metadata(&dst_p) {
                if !m.is_dir() {
                    let _ = std::fs::remove_file(&dst_p);
                }
            }
            std::fs::hard_link(&target_p, &dst_p).with_context(|| {
                format!("hardlink '{}' -> '{}'", dst_p.display(), target_p.display())
            })?;
        } else {
            if !entry.header().entry_type().is_dir() {
                if let Ok(m) = std::fs::symlink_metadata(&dst_p) {
                    if !m.is_dir() {
                        let _ = std::fs::remove_file(&dst_p);
                    }
                }
            }
            entry
                .unpack(&dst_p)
                .with_context(|| format!("unpack '{}'", dst_p.display()))?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&dst_p) {
            if meta.is_dir() && attrs.chmod.is_some() {
                deferred_dirs.push(dst_p);
            } else {
                apply_entry_attrs(&dst_p, meta.file_type(), attrs)?;
            }
        }
    }
    for dir_p in deferred_dirs.into_iter().rev() {
        if let Ok(meta) = std::fs::symlink_metadata(&dir_p) {
            apply_entry_attrs(&dir_p, meta.file_type(), attrs)?;
        }
    }
    Ok(())
}

/// Copy from a guest path, applying requested attributes only to copied entries.
pub(crate) fn copy_from_path(params: &AgentCopyFromPathParams) -> Result<String> {
    let src = Path::new(&params.src);
    let src_meta = std::fs::symlink_metadata(src)
        .with_context(|| format!("stat copy source '{}'", src.display()))?;
    let attrs = EntryAttrs {
        owner: match params.chown {
            Some(ref spec) => {
                let u = resolve_user_spec(spec)?;
                Some((u.uid, u.gid))
            }
            None => None,
        },
        chmod: match params.chmod {
            Some(ref m) => Some(parse_chmod_modes(m)?),
            None => None,
        },
        strip_quarantine: params.strip_quarantine,
    };

    let dst_raw = params.dst.as_str();
    let dst = Path::new(dst_raw);

    let target_label = if params.unpack_archive && src_meta.is_file() {
        std::fs::create_dir_all(dst)
            .with_context(|| format!("create archive unpack dir '{}'", dst.display()))?;
        let file = std::fs::File::open(src)
            .with_context(|| format!("open archive '{}'", src.display()))?;
        unpack_tar_auto(BufReader::new(file), dst, false, attrs)?;
        dst.to_path_buf()
    } else if src_meta.is_dir() {
        std::fs::create_dir_all(dst)
            .with_context(|| format!("create dest dir '{}'", dst.display()))?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            copy_entry_in_process(&entry.path(), &dst.join(entry.file_name()), attrs)?;
        }
        dst.to_path_buf()
    } else {
        let final_dst = if dst_raw.ends_with('/') || dst.is_dir() {
            std::fs::create_dir_all(dst)
                .with_context(|| format!("create dest dir '{}'", dst.display()))?;
            let fname = src
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("source '{}' has no filename", src.display()))?;
            dst.join(fname)
        } else {
            if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create parent dir '{}'", parent.display()))?;
            }
            dst.to_path_buf()
        };
        copy_entry_in_process(src, &final_dst, attrs)?;
        final_dst
    };

    Ok(format!("copied to {}", target_label.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn sample_tar() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(2);
        header.set_mode(0o751);
        header.set_uid(501);
        header.set_gid(80);
        tar.append_data(&mut header, "file", &b"hi"[..]).unwrap();
        tar.into_inner().unwrap()
    }

    #[test]
    fn unpack_all_formats_with_fragmented_headers() -> Result<()> {
        struct OneByte<'a>(&'a [u8]);
        impl Read for OneByte<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let len = buf.len().min(1);
                Read::read(&mut self.0, &mut buf[..len])
            }
        }

        let tar = sample_tar();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar)?;
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&tar)?;
        let mut xz = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(0))?;
        xz.write_all(&tar)?;
        let zstd = zstd::encode_all(&tar[..], 1)?;
        for bytes in [tar, gz.finish()?, bz.finish()?, xz.finish()?, zstd] {
            let dst = tempfile::tempdir()?;
            unpack_tar_auto(OneByte(&bytes), dst.path(), false, EntryAttrs::default())?;
            assert_eq!(std::fs::read(dst.path().join("file"))?, b"hi");
        }
        Ok(())
    }

    #[test]
    fn archive_owner_and_explicit_user_precedence() -> Result<()> {
        let tar = sample_tar();
        let root = nix::unistd::Uid::effective().is_root();
        let dst = tempfile::tempdir()?;
        let baseline = dst.path().join("baseline");
        std::fs::write(&baseline, b"")?;
        let md = baseline.metadata()?;
        let default = (md.uid(), md.gid());
        let archived = if root { (501, 80) } else { default };
        for (archive, owner, expected) in [
            (false, None, default),
            (true, None, archived),
            (true, Some(default), default),
        ] {
            let attrs = EntryAttrs {
                owner,
                ..Default::default()
            };
            unpack_tar_auto(&tar[..], dst.path(), archive, attrs)?;
            let md = dst.path().join("file").metadata()?;
            assert_eq!((md.uid(), md.gid()), expected);
            assert_eq!(md.mode() & 0o777, 0o751);
        }
        Ok(())
    }

    #[tokio::test]
    async fn disconnected_download_releases_producer() -> Result<()> {
        use tokio::io::AsyncBufReadExt;
        let file = tempfile::NamedTempFile::new()?;
        file.as_file().set_len(32 * 1024 * 1024)?;
        let path = file.path().to_str().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        for raw in [false, true] {
            let client = TcpStream::connect(listener.local_addr()?).await?;
            let (server, _) = listener.accept().await?;
            let disconnect = async move {
                let mut header = String::new();
                tokio::io::BufReader::new(client)
                    .read_line(&mut header)
                    .await
                    .unwrap();
                assert!(serde_json::from_str::<AgentResp>(&header).unwrap().ok);
            };
            let download = async {
                if raw {
                    handle_cp_get_file(server, path, false).await;
                } else {
                    handle_cp_download(server, path, false).await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(download, disconnect);
            })
            .await?;
        }
        Ok(())
    }
}
