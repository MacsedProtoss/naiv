//! Bidirectional streaming file/directory transfer (`stat_path`, `cp_download`, `cp_upload`)
//! for `nai-agent`, backed by streaming `/usr/bin/tar`.

use crate::exec::resolve_user_spec;
use crate::{send_json_line, AgentResp};
use anyhow::{bail, Context, Result};
use nai_protocol::{AgentCopyFromPathParams, AgentPathStat};
use std::io::{Read as StdRead, Write as StdWrite};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const CP_IO_BUF_BYTES: usize = 256 * 1024;
const CP_PIPELINE_SLOTS: usize = 8;

/// Copy bytes between an `AsyncRead` and `AsyncWrite` using a 256 KiB buffer (32× larger than
/// `tokio::io::copy`'s hardcoded 8 KiB buffer).
async fn copy_large_buf<R, W>(reader: &mut R, writer: &mut W) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; CP_IO_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

/// Inspect a path inside the guest without failing when it does not exist.
/// Also reports parent directory existence and `raw_file_cp: true` so `nai cp` avoids a second
/// `stat_path` roundtrip and can select the zero-tar raw single-file fast path.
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
/// over a pipelined 256 KiB channel into `TcpStream` (zero `tar`, zero `pipe`, zero `fork+exec`).
pub(crate) async fn handle_cp_get_file(
    mut client: TcpStream,
    path: &str,
    follow_link: bool,
    user: Option<&str>,
) {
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
    if let Some(spec) = user {
        if let Err(e) = resolve_user_spec(spec) {
            let _ = send_json_line(&mut client, &AgentResp::err(e.to_string())).await;
            return;
        }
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
    let _ = client.shutdown().await;
    let _ = reader_task.await;
}

/// Fast-path single-file upload (`op: "cp_put_file"`): streams raw bytes directly from `TcpStream`
/// through a pipelined 256 KiB channel onto guest disk (zero `tar`, zero `pipe`, zero `fork+exec`).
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
pub(crate) async fn handle_cp_download(
    mut client: TcpStream,
    path: &str,
    follow_link: bool,
    user: Option<&str>,
) {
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

    let p = Path::new(path);
    let (parent_dir, entry_name): (&Path, String) = if p == Path::new("/") {
        (Path::new("/"), ".".to_string())
    } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
        let parent = p
            .parent()
            .filter(|par| !par.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (parent, name.to_string())
    } else {
        (p, ".".to_string())
    };

    let mut cmd = tokio::process::Command::new("/usr/bin/tar");
    cmd.arg("-C").arg(parent_dir);
    if follow_link {
        cmd.arg("-h");
    }
    cmd.arg("-cf")
        .arg("-")
        .arg("--")
        .arg(&entry_name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ref u) = resolved_user {
        cmd.uid(u.uid).gid(u.gid);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!("spawn tar failed: {e}")),
            )
            .await;
            return;
        }
    };

    let mut ok = AgentResp::ok_empty();
    ok.stat = Some(stat);
    if send_json_line(&mut client, &ok).await.is_err() {
        let _ = child.kill().await;
        return;
    }

    if let Some(mut stdout) = child.stdout.take() {
        let _ = copy_large_buf(&mut stdout, &mut client).await;
    }
    let _ = client.shutdown().await;
    let _ = child.wait().await;
}

/// Receive a raw tar archive from the client (until client closes write half), extract into `dest_dir`,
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
        let _ = send_json_line(
            &mut client,
            &AgentResp::err(format!(
                "destination directory does not exist: {}",
                dest.display()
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

    let mut cmd = tokio::process::Command::new("/usr/bin/tar");
    cmd.arg("-C").arg(dest);
    if archive {
        cmd.arg("-xp");
    } else {
        // Preserve file mode bits (`-p`) while NOT restoring host uid/gid (`--no-same-owner`),
        // matching Docker COPY semantics (files belong to root:wheel / active user by default).
        cmd.arg("-xp").arg("--no-same-owner");
    }
    cmd.arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(ref u) = resolved_user {
        cmd.uid(u.uid).gid(u.gid);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!("spawn tar extract failed: {e}")),
            )
            .await;
            return;
        }
    };

    // Signal client it may begin streaming tar bytes.
    if send_json_line(&mut client, &AgentResp::ok_empty())
        .await
        .is_err()
    {
        let _ = child.kill().await;
        return;
    }

    let (sock_r, mut sock_w) = client.into_split();
    let mut tar_in = child.stdin.take().expect("piped tar stdin");
    let mut tar_err = child.stderr.take().expect("piped tar stderr");

    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = tar_err.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    let mut input = AsyncReadExt::chain(std::io::Cursor::new(initial_buf), sock_r);
    let copy_res = copy_large_buf(&mut input, &mut tar_in).await;
    drop(tar_in);

    let status = child.wait().await;
    let stderr_text = err_task.await.unwrap_or_default();

    let final_resp = match (copy_res, status) {
        (Ok(_), Ok(st)) if st.success() => AgentResp::ok_empty(),
        // BSD `tar -x` exits 0 immediately on reading end-of-archive zero blocks without draining
        // trailing 10 KiB blocking-factor padding, which produces a benign BrokenPipe.
        (Err(ref e), Ok(st)) if e.kind() == std::io::ErrorKind::BrokenPipe && st.success() => {
            AgentResp::ok_empty()
        }
        (_, Ok(st)) => AgentResp::err(if stderr_text.is_empty() {
            format!("tar extract failed with status {st}")
        } else {
            format!("tar extract failed: {stderr_text}")
        }),
        (Err(e), _) => AgentResp::err(format!("stream upload error: {e}")),
        (_, Err(e)) => AgentResp::err(format!("tar wait error: {e}")),
    };

    if let Ok(mut out) = serde_json::to_vec(&final_resp) {
        out.push(b'\n');
        let _ = sock_w.write_all(&out).await;
        let _ = sock_w.flush().await;
    }
}

/// Walk a source tree and return destination paths of every entry that will be copied into `dst`
/// (`files`, `dirs`, `all`), excluding `dst` itself so pre-existing sibling files inside `dst`
/// are NEVER modified by `--chown` / `--chmod` / quarantine stripping.
fn collect_copied_dest_paths(
    src_root: &Path,
    dst_root: &Path,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>)> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut all = Vec::new();
    fn walk(
        src_dir: &Path,
        dst_dir: &Path,
        files: &mut Vec<PathBuf>,
        dirs: &mut Vec<PathBuf>,
        all: &mut Vec<PathBuf>,
    ) -> Result<()> {
        for entry in std::fs::read_dir(src_dir)
            .with_context(|| format!("read source dir '{}'", src_dir.display()))?
        {
            let entry = entry?;
            let src_p = entry.path();
            let dst_p = dst_dir.join(entry.file_name());
            let meta = std::fs::symlink_metadata(&src_p)
                .with_context(|| format!("stat '{}'", src_p.display()))?;
            let ft = meta.file_type();
            all.push(dst_p.clone());
            if ft.is_symlink() {
                // Symlinks get chown -h / xattr, never chmod (chmod follows symlinks on macOS).
            } else if ft.is_dir() {
                dirs.push(dst_p.clone());
                walk(&src_p, &dst_p, files, dirs, all)?;
            } else {
                files.push(dst_p);
            }
        }
        Ok(())
    }
    walk(src_root, dst_root, &mut files, &mut dirs, &mut all)?;
    Ok((files, dirs, all))
}

/// If `mode` is an octal numeric mode (e.g. `0644` or `600`) lacking execute bits for any class
/// that has read permission, return a traversable directory mode (`r -> r+x`), mirroring `chmod a+X`.
fn effective_dir_mode(mode: &str) -> String {
    let trimmed = mode.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        if let Ok(val) = u32::from_str_radix(trimmed, 8) {
            let exec_from_read = (val & 0o444) >> 2;
            return format!("{:04o}", val | exec_from_read);
        }
    }
    trimmed.to_string()
}

/// List archive member paths cleanly via `tar -tf` (rejecting absolute or `..` traversal paths).
fn list_archive_dest_paths(
    archive: &Path,
    dst_root: &Path,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>)> {
    let out = Command::new("/usr/bin/tar")
        .arg("-tf")
        .arg(archive)
        .output()
        .with_context(|| format!("list archive '{}'", archive.display()))?;
    if !out.status.success() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut all = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let rel = line.trim().trim_start_matches("./");
        if rel.is_empty() || rel == "." || rel.starts_with('/') {
            continue;
        }
        let p = Path::new(rel);
        if p.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::RootDir
            )
        }) {
            continue;
        }
        let dst_p = dst_root.join(rel.trim_end_matches('/'));
        if dst_p == dst_root {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&dst_p) {
            all.push(dst_p.clone());
            if meta.file_type().is_symlink() {
                // Skip chmod on symlinks
            } else if meta.is_dir() {
                dirs.push(dst_p);
            } else {
                files.push(dst_p);
            }
        }
    }
    Ok((files, dirs, all))
}

/// Copy a file or directory (or unpack a tar/zip archive) from an already-accessible guest path
/// (such as a mounted `virtio-fs` build context or multi-stage root) into `params.dst`, preserving
/// symlinks, permissions, and xattrs, and optionally applying `chown` / `chmod` strictly to the
/// copied entries (never recursively clobbering pre-existing files in `params.dst`).
pub(crate) fn copy_from_path(params: &AgentCopyFromPathParams) -> Result<String> {
    let src = Path::new(&params.src);
    let src_meta = std::fs::symlink_metadata(src)
        .with_context(|| format!("stat copy source '{}'", src.display()))?;

    let dst_raw = params.dst.as_str();
    let dst_ends_with_slash = dst_raw.ends_with('/');
    let dst = Path::new(dst_raw);

    let (target_label, attr_files, attr_dirs, attr_all): (
        PathBuf,
        Vec<PathBuf>,
        Vec<PathBuf>,
        Vec<PathBuf>,
    ) = if params.unpack_archive && src_meta.is_file() {
        std::fs::create_dir_all(dst)
            .with_context(|| format!("create archive unpack dir '{}'", dst.display()))?;
        let out = Command::new("/usr/bin/tar")
            .arg("-C")
            .arg(dst)
            .arg("-xp")
            .arg("--no-same-owner")
            .arg("-f")
            .arg(src)
            .output()
            .with_context(|| format!("spawn tar unpack '{}'", src.display()))?;
        if !out.status.success() {
            bail!(
                "tar unpack '{}' -> '{}' failed: {}",
                src.display(),
                dst.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let (files, dirs, all) = list_archive_dest_paths(src, dst)?;
        (dst.to_path_buf(), files, dirs, all)
    } else if src_meta.is_dir() {
        // Docker COPY directory semantics: copy contents of `src` into `dst` (creating `dst`).
        std::fs::create_dir_all(dst)
            .with_context(|| format!("create dest dir '{}'", dst.display()))?;
        let (files, dirs, all) = collect_copied_dest_paths(src, dst)?;
        if !all.is_empty() {
            let src_dot = src.join(".");
            let out = Command::new("/bin/cp")
                .arg("-pPR")
                .arg(&src_dot)
                .arg(dst)
                .output()
                .with_context(|| {
                    format!("spawn cp -pPR '{}' -> '{}'", src.display(), dst.display())
                })?;
            if !out.status.success() {
                bail!(
                    "cp -pPR '{}' -> '{}' failed: {}",
                    src.display(),
                    dst.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        (dst.to_path_buf(), files, dirs, all)
    } else {
        // Single file or symlink.
        let final_dst = if dst_ends_with_slash || dst.is_dir() {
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
        // Remove existing symlink/file at final_dst so `/bin/cp -pPR` overwrites cleanly.
        if let Ok(m) = std::fs::symlink_metadata(&final_dst) {
            if !m.is_dir() {
                let _ = std::fs::remove_file(&final_dst);
            }
        }
        let out = Command::new("/bin/cp")
            .arg("-pPR")
            .arg(src)
            .arg(&final_dst)
            .output()
            .with_context(|| {
                format!(
                    "spawn cp -pPR '{}' -> '{}'",
                    src.display(),
                    final_dst.display()
                )
            })?;
        if !out.status.success() {
            bail!(
                "cp -pPR '{}' -> '{}' failed: {}",
                src.display(),
                final_dst.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let files = if src_meta.file_type().is_symlink() {
            Vec::new()
        } else {
            vec![final_dst.clone()]
        };
        let all = vec![final_dst.clone()];
        (final_dst, files, Vec::new(), all)
    };

    const BATCH: usize = 200;

    if let Some(ref spec) = params.chown {
        let resolved = resolve_user_spec(spec)?;
        let owner_arg = format!("{}:{}", resolved.uid, resolved.gid);
        for chunk in attr_all.chunks(BATCH) {
            let out = Command::new("/usr/sbin/chown")
                .arg("-h")
                .arg("--")
                .arg(&owner_arg)
                .args(chunk)
                .output()
                .with_context(|| format!("spawn chown -h {owner_arg}"))?;
            if !out.status.success() {
                bail!(
                    "chown -h {owner_arg} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
    }

    if let Some(ref mode) = params.chmod {
        for chunk in attr_files.chunks(BATCH) {
            let out = Command::new("/bin/chmod")
                .arg("--")
                .arg(mode)
                .args(chunk)
                .output()
                .with_context(|| format!("spawn chmod {mode}"))?;
            if !out.status.success() {
                bail!(
                    "chmod {mode} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        let dir_mode = effective_dir_mode(mode);
        for chunk in attr_dirs.chunks(BATCH) {
            let out = Command::new("/bin/chmod")
                .arg("--")
                .arg(&dir_mode)
                .args(chunk)
                .output()
                .with_context(|| format!("spawn chmod {dir_mode} on dirs"))?;
            if !out.status.success() {
                bail!(
                    "chmod {dir_mode} on dirs failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
    }

    if params.strip_quarantine {
        #[cfg(target_os = "macos")]
        {
            for chunk in attr_all.chunks(BATCH) {
                let _ = Command::new("/usr/bin/xattr")
                    .args(["-d", "--", "com.apple.quarantine"])
                    .args(chunk)
                    .status();
            }
        }
    }

    Ok(format!("copied to {}", target_label.display()))
}
