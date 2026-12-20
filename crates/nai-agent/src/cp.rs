//! Bidirectional streaming file/directory transfer (`stat_path`, `cp_download`, `cp_upload`)
//! for `nai-agent`, backed by streaming `/usr/bin/tar`.

use crate::exec::resolve_user_spec;
use crate::{send_json_line, AgentResp};
use anyhow::{bail, Context, Result};
use nai_protocol::{AgentCopyFromPathParams, AgentPathStat};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Inspect a path inside the guest without failing when it does not exist.
pub(crate) fn stat_guest_path(path: &str, follow_link: bool) -> AgentPathStat {
    let p = Path::new(path);
    let meta = if follow_link {
        std::fs::metadata(p)
    } else {
        std::fs::symlink_metadata(p)
    };
    let basename = p
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string);
    match meta {
        Ok(md) => AgentPathStat {
            exists: true,
            is_dir: md.is_dir(),
            is_file: md.is_file(),
            is_symlink: md.file_type().is_symlink(),
            size: md.len(),
            mode: md.mode(),
            basename,
        },
        Err(_) => AgentPathStat {
            exists: false,
            is_dir: false,
            is_file: false,
            is_symlink: false,
            size: 0,
            mode: 0,
            basename,
        },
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
        let _ = tokio::io::copy(&mut stdout, &mut client).await;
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

    let mut input = std::io::Cursor::new(initial_buf).chain(sock_r);
    let copy_res = tokio::io::copy(&mut input, &mut tar_in).await;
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
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
        {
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
                .with_context(|| format!("spawn cp -pPR '{}' -> '{}'", src.display(), dst.display()))?;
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
            .with_context(|| format!("spawn cp -pPR '{}' -> '{}'", src.display(), final_dst.display()))?;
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
