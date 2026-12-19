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
        cmd.arg("-x").arg("--no-same-owner");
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
        (Ok(_), Ok(st)) => AgentResp::err(if stderr_text.is_empty() {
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

/// Copy a file or directory (or unpack a tar/zip archive) from an already-accessible guest path
/// (such as a mounted `virtio-fs` build context or multi-stage root) into `params.dst`, preserving
/// symlinks, permissions, and xattrs, and optionally applying `chown` / `chmod`.
pub(crate) fn copy_from_path(params: &AgentCopyFromPathParams) -> Result<String> {
    let src = Path::new(&params.src);
    let src_meta = std::fs::symlink_metadata(src)
        .with_context(|| format!("stat copy source '{}'", src.display()))?;

    let dst_raw = params.dst.as_str();
    let dst_ends_with_slash = dst_raw.ends_with('/');
    let dst = Path::new(dst_raw);

    let target_for_attrs: PathBuf = if params.unpack_archive && src_meta.is_file() {
        std::fs::create_dir_all(dst)
            .with_context(|| format!("create archive unpack dir '{}'", dst.display()))?;
        let out = Command::new("/usr/bin/tar")
            .arg("-C")
            .arg(dst)
            .arg("-xpf")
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
        dst.to_path_buf()
    } else if src_meta.is_dir() {
        // Docker COPY directory semantics: copy contents of `src` into `dst` (creating `dst`).
        std::fs::create_dir_all(dst)
            .with_context(|| format!("create dest dir '{}'", dst.display()))?;
        let has_entries = std::fs::read_dir(src)
            .with_context(|| format!("read source dir '{}'", src.display()))?
            .next()
            .is_some();
        if has_entries {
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
        dst.to_path_buf()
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
        final_dst
    };

    if let Some(ref spec) = params.chown {
        let resolved = resolve_user_spec(spec)?;
        let owner_arg = format!("{}:{}", resolved.uid, resolved.gid);
        let out = Command::new("/usr/sbin/chown")
            .arg("-Rh")
            .arg(&owner_arg)
            .arg(&target_for_attrs)
            .output()
            .with_context(|| format!("spawn chown -Rh {owner_arg}"))?;
        if !out.status.success() {
            bail!(
                "chown -Rh {owner_arg} '{}' failed: {}",
                target_for_attrs.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    if let Some(ref mode) = params.chmod {
        let mut cmd = Command::new("/bin/chmod");
        if target_for_attrs.is_dir() {
            cmd.arg("-R");
        }
        let out = cmd
            .arg(mode)
            .arg(&target_for_attrs)
            .output()
            .with_context(|| format!("spawn chmod {mode}"))?;
        if !out.status.success() {
            bail!(
                "chmod {mode} '{}' failed: {}",
                target_for_attrs.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    if params.strip_quarantine {
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("/usr/bin/xattr")
                .args(["-dr", "com.apple.quarantine"])
                .arg(&target_for_attrs)
                .status();
        }
    }

    Ok(format!("copied to {}", target_for_attrs.display()))
}
