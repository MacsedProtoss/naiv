//! `nai cp`: Docker-aligned bidirectional file and directory copy between host and running VMs
//! over `nai-agent` (`stat_path`, `cp_upload`, `cp_download`).

use crate::client::NaiClient;
use crate::cmd::exec::resolve_running_vm;
use crate::output::OutputCtx;
use anyhow::{bail, Context, Result};
use clap::Args;
use nai_net::dial_guest_tcp;
use nai_protocol::{AgentPathStat, NAI_AGENT_GUEST_PORT};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[derive(Args, Debug)]
pub struct CpArgs {
    /// Source path (`<HOST_PATH>` or `<VM>:<GUEST_PATH>`).
    pub src: String,
    /// Destination path (`<VM>:<GUEST_PATH>` or `<HOST_PATH>`).
    pub dst: String,
    /// Archive mode (copy all uid/gid and permission metadata).
    #[arg(short = 'a', long)]
    pub archive: bool,
    /// Always follow symbolic links in SRC_PATH.
    #[arg(short = 'L', long)]
    pub follow_link: bool,
    /// Run guest tar under this user (`<name|uid>[:<group|gid>]`).
    #[arg(short = 'u', long)]
    pub user: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CpEndpoint {
    Host(PathBuf),
    Vm { vm_id: String, path: String },
}

/// Parse `<HOST_PATH>` vs `<VM>:<GUEST_PATH>`.
/// Paths beginning with `/`, `./`, `../`, or `~` are always treated as host paths.
pub fn parse_cp_endpoint(raw: &str) -> Result<CpEndpoint> {
    if raw.is_empty() {
        bail!("empty cp path");
    }
    if raw.starts_with('/')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with('~')
        || raw == "."
        || raw == ".."
    {
        return Ok(CpEndpoint::Host(PathBuf::from(raw)));
    }
    if let Some((vm, path)) = raw.split_once(':') {
        if vm.is_empty() || path.is_empty() {
            bail!("invalid VM path '{raw}' (expected <VM>:<GUEST_PATH>)");
        }
        return Ok(CpEndpoint::Vm {
            vm_id: vm.to_string(),
            path: path.to_string(),
        });
    }
    Ok(CpEndpoint::Host(PathBuf::from(raw)))
}

pub async fn handle_cp(client: &NaiClient, args: CpArgs, out: OutputCtx) -> Result<()> {
    let src = parse_cp_endpoint(&args.src)?;
    let dst = parse_cp_endpoint(&args.dst)?;

    match (src, dst) {
        (CpEndpoint::Host(host_src), CpEndpoint::Vm { vm_id, path: guest_dst }) => {
            let rec = resolve_running_vm(client, &vm_id).await?;
            upload_to_vm(
                &rec.dial_sock,
                &host_src,
                &guest_dst,
                args.archive,
                args.follow_link,
                args.user.as_deref(),
            )
            .await?;
            if out.is_json() {
                out.print_json(&json!({
                    "direction": "upload",
                    "vm_id": rec.vm_id,
                    "src": host_src,
                    "dst": guest_dst,
                    "ok": true,
                }))?;
            }
            Ok(())
        }
        (CpEndpoint::Vm { vm_id, path: guest_src }, CpEndpoint::Host(host_dst)) => {
            let rec = resolve_running_vm(client, &vm_id).await?;
            download_from_vm(
                &rec.dial_sock,
                &guest_src,
                &host_dst,
                args.archive,
                args.follow_link,
                args.user.as_deref(),
            )
            .await?;
            if out.is_json() {
                out.print_json(&json!({
                    "direction": "download",
                    "vm_id": rec.vm_id,
                    "src": guest_src,
                    "dst": host_dst,
                    "ok": true,
                }))?;
            }
            Ok(())
        }
        (CpEndpoint::Host(_), CpEndpoint::Host(_)) => {
            bail!("neither source nor destination specifies a VM (use <VM>:<PATH>)")
        }
        (CpEndpoint::Vm { .. }, CpEndpoint::Vm { .. }) => {
            bail!("copying directly between two VMs is not supported; copy via host instead")
        }
    }
}

async fn stat_guest(dial_sock: &Path, path: &str, follow_link: bool) -> Result<AgentPathStat> {
    let stream = dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT)
        .await
        .with_context(|| format!("connect to nai-agent via {}", dial_sock.display()))?;
    let mut br = BufReader::new(stream);
    let mut req = serde_json::to_vec(&json!({
        "op": "stat_path",
        "path": path,
        "follow_link": follow_link,
    }))?;
    req.push(b'\n');
    br.get_mut().write_all(&req).await?;
    br.get_mut().flush().await?;

    let mut line = String::new();
    let n = br.read_line(&mut line).await?;
    if n == 0 {
        bail!("nai-agent closed connection on stat_path");
    }
    let val: Value = serde_json::from_str(line.trim())?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = val
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("stat_path failed");
        bail!("{err}");
    }
    let stat: AgentPathStat = serde_json::from_value(
        val.get("stat")
            .cloned()
            .context("stat_path response missing stat field")?,
    )?;
    Ok(stat)
}

fn escape_bre_pattern(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        if matches!(ch, '\\' | '.' | '^' | '$' | '*' | '[' | ']' | '|') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn escape_sed_replacement(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        if matches!(ch, '\\' | '&' | '|') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn split_guest_parent_and_name(path: &str) -> Result<(String, String)> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(("/".to_string(), ".".to_string()));
    }
    let p = Path::new(trimmed);
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid guest destination path '{path}'"))?
        .to_string();
    let parent = p
        .parent()
        .map(|par| {
            let s = par.to_string_lossy();
            if s.is_empty() {
                ".".to_string()
            } else {
                s.into_owned()
            }
        })
        .unwrap_or_else(|| "/".to_string());
    Ok((parent, name))
}

async fn upload_to_vm(
    dial_sock: &Path,
    host_src: &Path,
    guest_dst: &str,
    archive: bool,
    follow_link: bool,
    user: Option<&str>,
) -> Result<()> {
    let src_raw_str = host_src.to_string_lossy();
    let copy_contents_only = src_raw_str.ends_with("/.") || src_raw_str == ".";
    let effective_src = host_src.to_path_buf();

    let md = if follow_link {
        std::fs::metadata(&effective_src)
    } else {
        std::fs::symlink_metadata(&effective_src)
    }
    .with_context(|| format!("stat host source '{}'", effective_src.display()))?;

    let dst_stat = stat_guest(dial_sock, guest_dst, true).await?;

    // Resolve (guest_extract_dir, tar_cwd, tar_entry, optional_rename_to)
    let (guest_dir, tar_cwd, tar_entry, rename_to): (String, PathBuf, String, Option<String>) =
        if md.is_dir() {
            if dst_stat.exists && !dst_stat.is_dir {
                bail!("cannot copy directory '{}' onto existing guest file '{guest_dst}'", host_src.display());
            }
            if dst_stat.exists && dst_stat.is_dir {
                if copy_contents_only {
                    (
                        guest_dst.to_string(),
                        effective_src.clone(),
                        ".".to_string(),
                        None,
                    )
                } else {
                    let abs = std::fs::canonicalize(&effective_src)?;
                    let name = abs
                        .file_name()
                        .and_then(|s| s.to_str())
                        .context("host source directory has no basename")?
                        .to_string();
                    let parent = abs.parent().unwrap_or_else(|| Path::new("/")).to_path_buf();
                    (guest_dst.to_string(), parent, name, None)
                }
            } else {
                // Guest destination does not exist -> copy into guest parent renamed to guest basename
                let (guest_parent, guest_name) = split_guest_parent_and_name(guest_dst)?;
                let parent_stat = stat_guest(dial_sock, &guest_parent, true).await?;
                if !parent_stat.exists || !parent_stat.is_dir {
                    bail!("guest destination parent directory '{guest_parent}' does not exist");
                }
                let abs = std::fs::canonicalize(&effective_src)?;
                let src_name = abs
                    .file_name()
                    .and_then(|s| s.to_str())
                    .context("host source directory has no basename")?
                    .to_string();
                let parent = abs.parent().unwrap_or_else(|| Path::new("/")).to_path_buf();
                let rename = if src_name == guest_name {
                    None
                } else {
                    Some(guest_name)
                };
                (guest_parent, parent, src_name, rename)
            }
        } else {
            // Host source is a file or symlink
            let parent = effective_src
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let src_name = effective_src
                .file_name()
                .and_then(|s| s.to_str())
                .context("host source file has no filename")?
                .to_string();
            if dst_stat.exists && dst_stat.is_dir {
                (guest_dst.to_string(), parent, src_name, None)
            } else {
                let (guest_parent, guest_name) = split_guest_parent_and_name(guest_dst)?;
                let parent_stat = stat_guest(dial_sock, &guest_parent, true).await?;
                if !parent_stat.exists || !parent_stat.is_dir {
                    bail!("guest destination parent directory '{guest_parent}' does not exist");
                }
                let rename = if src_name == guest_name {
                    None
                } else {
                    Some(guest_name)
                };
                (guest_parent, parent, src_name, rename)
            }
        };

    // Connect to nai-agent cp_upload
    let stream = dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT)
        .await
        .with_context(|| format!("connect to nai-agent via {}", dial_sock.display()))?;
    let mut br = BufReader::new(stream);
    let mut req = serde_json::to_vec(&json!({
        "op": "cp_upload",
        "dest_dir": guest_dir,
        "archive": archive,
        "user": user,
    }))?;
    req.push(b'\n');
    br.get_mut().write_all(&req).await?;
    br.get_mut().flush().await?;

    let mut ready_line = String::new();
    if br.read_line(&mut ready_line).await? == 0 {
        bail!("nai-agent closed connection before accepting cp_upload");
    }
    let ready: Value = serde_json::from_str(ready_line.trim())?;
    if !ready.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = ready
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_upload rejected");
        bail!("{err}");
    }

    // Spawn host tar -cf -
    let mut tar_cmd = tokio::process::Command::new("/usr/bin/tar");
    tar_cmd.arg("-C").arg(&tar_cwd);
    if follow_link {
        tar_cmd.arg("-h");
    }
    if let Some(ref new_name) = rename_to {
        let rule = format!(
            "|^{}|{}|",
            escape_bre_pattern(&tar_entry),
            escape_sed_replacement(new_name)
        );
        tar_cmd.arg("-s").arg(rule);
    }
    tar_cmd
        .arg("-cf")
        .arg("-")
        .arg("--")
        .arg(&tar_entry)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut tar_child = tar_cmd.spawn().context("spawn local /usr/bin/tar")?;
    let mut tar_out = tar_child.stdout.take().expect("piped tar stdout");
    let mut tar_err = tar_child.stderr.take().expect("piped tar stderr");

    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = tar_err.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    let mut sock = br.into_inner();
    tokio::io::copy(&mut tar_out, &mut sock).await?;
    sock.shutdown().await?;

    let tar_status = tar_child.wait().await?;
    let tar_stderr = err_task.await.unwrap_or_default();
    if !tar_status.success() {
        bail!("local tar pack failed: {tar_stderr}");
    }

    // Read final JSON status from nai-agent
    let mut final_br = BufReader::new(sock);
    let mut done_line = String::new();
    if final_br.read_line(&mut done_line).await? == 0 {
        bail!("nai-agent closed connection without confirming cp_upload completion");
    }
    let done: Value = serde_json::from_str(done_line.trim())?;
    if !done.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = done
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("guest cp_upload extract failed");
        bail!("{err}");
    }
    Ok(())
}

async fn download_from_vm(
    dial_sock: &Path,
    guest_src: &str,
    host_dst: &Path,
    archive: bool,
    follow_link: bool,
    user: Option<&str>,
) -> Result<()> {
    let copy_contents_only = guest_src.ends_with("/.");
    let effective_guest_src = if copy_contents_only {
        guest_src.trim_end_matches("/.")
    } else {
        guest_src
    };
    let effective_guest_src = if effective_guest_src.is_empty() {
        "/"
    } else {
        effective_guest_src
    };

    // Request download stream from nai-agent
    let stream = dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT)
        .await
        .with_context(|| format!("connect to nai-agent via {}", dial_sock.display()))?;
    let mut br = BufReader::new(stream);
    let mut req = serde_json::to_vec(&json!({
        "op": "cp_download",
        "path": effective_guest_src,
        "follow_link": follow_link,
        "user": user,
    }))?;
    req.push(b'\n');
    br.get_mut().write_all(&req).await?;
    br.get_mut().flush().await?;

    let mut hdr_line = String::new();
    if br.read_line(&mut hdr_line).await? == 0 {
        bail!("nai-agent closed connection on cp_download");
    }
    let hdr: Value = serde_json::from_str(hdr_line.trim())?;
    if !hdr.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = hdr
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_download failed");
        bail!("{err}");
    }
    let src_stat: AgentPathStat = serde_json::from_value(
        hdr.get("stat")
            .cloned()
            .context("cp_download response missing stat")?,
    )?;

    let host_dst_exists = host_dst.exists();
    let host_dst_is_dir = host_dst.is_dir();

    enum ExtractPlan {
        Direct { dir: PathBuf, strip_one: bool },
        RenameFile { staging_parent: PathBuf, expected_name: String, final_path: PathBuf },
    }

    let plan = if src_stat.is_dir {
        if host_dst_exists && !host_dst_is_dir {
            bail!(
                "cannot copy guest directory '{guest_src}' onto existing host file '{}'",
                host_dst.display()
            );
        }
        if host_dst_exists && host_dst_is_dir {
            ExtractPlan::Direct {
                dir: host_dst.to_path_buf(),
                strip_one: copy_contents_only,
            }
        } else {
            let parent = host_dst
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if !parent.is_dir() {
                bail!(
                    "host destination parent directory '{}' does not exist",
                    parent.display()
                );
            }
            std::fs::create_dir_all(host_dst)?;
            ExtractPlan::Direct {
                dir: host_dst.to_path_buf(),
                strip_one: true,
            }
        }
    } else if host_dst_exists && host_dst_is_dir {
        ExtractPlan::Direct {
            dir: host_dst.to_path_buf(),
            strip_one: false,
        }
    } else {
        let parent = host_dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        if !parent.is_dir() {
            bail!(
                "host destination parent directory '{}' does not exist",
                parent.display()
            );
        }
        let expected_name = src_stat
            .basename
            .clone()
            .or_else(|| {
                Path::new(effective_guest_src)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
            })
            .context("guest source file has no basename")?;
        ExtractPlan::RenameFile {
            staging_parent: parent,
            expected_name,
            final_path: host_dst.to_path_buf(),
        }
    };

    let buffered = br.buffer().to_vec();
    let sock = br.into_inner();
    let mut tar_stream = std::io::Cursor::new(buffered).chain(sock);

    match plan {
        ExtractPlan::Direct { dir, strip_one } => {
            extract_tar_stream(&mut tar_stream, &dir, archive, strip_one).await
        }
        ExtractPlan::RenameFile {
            staging_parent,
            expected_name,
            final_path,
        } => {
            let tmp = tempfile::Builder::new()
                .prefix(".nai-cp-")
                .tempdir_in(&staging_parent)
                .context("create staging dir for rename")?;
            extract_tar_stream(&mut tar_stream, tmp.path(), archive, false).await?;
            let extracted = tmp.path().join(&expected_name);
            if !extracted.exists() && extracted.symlink_metadata().is_err() {
                bail!(
                    "expected extracted file '{}' not found in guest archive",
                    expected_name
                );
            }
            std::fs::rename(&extracted, &final_path).with_context(|| {
                format!(
                    "move '{}' -> '{}'",
                    extracted.display(),
                    final_path.display()
                )
            })?;
            Ok(())
        }
    }
}

async fn extract_tar_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    dest_dir: &Path,
    archive: bool,
    strip_one: bool,
) -> Result<()> {
    let mut cmd = tokio::process::Command::new("/usr/bin/tar");
    cmd.arg("-C").arg(dest_dir);
    if archive {
        cmd.arg("-xp");
    } else {
        cmd.arg("-x").arg("--no-same-owner");
    }
    if strip_one {
        cmd.arg("--strip-components=1");
    }
    cmd.arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("spawn local /usr/bin/tar extract")?;
    let mut tar_in = child.stdin.take().expect("piped tar stdin");
    let mut tar_err = child.stderr.take().expect("piped tar stderr");
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = tar_err.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    tokio::io::copy(reader, &mut tar_in).await?;
    drop(tar_in);
    let status = child.wait().await?;
    let stderr_text = err_task.await.unwrap_or_default();
    if !status.success() {
        bail!("local tar extract failed: {stderr_text}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cp_endpoint_distinguishes_host_and_vm_paths() {
        assert_eq!(
            parse_cp_endpoint("vm-1:/tmp/a.txt").unwrap(),
            CpEndpoint::Vm {
                vm_id: "vm-1".to_string(),
                path: "/tmp/a.txt".to_string()
            }
        );
        assert_eq!(
            parse_cp_endpoint("/tmp/local:file.txt").unwrap(),
            CpEndpoint::Host(PathBuf::from("/tmp/local:file.txt"))
        );
        assert_eq!(
            parse_cp_endpoint("./rel/path").unwrap(),
            CpEndpoint::Host(PathBuf::from("./rel/path"))
        );
        assert_eq!(
            parse_cp_endpoint("plain.txt").unwrap(),
            CpEndpoint::Host(PathBuf::from("plain.txt"))
        );
        assert!(parse_cp_endpoint("vm-1:").is_err());
        assert!(parse_cp_endpoint(":/tmp/a").is_err());
    }
}
