//! `nai cp`: Docker-aligned bidirectional file and directory copy between host and running VMs
//! via streaming HTTP/1.1 tar over `~/.nai/nai.sock` (`GET/PUT /v1/vms/{id}/cp`, `GET /cp/stat`).

use crate::client::{percent_encode, HttpBodyReader, NaiClient};
use crate::cmd::exec::resolve_running_vm;
use crate::output::OutputCtx;
use anyhow::{bail, Context, Result};
use clap::Args;
use nai_protocol::AgentPathStat;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncReadExt;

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
                client,
                &rec.vm_id,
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
                client,
                &rec.vm_id,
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

async fn stat_guest(
    client: &NaiClient,
    vm_id: &str,
    path: &str,
    follow_link: bool,
) -> Result<AgentPathStat> {
    let url = format!(
        "/v1/vms/{}/cp/stat?path={}&follow_link={}",
        percent_encode(vm_id),
        percent_encode(path),
        follow_link
    );
    let val = client.get_json(&url).await?;
    let stat_val = val.get("stat").cloned().unwrap_or(val);
    let stat: AgentPathStat =
        serde_json::from_value(stat_val).context("parse guest stat_path response")?;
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
    client: &NaiClient,
    vm_id: &str,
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

    let dst_stat = stat_guest(client, vm_id, guest_dst, true).await?;

    // Single-file zero-tar fast path: when source is a regular file (or dereferenced symlink with -L)
    // and guest `nai-agent` advertises `raw_file_cp`, stream raw bytes directly with `Content-Length`
    // (skipping 2nd stat RPC, double `/usr/bin/tar`, pipes, and HTTP chunked framing).
    if md.is_file() && dst_stat.raw_file_cp {
        use std::os::unix::fs::PermissionsExt as _;

        let src_name = effective_src
            .file_name()
            .and_then(|s| s.to_str())
            .context("host source file has no filename")?;
        let guest_file_path = if dst_stat.exists && dst_stat.is_dir {
            format!("{}/{}", guest_dst.trim_end_matches('/'), src_name)
        } else {
            let parent_ok = match (dst_stat.parent_exists, dst_stat.parent_is_dir) {
                (Some(ex), Some(is_d)) => ex && is_d,
                _ => {
                    let (guest_parent, _) = split_guest_parent_and_name(guest_dst)?;
                    let ps = stat_guest(client, vm_id, &guest_parent, true).await?;
                    ps.exists && ps.is_dir
                }
            };
            if !parent_ok {
                let (guest_parent, _) = split_guest_parent_and_name(guest_dst)?;
                bail!("guest destination parent directory '{guest_parent}' does not exist");
            }
            guest_dst.to_string()
        };

        let mode = md.permissions().mode() & 0o7777;
        let file_size = md.len();
        let file = std::fs::File::open(&effective_src)
            .with_context(|| format!("open host source '{}'", effective_src.display()))?;
        let mut put_url = format!(
            "/v1/vms/{}/cp?path={}&archive={}&size={}&mode={}",
            percent_encode(vm_id),
            percent_encode(&guest_file_path),
            archive,
            file_size,
            mode
        );
        if let Some(u) = user {
            put_url.push_str("&user=");
            put_url.push_str(&percent_encode(u));
        }
        client
            .upload_file_fast(&put_url, file, file_size)
            .await?;
        return Ok(());
    }

    // Resolve (guest_extract_dir, tar_cwd, tar_entry, optional_rename_to)
    let (guest_dir, tar_cwd, tar_entry, rename_to): (String, PathBuf, String, Option<String>) =
        if md.is_dir() {
            if dst_stat.exists && !dst_stat.is_dir {
                bail!(
                    "cannot copy directory '{}' onto existing guest file '{guest_dst}'",
                    host_src.display()
                );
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
                let parent_ok = match (dst_stat.parent_exists, dst_stat.parent_is_dir) {
                    (Some(ex), Some(is_d)) => ex && is_d,
                    _ => {
                        let parent_stat = stat_guest(client, vm_id, &guest_parent, true).await?;
                        parent_stat.exists && parent_stat.is_dir
                    }
                };
                if !parent_ok {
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
                let parent_ok = match (dst_stat.parent_exists, dst_stat.parent_is_dir) {
                    (Some(ex), Some(is_d)) => ex && is_d,
                    _ => {
                        let parent_stat = stat_guest(client, vm_id, &guest_parent, true).await?;
                        parent_stat.exists && parent_stat.is_dir
                    }
                };
                if !parent_ok {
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

    // Spawn host tar -cf - and stream directly into `PUT /v1/vms/{id}/cp`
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
    let tar_out = tar_child.stdout.take().expect("piped tar stdout");
    let mut tar_err = tar_child.stderr.take().expect("piped tar stderr");

    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = tar_err.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    let mut put_url = format!(
        "/v1/vms/{}/cp?path={}&archive={}",
        percent_encode(vm_id),
        percent_encode(&guest_dir),
        archive
    );
    if let Some(u) = user {
        put_url.push_str("&user=");
        put_url.push_str(&percent_encode(u));
    }

    let upload_res = client
        .upload_stream(&put_url, "application/x-tar", tar_out)
        .await;

    let tar_status = tar_child.wait().await?;
    let tar_stderr = err_task.await.unwrap_or_default();
    if !tar_status.success() {
        bail!("local tar pack failed: {tar_stderr}");
    }
    upload_res?;
    Ok(())
}

async fn download_from_vm(
    client: &NaiClient,
    vm_id: &str,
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

    let mut get_url = format!(
        "/v1/vms/{}/cp?path={}&follow_link={}&raw=true",
        percent_encode(vm_id),
        percent_encode(effective_guest_src),
        follow_link
    );
    if let Some(u) = user {
        get_url.push_str("&user=");
        get_url.push_str(&percent_encode(u));
    }

    let (headers, body_reader) = client.open_download_stream(&get_url).await?;
    let is_raw_file = headers
        .get("content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/octet-stream"));
    let src_stat: AgentPathStat = match headers.get("x-nai-path-stat") {
        Some(raw) => serde_json::from_str(raw).context("parse X-Nai-Path-Stat header")?,
        None => stat_guest(client, vm_id, effective_guest_src, follow_link).await?,
    };

    let host_dst_exists = host_dst.exists();
    let host_dst_is_dir = host_dst.is_dir();

    // Fast path: server returned raw regular-file stream (`application/octet-stream` + `Content-Length`)
    // -> write straight to host disk via pipelined 256 KiB writer without spawning `/usr/bin/tar`!
    if is_raw_file {
        let final_path = if host_dst_exists && host_dst_is_dir {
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
            host_dst.join(expected_name)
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
            host_dst.to_path_buf()
        };
        let mode = (src_stat.mode != 0).then_some(src_stat.mode & 0o7777);
        body_reader.copy_to_file_pipelined(&final_path, mode).await?;
        return Ok(());
    }

    enum ExtractPlan {
        Direct { dir: PathBuf, strip_one: bool },
        RenameFile {
            staging_parent: PathBuf,
            expected_name: String,
            final_path: PathBuf,
        },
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

    match plan {
        ExtractPlan::Direct { dir, strip_one } => {
            extract_tar_stream(body_reader, &dir, archive, strip_one).await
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
            extract_tar_stream(body_reader, tmp.path(), archive, false).await?;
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

async fn extract_tar_stream(
    body_reader: HttpBodyReader,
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

    let copy_res = body_reader.copy_to(&mut tar_in).await;
    drop(tar_in);
    let status = child.wait().await?;
    let stderr_text = err_task.await.unwrap_or_default();
    match copy_res {
        Ok(_) => {}
        Err(ref e) if status.success() && is_broken_pipe(e) => {}
        Err(e) => return Err(e),
    }
    if !status.success() {
        bail!("local tar extract failed: {stderr_text}");
    }
    Ok(())
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::BrokenPipe)
    })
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
