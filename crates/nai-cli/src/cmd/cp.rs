//! `naiv cp`: Docker-aligned bidirectional file and directory copy between host and running VMs
//! via streaming HTTP/1.1 tar over `~/.nai/nai.sock` (`GET/PUT /v1/vms/{id}/cp`, `GET /cp/stat`).

use crate::client::{percent_encode, HttpBodyReader, NaiClient};
use crate::cmd::exec::resolve_running_vm;
use crate::output::OutputCtx;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use clap::Args;
use nai_protocol::AgentPathStat;
use serde_json::json;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use tokio::sync::mpsc;
use tokio_util::io::StreamReader;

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
    let animate = crate::progress::progress_enabled(&out);

    match (src, dst) {
        (
            CpEndpoint::Host(host_src),
            CpEndpoint::Vm {
                vm_id,
                path: guest_dst,
            },
        ) => {
            let rec = resolve_running_vm(client, &vm_id).await?;
            upload_to_vm(
                client,
                &rec.vm_id,
                &host_src,
                &guest_dst,
                args.archive,
                args.follow_link,
                args.user.as_deref(),
                animate,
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
        (
            CpEndpoint::Vm {
                vm_id,
                path: guest_src,
            },
            CpEndpoint::Host(host_dst),
        ) => {
            let rec = resolve_running_vm(client, &vm_id).await?;
            download_from_vm(
                client,
                &rec.vm_id,
                &guest_src,
                &host_dst,
                args.archive,
                args.follow_link,
                args.user.as_deref(),
                animate,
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

#[allow(clippy::too_many_arguments)]
async fn upload_to_vm(
    client: &NaiClient,
    vm_id: &str,
    host_src: &Path,
    guest_dst: &str,
    archive: bool,
    follow_link: bool,
    user: Option<&str>,
    animate: bool,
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
        let bar = std::sync::Arc::new(crate::progress::TransferBar::new(
            animate,
            "Uploading",
            Some(file_size),
        ));
        client
            .upload_file_fast_with_progress(&put_url, file, file_size, Some(bar.sink()))
            .await?;
        bar.finish_and_clear();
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

    // Pack tar archive in pure Rust (`tar` crate — identical on macOS and Linux, zero BSD/GNU flag
    // divergence) on a blocking worker and stream directly into `PUT /v1/vms/{id}/cp`.
    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    let pack_cwd = tar_cwd.clone();
    let pack_entry = tar_entry.clone();
    let pack_rename = rename_to.clone();
    let pack_task = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut writer = ChannelWriter::new(tx);
        pack_tar_entry_to_writer(
            &pack_cwd,
            &pack_entry,
            pack_rename.as_deref(),
            follow_link,
            &mut writer,
        )?;
        writer.finish_flush()?;
        Ok(())
    });

    let stream = Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }));
    let tar_reader = StreamReader::new(stream);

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

    let archive_bar = crate::progress::TransferBar::new(animate, "Uploading", None);
    archive_bar.set_message("sending archive");
    let upload_res = client
        .upload_stream(&put_url, "application/x-tar", tar_reader)
        .await;

    let pack_res = pack_task.await.context("join local tar packer task")?;
    let is_pack_broken_pipe = pack_res.as_ref().err().is_some_and(|e| {
        e.chain().any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::BrokenPipe)
        })
    });
    archive_bar.finish_and_clear();
    match (upload_res, pack_res) {
        // When the server closed early with an HTTP error (401/404/500), surface that server
        // error rather than the downstream BrokenPipe from the local tar packer.
        (Err(upload_err), Err(_)) if is_pack_broken_pipe => Err(upload_err),
        (_, Err(pack_err)) => Err(pack_err.context("local tar pack failed")),
        (Err(upload_err), Ok(())) => Err(upload_err),
        (Ok(_), Ok(())) => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_from_vm(
    client: &NaiClient,
    vm_id: &str,
    guest_src: &str,
    host_dst: &Path,
    archive: bool,
    follow_link: bool,
    user: Option<&str>,
    animate: bool,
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
    let is_raw_file = headers.get("content-type").is_some_and(|ct| {
        ct.to_ascii_lowercase()
            .starts_with("application/octet-stream")
    });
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
        let total = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let bar = std::sync::Arc::new(crate::progress::TransferBar::new(
            animate,
            "Downloading",
            total,
        ));
        body_reader
            .copy_to_file_pipelined_with_progress(&final_path, mode, Some(bar.sink()))
            .await?;
        bar.finish_and_clear();
        return Ok(());
    }

    enum ExtractPlan {
        Direct {
            dir: PathBuf,
            strip_one: bool,
        },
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

    let archive_bar = crate::progress::TransferBar::new(animate, "Downloading", None);
    archive_bar.set_message("receiving archive");
    let extract_res = match plan {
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
    };
    archive_bar.finish_and_clear();
    extract_res
}

const TAR_STREAM_CHUNK_BYTES: usize = 64 * 1024;

struct ChannelWriter {
    tx: mpsc::Sender<std::io::Result<Bytes>>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<std::io::Result<Bytes>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(TAR_STREAM_CHUNK_BYTES),
        }
    }

    fn flush_buf(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::replace(
            &mut self.buf,
            Vec::with_capacity(TAR_STREAM_CHUNK_BYTES),
        ));
        self.tx.blocking_send(Ok(chunk)).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "upload stream closed")
        })
    }

    fn finish_flush(&mut self) -> std::io::Result<()> {
        self.flush_buf()
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= TAR_STREAM_CHUNK_BYTES {
            self.flush_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_buf()
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            rx,
            cur: Bytes::new(),
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.cur.is_empty() {
            match self.rx.blocking_recv() {
                Some(chunk) => self.cur = chunk,
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len());
        out[..n].copy_from_slice(&self.cur[..n]);
        self.cur = self.cur.slice(n..);
        Ok(n)
    }
}

fn pack_tar_entry_to_writer<W: Write>(
    tar_cwd: &Path,
    tar_entry: &str,
    rename_to: Option<&str>,
    follow_link: bool,
    writer: W,
) -> Result<()> {
    let mut builder = tar::Builder::new(writer);
    builder.follow_symlinks(follow_link);

    if tar_entry == "." {
        builder
            .append_dir_all(".", tar_cwd)
            .with_context(|| format!("pack directory contents '{}'", tar_cwd.display()))?;
    } else {
        let src_path = tar_cwd.join(tar_entry);
        let archive_name = rename_to.unwrap_or(tar_entry);
        let md = if follow_link {
            std::fs::metadata(&src_path)
        } else {
            std::fs::symlink_metadata(&src_path)
        }
        .with_context(|| format!("stat tar source '{}'", src_path.display()))?;

        if md.is_dir() {
            builder
                .append_dir_all(archive_name, &src_path)
                .with_context(|| {
                    format!(
                        "pack directory '{}' as '{archive_name}'",
                        src_path.display()
                    )
                })?;
        } else {
            builder
                .append_path_with_name(&src_path, archive_name)
                .with_context(|| {
                    format!("pack entry '{}' as '{archive_name}'", src_path.display())
                })?;
        }
    }

    builder.finish().context("finalize tar stream")?;
    Ok(())
}

/// Normalize a tar member path into a safe relative path under `dest_dir`, rejecting absolute paths
/// and `..` traversal segments, and optionally stripping the leading path component (`strip_one`).
fn sanitize_tar_rel_path(raw: &Path, strip_one: bool) -> Result<Option<PathBuf>> {
    let mut parts = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg.to_os_string()),
            Component::ParentDir => {
                bail!(
                    "refusing to extract tar entry with parent traversal ('..'): {}",
                    raw.display()
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "refusing to extract tar entry with absolute path: {}",
                    raw.display()
                );
            }
        }
    }
    if strip_one {
        if parts.len() <= 1 {
            return Ok(None);
        }
        parts.remove(0);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let mut rel = PathBuf::new();
    for seg in parts {
        rel.push(seg);
    }
    Ok(Some(rel))
}

/// Verify that no existing ancestor component between `dest_dir` and `rel_path`'s leaf is a
/// symbolic link, preventing tar archives from planting a symlink directory (`sub -> /etc`) and
/// subsequently writing files through it outside `dest_dir`.
fn ensure_no_symlink_ancestors(dest_dir: &Path, rel_path: &Path) -> Result<()> {
    let mut cur = dest_dir.to_path_buf();
    let mut comps = rel_path.components().peekable();
    while let Some(comp) = comps.next() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        if comps.peek().is_none() {
            break;
        }
        cur.push(seg);
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                bail!(
                    "refusing to extract tar entry '{}' through symlinked parent '{}'",
                    rel_path.display(),
                    cur.display()
                );
            }
        }
    }
    Ok(())
}

fn extract_tar_reader<R: Read>(
    reader: R,
    dest_dir: &Path,
    archive: bool,
    strip_one: bool,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::create_dir_all(dest_dir)
        .with_context(|| format!("create extract dir '{}'", dest_dir.display()))?;

    let mut arch = tar::Archive::new(reader);
    arch.set_preserve_permissions(archive);
    arch.set_preserve_ownerships(archive);
    arch.set_preserve_mtime(true);
    arch.set_unpack_xattrs(archive);
    arch.set_overwrite(true);

    // Defer strict directory permissions (e.g. read-only 0o555 dirs) until after all child files
    // inside them have been unpacked.
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    for entry_res in arch.entries().context("read tar entries")? {
        let mut entry = entry_res.context("read tar entry header")?;
        let entry_path = entry.path().context("read tar entry path")?.into_owned();
        let Some(rel_path) = sanitize_tar_rel_path(&entry_path, strip_one)? else {
            continue;
        };
        ensure_no_symlink_ancestors(dest_dir, &rel_path)?;
        let out_path = dest_dir.join(&rel_path);
        let entry_type = entry.header().entry_type();

        if entry_type.is_dir() {
            if let Ok(md) = std::fs::symlink_metadata(&out_path) {
                if md.file_type().is_symlink() {
                    bail!(
                        "refusing to extract directory '{}' over existing symlink '{}'",
                        rel_path.display(),
                        out_path.display()
                    );
                }
            }
            std::fs::create_dir_all(&out_path)
                .with_context(|| format!("create directory '{}'", out_path.display()))?;
            if let Ok(mode) = entry.header().mode() {
                deferred_dir_modes.push((out_path, mode & 0o7777));
            }
            continue;
        }

        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir '{}'", parent.display()))?;
        }

        if entry_type.is_hard_link() {
            if let Some(link_raw) = entry.link_name().context("read tar hardlink target")? {
                if let Some(link_rel) = sanitize_tar_rel_path(&link_raw, strip_one)? {
                    ensure_no_symlink_ancestors(dest_dir, &link_rel)?;
                    let link_target = dest_dir.join(link_rel);
                    let _ = std::fs::remove_file(&out_path);
                    std::fs::hard_link(&link_target, &out_path).with_context(|| {
                        format!(
                            "hardlink '{}' -> '{}'",
                            out_path.display(),
                            link_target.display()
                        )
                    })?;
                    continue;
                }
            }
        }

        entry
            .unpack(&out_path)
            .with_context(|| format!("unpack tar entry '{}'", out_path.display()))?;
    }

    for (dir, mode) in deferred_dir_modes.into_iter().rev() {
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    }
    Ok(())
}

async fn extract_tar_stream(
    mut body_reader: HttpBodyReader,
    dest_dir: &Path,
    archive: bool,
    strip_one: bool,
) -> Result<()> {
    let (tx, rx) = mpsc::channel::<Bytes>(8);
    let dst = dest_dir.to_path_buf();
    let extract_task = tokio::task::spawn_blocking(move || -> Result<()> {
        let reader = ChannelReader::new(rx);
        extract_tar_reader(reader, &dst, archive, strip_one)
    });

    let mut read_err: Option<anyhow::Error> = None;
    loop {
        match body_reader.next_chunk().await {
            Ok(Some(chunk)) => {
                if tx.send(chunk).await.is_err() {
                    // Extractor finished early (e.g. consumed tar EOF blocks) or failed.
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    drop(tx);

    let extract_res = extract_task.await.context("join local tar extract task")?;
    if let Some(err) = read_err {
        return Err(err);
    }
    extract_res.context("local tar extract failed")?;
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

    #[test]
    fn pure_rust_tar_pack_and_extract_handles_rename_dirs_symlinks_and_strip_one() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let src = tempfile::tempdir().unwrap();
        let proj = src.path().join("orig_dir");
        let sub = proj.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let bin_file = sub.join("run.sh");
        std::fs::write(&bin_file, b"#!/bin/sh\necho hi\n").unwrap();
        std::fs::set_permissions(&bin_file, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink("sub/run.sh", proj.join("link.sh")).unwrap();

        // 1. Directory pack with rename (`orig_dir` -> `renamed_dir`) + preserve symlink
        let mut tar_bytes = Vec::new();
        pack_tar_entry_to_writer(
            src.path(),
            "orig_dir",
            Some("renamed_dir"),
            false,
            &mut tar_bytes,
        )
        .unwrap();

        let out1 = tempfile::tempdir().unwrap();
        extract_tar_reader(std::io::Cursor::new(&tar_bytes), out1.path(), true, false).unwrap();
        let extracted_script = out1.path().join("renamed_dir/sub/run.sh");
        assert_eq!(
            std::fs::read(&extracted_script).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
        let mode = std::fs::metadata(&extracted_script)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        let link_meta = std::fs::symlink_metadata(out1.path().join("renamed_dir/link.sh")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(out1.path().join("renamed_dir/link.sh")).unwrap(),
            PathBuf::from("sub/run.sh")
        );

        // 2. Extract same archive with `strip_one = true`
        let out2 = tempfile::tempdir().unwrap();
        extract_tar_reader(std::io::Cursor::new(&tar_bytes), out2.path(), false, true).unwrap();
        assert_eq!(
            std::fs::read(out2.path().join("sub/run.sh")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );

        // 3. Copy contents only (`tar_entry == "."`) with `follow_link = true`
        let mut dot_bytes = Vec::new();
        pack_tar_entry_to_writer(&proj, ".", None, true, &mut dot_bytes).unwrap();
        let out3 = tempfile::tempdir().unwrap();
        extract_tar_reader(std::io::Cursor::new(&dot_bytes), out3.path(), false, false).unwrap();
        assert_eq!(
            std::fs::read(out3.path().join("sub/run.sh")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
        // Followed symlink becomes a regular file
        assert!(std::fs::symlink_metadata(out3.path().join("link.sh"))
            .unwrap()
            .file_type()
            .is_file());

        // 4. Single file with rename
        let mut file_bytes = Vec::new();
        pack_tar_entry_to_writer(&sub, "run.sh", Some("renamed.sh"), false, &mut file_bytes)
            .unwrap();
        let out4 = tempfile::tempdir().unwrap();
        extract_tar_reader(std::io::Cursor::new(&file_bytes), out4.path(), false, false).unwrap();
        assert_eq!(
            std::fs::read(out4.path().join("renamed.sh")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
    }

    #[test]
    fn sanitize_tar_rel_path_blocks_traversal_and_absolute_paths() {
        assert!(sanitize_tar_rel_path(Path::new("../escape.txt"), false).is_err());
        assert!(sanitize_tar_rel_path(Path::new("a/../../escape.txt"), true).is_err());
        assert!(sanitize_tar_rel_path(Path::new("/etc/passwd"), false).is_err());
        assert_eq!(
            sanitize_tar_rel_path(Path::new("./top/nested/file.txt"), true).unwrap(),
            Some(PathBuf::from("nested/file.txt"))
        );
        assert_eq!(sanitize_tar_rel_path(Path::new("top"), true).unwrap(), None);
    }

    #[test]
    fn extract_tar_reader_blocks_symlink_ancestor_escape() {
        let outside = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();

        // Craft a tar containing a symlink directory pointing outside `dest`, followed by a file
        // nested under that symlink directory.
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            builder
                .append_link(&mut link_hdr, "escape", outside.path())
                .unwrap();

            let payload = b"should-never-escape";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o644);
            builder
                .append_data(&mut file_hdr, "escape/pwn.txt", &payload[..])
                .unwrap();
            builder.finish().unwrap();
        }

        let err = extract_tar_reader(std::io::Cursor::new(&tar_bytes), dest.path(), false, false)
            .unwrap_err();
        assert!(
            err.to_string().contains("symlinked parent"),
            "unexpected error: {err:#}"
        );
        assert!(
            !outside.path().join("pwn.txt").exists(),
            "tar extraction escaped through symlinked parent!"
        );
    }
}
