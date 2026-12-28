//! Stage 1 `Stage1VmExecutor` + `AgentV2Client` + `VmmControlClient`:
//! drives real `nai-vmm` + `nai-agent` v2 instances for macOS APFS MicroVM image builds.

use crate::cache::BlobStore;
use crate::executor::{
    BuildExecutor, BuildObserver, BuildSession, CommitLayerOpts, CommittedLayer, RunOutcome,
    SessionStartReq, StepExecCtx,
};
use crate::plan::{CopyOp, RunCommand, RunMount, RunOp};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use nai_protocol::{
    decode_agent_frame_header, decode_exit_payload, encode_agent_frame_header,
    encode_signal_payload, posix_exit_code, AgentCopyFromPathParams, AgentExecStreamParams,
    AgentPathStat, AgentQuiesceFsParams, AgentStreamTag, BuildEvent, ResumeContext, RootfsFsKind,
    AGENT_FRAME_HEADER_LEN, NAI_AGENT_PROTOCOL_VERSION,
};
use nai_storage::{seal_upper_offline, SealResult};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio_util::sync::CancellationToken;

/// Transport endpoint for talking to `nai-agent` inside a guest VM.
#[derive(Clone, Debug)]
pub enum AgentEndpoint {
    /// `nai-vmm` dial proxy socket (`DIAL <port>\n` -> `OK\n`), used in production.
    DialSocket { dial_sock: PathBuf, guest_port: u16 },
    /// Direct TCP address (`127.0.0.1:<port>`), convenient for direct testing against `nai-agent`.
    Tcp(std::net::SocketAddr),
}

/// Abstract stream boxed for both `UnixStream` (dial proxy) and `TcpStream` (direct).
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

#[derive(Debug, Deserialize)]
pub struct AgentRespLine {
    pub ok: bool,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub stat: Option<AgentPathStat>,
    #[serde(default)]
    pub protocol_version: Option<u32>,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
}

/// Async client speaking `nai-agent` v2 protocol over either `nai-vmm` `dial.sock` or direct TCP.
#[derive(Clone, Debug)]
pub struct AgentV2Client {
    endpoint: AgentEndpoint,
}

/// Safely wrap a string in POSIX single quotes (`'` -> `'\''`).
fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Join a normalized guest destination directory with a relative entry path cleanly.
fn join_guest_path(dest_dir: &str, rel: &str) -> String {
    let rel_clean = rel.trim_start_matches("./").trim_start_matches('/');
    let base = dest_dir.trim_end_matches('/');
    if base.is_empty() {
        format!("/{rel_clean}")
    } else if rel_clean.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{rel_clean}")
    }
}

/// For numeric octal modes lacking execute bits for classes that have read permission (e.g. `0644`
/// or `0600`), add search bits for directories (`val | ((val & 0o444) >> 2)`), mirroring `chmod a+X`
/// so newly copied subdirectories remain traversable while regular files keep the exact mode.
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

/// Total byte size of every regular file under `dir` (used as the `COPY` progress denominator).
fn dir_total_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            total = total.saturating_add(dir_total_bytes(&entry.path()));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Copy `reader` into `writer` in 256 KiB chunks, reporting `(done, total)` roughly every 100ms.
/// Mirrors `tokio::io::copy_buf` semantics for the staging upload fast path.
async fn copy_stream_with_progress<R, W>(
    reader: &mut tokio::io::BufReader<R>,
    writer: &mut W,
    total: u64,
    progress: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 256 * 1024];
    let mut done: u64 = 0;
    let mut last_emit = std::time::Instant::now();
    if let Some(report) = progress {
        report(0, total);
    }
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        done = done.saturating_add(n as u64);
        if let Some(report) = progress {
            if last_emit.elapsed() >= std::time::Duration::from_millis(100) {
                report(done, total);
                last_emit = std::time::Instant::now();
            }
        }
    }
    writer.flush().await?;
    if let Some(report) = progress {
        report(done, total);
    }
    Ok(done)
}

/// Walk `staged_host_dir` and return `(files, dirs, all)` as exact guest destination paths.
/// Never includes `dest_dir` itself so pre-existing siblings inside `dest_dir` (e.g. `/usr/local/bin`
/// or `/`) are NEVER modified by `--chown` / `--chmod` / quarantine stripping.
fn collect_staged_guest_targets(
    staged_host_dir: &Path,
    dest_dir: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut all = Vec::new();
    fn walk(
        cur_dir: &Path,
        rel_prefix: &str,
        dest_dir: &str,
        files: &mut Vec<String>,
        dirs: &mut Vec<String>,
        all: &mut Vec<String>,
    ) -> Result<()> {
        let mut entries: Vec<_> =
            std::fs::read_dir(cur_dir)?.collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let guest_p = join_guest_path(dest_dir, &rel);
            let meta = std::fs::symlink_metadata(entry.path())?;
            let ft = meta.file_type();
            all.push(guest_p.clone());
            if ft.is_symlink() {
                // Symlinks receive chown -h / xattr, never chmod (macOS chmod follows symlinks).
            } else if ft.is_dir() {
                dirs.push(guest_p);
                walk(&entry.path(), &rel, dest_dir, files, dirs, all)?;
            } else {
                files.push(guest_p);
            }
        }
        Ok(())
    }
    walk(
        staged_host_dir,
        "",
        dest_dir,
        &mut files,
        &mut dirs,
        &mut all,
    )?;
    Ok((files, dirs, all))
}

/// List archive member paths cleanly via host `tar -tf` (rejecting absolute or `..` traversal paths)
/// so `--chown` / `--chmod` on `ADD <archive>` only touches extracted members, never `dest_dir`.
fn list_archive_guest_targets(
    archive_path: &Path,
    dest_dir: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let out = std::process::Command::new("/usr/bin/tar")
        .arg("-tf")
        .arg(archive_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("list archive '{}'", archive_path.display()))?;
    if !out.status.success() {
        bail!(
            "tar -tf '{}' failed: {}",
            archive_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut all = Vec::new();
    let mut seen = HashSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let raw = line.trim();
        let is_dir_entry = raw.ends_with('/');
        let rel = raw.trim_start_matches("./").trim_end_matches('/');
        if rel.is_empty() || rel == "." || rel.starts_with('/') {
            continue;
        }
        if Path::new(rel).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            continue;
        }
        let guest_p = join_guest_path(dest_dir, rel);
        if !seen.insert(guest_p.clone()) {
            continue;
        }
        all.push(guest_p.clone());
        if is_dir_entry {
            dirs.push(guest_p);
        } else {
            files.push(guest_p);
        }
    }
    Ok((files, dirs, all))
}

impl AgentV2Client {
    pub fn new(endpoint: AgentEndpoint) -> Self {
        Self { endpoint }
    }

    async fn connect(&self) -> Result<Box<dyn AsyncStream>> {
        match &self.endpoint {
            AgentEndpoint::DialSocket {
                dial_sock,
                guest_port,
            } => {
                let mut stream = UnixStream::connect(dial_sock)
                    .await
                    .with_context(|| format!("connect dial_sock '{}'", dial_sock.display()))?;
                stream
                    .write_all(format!("DIAL tcp {guest_port}\n").as_bytes())
                    .await?;
                stream.flush().await?;
                let mut br = BufReader::new(stream);
                let mut resp = String::new();
                br.read_line(&mut resp).await?;
                if !resp.starts_with("OK") {
                    bail!(
                        "dial proxy refused guest port {guest_port}: {}",
                        resp.trim()
                    );
                }
                Ok(Box::new(br.into_inner()))
            }
            AgentEndpoint::Tcp(addr) => {
                let stream = TcpStream::connect(*addr)
                    .await
                    .with_context(|| format!("connect nai-agent tcp {addr}"))?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
        }
    }

    async fn rpc_json(&self, req: &serde_json::Value) -> Result<AgentRespLine> {
        let mut stream = self.connect().await?;
        let mut payload = serde_json::to_vec(req)?;
        payload.push(b'\n');
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut br = BufReader::new(stream);
        let mut line = String::new();
        let n = br.read_line(&mut line).await?;
        if n == 0 {
            bail!("nai-agent closed connection without response");
        }
        let parsed: AgentRespLine =
            serde_json::from_str(line.trim()).context("parse nai-agent JSON response")?;
        Ok(parsed)
    }

    /// Ping `nai-agent` and verify protocol version & build capabilities (`quiesce_fs`).
    pub async fn ping(&self) -> Result<AgentRespLine> {
        let resp = self.rpc_json(&serde_json::json!({ "op": "ping" })).await?;
        if !resp.ok {
            bail!("nai-agent ping failed: {:?}", resp.error);
        }
        let ver = resp.protocol_version.unwrap_or(0);
        let has_quiesce = resp
            .capabilities
            .as_deref()
            .map(|caps| caps.iter().any(|c| c == "quiesce_fs"))
            .unwrap_or(false);
        if ver < NAI_AGENT_PROTOCOL_VERSION || !has_quiesce {
            bail!(
                "nai-agent inside guest lacks required build capabilities (protocol_version={ver}, expected {NAI_AGENT_PROTOCOL_VERSION} with quiesce_fs); rebuild base image with current nai-agent"
            );
        }
        Ok(resp)
    }

    /// Poll `ping` until ready or deadline expires, bounding each attempt to 2s so an early
    /// `smoltcp` SYN dropped before guest `en0` comes up never stalls startup.
    pub async fn wait_ready(&self, timeout: Duration, cancel: &CancellationToken) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut last_err = None;
        while tokio::time::Instant::now() < deadline {
            if cancel.is_cancelled() {
                bail!("build cancelled while waiting for nai-agent readiness");
            }
            match tokio::time::timeout(Duration::from_secs(2), self.ping()).await {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => {
                    last_err = Some(e);
                    tokio::select! {
                        _ = cancel.cancelled() => bail!("build cancelled while waiting for nai-agent readiness"),
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
                Err(_) => {
                    last_err = Some(anyhow!("nai-agent ping attempt timed out"));
                    tokio::select! {
                        _ = cancel.cancelled() => bail!("build cancelled while waiting for nai-agent readiness"),
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("timed out waiting for nai-agent readiness")))
    }

    pub async fn apply_resume(&self, ctx: &ResumeContext) -> Result<()> {
        let resp = self
            .rpc_json(&serde_json::json!({
                "op": "apply_resume",
                "ctx": ctx,
            }))
            .await?;
        if !resp.ok {
            bail!("apply_resume failed: {:?}", resp.error);
        }
        Ok(())
    }

    pub async fn quiesce_fs(&self, params: &AgentQuiesceFsParams) -> Result<()> {
        let mut req = serde_json::to_value(params)?;
        req["op"] = serde_json::Value::String("quiesce_fs".to_string());
        let resp = self.rpc_json(&req).await?;
        if !resp.ok {
            bail!("quiesce_fs failed: {:?}", resp.error);
        }
        Ok(())
    }

    pub async fn copy_from_path(&self, params: &AgentCopyFromPathParams) -> Result<()> {
        let mut req = serde_json::to_value(params)?;
        req["op"] = serde_json::Value::String("copy_from_path".to_string());
        let resp = self.rpc_json(&req).await?;
        if !resp.ok {
            bail!("copy_from_path failed: {:?}", resp.error);
        }
        Ok(())
    }

    pub async fn poweroff(&self, timeout_secs: u64) -> Result<()> {
        let resp = self
            .rpc_json(&serde_json::json!({
                "op": "poweroff",
                "timeout_secs": timeout_secs,
            }))
            .await?;
        if !resp.ok {
            bail!("poweroff failed: {:?}", resp.error);
        }
        Ok(())
    }

    /// Execute `op: "exec_stream"` streaming stdout/stderr chunks to `observer` and supporting instant
    /// cancellation (`SIGTERM` -> disconnect with `cancel_on_disconnect: true`).
    pub async fn exec_stream(
        &self,
        params: &AgentExecStreamParams,
        step_index: usize,
        observer: &dyn BuildObserver,
        cancel: CancellationToken,
    ) -> Result<RunOutcome> {
        let mut stream = self.connect().await?;
        let mut req_val = serde_json::to_value(params)?;
        req_val["op"] = serde_json::Value::String("exec_stream".to_string());
        let mut line_bytes = serde_json::to_vec(&req_val)?;
        line_bytes.push(b'\n');
        stream.write_all(&line_bytes).await?;
        stream.flush().await?;

        let mut br = BufReader::new(stream);
        let mut ack_line = String::new();
        let n = br.read_line(&mut ack_line).await?;
        if n == 0 {
            bail!("nai-agent closed exec_stream before ack");
        }
        let ack: AgentRespLine = serde_json::from_str(ack_line.trim())?;
        if !ack.ok {
            bail!(
                "exec_stream rejected: {}",
                ack.error.unwrap_or_else(|| "unknown error".to_string())
            );
        }

        let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    // Best-effort SIGTERM frame before dropping TCP connection (which triggers
                    // `cancel_on_disconnect` pgrp SIGTERM -> 3s -> SIGKILL inside nai-agent!).
                    let sig_payload = encode_signal_payload(libc::SIGTERM);
                    let sig_hdr = encode_agent_frame_header(AgentStreamTag::Signal, sig_payload.len());
                    let _ = br.get_mut().write_all(&sig_hdr).await;
                    let _ = br.get_mut().write_all(&sig_payload).await;
                    let _ = br.get_mut().flush().await;
                    bail!("build cancelled during RUN step");
                }
                res = br.read_exact(&mut hdr) => {
                    match res {
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                            bail!("nai-agent exec_stream closed unexpectedly before Exit frame");
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            let Some((tag, len)) = decode_agent_frame_header(hdr) else {
                bail!("invalid exec_stream frame header from nai-agent");
            };
            let mut payload = vec![0u8; len];
            if len > 0 {
                br.read_exact(&mut payload).await?;
            }
            match tag {
                AgentStreamTag::Stdout => {
                    observer.on_event(BuildEvent::StepLog {
                        step_index,
                        stream: "stdout".to_string(),
                        data: String::from_utf8_lossy(&payload).into_owned(),
                    });
                }
                AgentStreamTag::Stderr => {
                    observer.on_event(BuildEvent::StepLog {
                        step_index,
                        stream: "stderr".to_string(),
                        data: String::from_utf8_lossy(&payload).into_owned(),
                    });
                }
                AgentStreamTag::Exit => {
                    let (code, sig) = decode_exit_payload(&payload)
                        .ok_or_else(|| anyhow!("malformed Exit frame from nai-agent"))?;
                    return Ok(RunOutcome {
                        exit_code: posix_exit_code(code, sig),
                        signal: if sig > 0 { Some(sig) } else { None },
                    });
                }
                _ => {}
            }
        }
    }

    /// Stream-upload a host directory into guest `dest_dir` via `cp_upload` (tar over TCP, zero
    /// `virtio-fs` slots required), creating `dest_dir` first and applying optional `chown`/`chmod`
    /// and quarantine removal **strictly** to the newly copied entries (never recursively modifying
    /// pre-existing sibling files inside `dest_dir`).
    pub async fn upload_staged_dir(
        &self,
        staged_host_dir: &Path,
        dest_dir: &str,
        unpack_single_archive: Option<&Path>,
        chown: Option<&str>,
        chmod: Option<&str>,
        strip_quarantine: bool,
    ) -> Result<()> {
        self.upload_staged_dir_with_progress(
            staged_host_dir,
            dest_dir,
            unpack_single_archive,
            chown,
            chmod,
            strip_quarantine,
            None,
        )
        .await
    }

    /// Same as [`Self::upload_staged_dir`] but reports `(bytes_done, bytes_total)` for the tar
    /// payload stream, so the builder can surface `COPY` progress.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_staged_dir_with_progress(
        &self,
        staged_host_dir: &Path,
        dest_dir: &str,
        unpack_single_archive: Option<&Path>,
        chown: Option<&str>,
        chmod: Option<&str>,
        strip_quarantine: bool,
        progress: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
    ) -> Result<()> {
        // Collect exact destination paths BEFORE extraction so we never touch pre-existing files
        // inside `dest_dir` (e.g. `/usr/local/bin` or `/`).
        let (target_files, target_dirs, target_all) =
            if let Some(archive_path) = unpack_single_archive {
                list_archive_guest_targets(archive_path, dest_dir)?
            } else {
                collect_staged_guest_targets(staged_host_dir, dest_dir)?
            };

        // Validate non-empty staging directory before opening a network stream.
        // (`handle_cp_upload` creates `dest_dir` in-process via `std::fs::create_dir_all`.)
        let staged_entries: Option<Vec<String>> = if unpack_single_archive.is_some() {
            None
        } else {
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(staged_host_dir)? {
                let entry = entry?;
                entries.push(entry.file_name().to_string_lossy().into_owned());
            }
            if entries.is_empty() {
                return Ok(());
            }
            entries.sort();
            Some(entries)
        };

        let mut stream = self.connect().await?;
        // Pass `archive: false` (`tar -xp --no-same-owner`) so copied files default to `0:0`
        // (`root:wheel`) per Docker COPY semantics instead of leaking the host user's uid/gid.
        let req = serde_json::json!({
            "op": "cp_upload",
            "dest_dir": dest_dir,
            "archive": false,
        });
        let mut req_bytes = serde_json::to_vec(&req)?;
        req_bytes.push(b'\n');
        stream.write_all(&req_bytes).await?;
        stream.flush().await?;

        let mut br = BufReader::new(stream);
        let mut ready_line = String::new();
        br.read_line(&mut ready_line).await?;
        let ready: AgentRespLine = serde_json::from_str(ready_line.trim())?;
        if !ready.ok {
            bail!("cp_upload rejected: {:?}", ready.error);
        }

        // Stream tar payload directly over the socket without buffering multi-GiB archives in RAM.
        if let Some(archive_path) = unpack_single_archive {
            let file = tokio::fs::File::open(archive_path)
                .await
                .with_context(|| format!("open archive '{}'", archive_path.display()))?;
            let total = file.metadata().await.map(|m| m.len()).unwrap_or(0);
            let mut file_buf = tokio::io::BufReader::with_capacity(256 * 1024, file);
            copy_stream_with_progress(&mut file_buf, br.get_mut(), total, progress).await?;
        } else if let Some(entries) = staged_entries {
            let mut tar_cmd = tokio::process::Command::new("/usr/bin/tar");
            tar_cmd
                .env("COPYFILE_DISABLE", "1")
                .arg("-C")
                .arg(staged_host_dir)
                .arg("-cf")
                .arg("-")
                .arg("--")
                .args(&entries)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = tar_cmd
                .spawn()
                .context("spawn host /usr/bin/tar for streaming cp_upload")?;
            let tar_stdout = child.stdout.take().expect("piped tar stdout");
            let mut tar_stderr = child.stderr.take().expect("piped tar stderr");
            let err_task = tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = tar_stderr.read_to_end(&mut buf).await;
                String::from_utf8_lossy(&buf).trim().to_string()
            });
            let total = dir_total_bytes(staged_host_dir);
            if let Some(report) = progress {
                report(0, total);
            }
            let mut tar_buf = tokio::io::BufReader::with_capacity(256 * 1024, tar_stdout);
            let copy_res =
                copy_stream_with_progress(&mut tar_buf, br.get_mut(), total, progress).await;
            drop(tar_buf);
            let status = child.wait().await?;
            let stderr_text = err_task.await.unwrap_or_default();
            copy_res?;
            if !status.success() {
                bail!("host tar pack failed: {stderr_text}");
            }
        }
        br.get_mut().shutdown().await?;

        let mut done_line = String::new();
        br.read_line(&mut done_line).await?;
        let done: AgentRespLine = serde_json::from_str(done_line.trim())?;
        if !done.ok {
            bail!("cp_upload extract failed: {:?}", done.error);
        }

        // Apply optional chown / chmod / quarantine stripping strictly to copied paths (NO `-R` on
        // `dest_dir`!), chunked to stay well under `ARG_MAX`.
        const BATCH: usize = 200;

        if let Some(owner) = chown {
            for chunk in target_all.chunks(BATCH) {
                let mut args = Vec::with_capacity(chunk.len() + 3);
                args.push("-h".to_string());
                args.push("--".to_string());
                args.push(owner.to_string());
                args.extend(chunk.iter().cloned());
                let r = self
                    .rpc_json(&serde_json::json!({
                        "op": "exec",
                        "cmd": "/usr/sbin/chown",
                        "args": args,
                    }))
                    .await?;
                if !r.ok {
                    bail!(
                        "guest chown '{owner}' on copied paths failed: {:?}",
                        r.error
                    );
                }
            }
        }
        if let Some(mode) = chmod {
            for chunk in target_files.chunks(BATCH) {
                let mut args = Vec::with_capacity(chunk.len() + 2);
                args.push("--".to_string());
                args.push(mode.to_string());
                args.extend(chunk.iter().cloned());
                let r = self
                    .rpc_json(&serde_json::json!({
                        "op": "exec",
                        "cmd": "/bin/chmod",
                        "args": args,
                    }))
                    .await?;
                if !r.ok {
                    bail!("guest chmod '{mode}' on copied files failed: {:?}", r.error);
                }
            }
            let dir_mode = effective_dir_mode(mode);
            for chunk in target_dirs.chunks(BATCH) {
                let mut args = Vec::with_capacity(chunk.len() + 2);
                args.push("--".to_string());
                args.push(dir_mode.clone());
                args.extend(chunk.iter().cloned());
                let r = self
                    .rpc_json(&serde_json::json!({
                        "op": "exec",
                        "cmd": "/bin/chmod",
                        "args": args,
                    }))
                    .await?;
                if !r.ok {
                    bail!(
                        "guest chmod '{dir_mode}' on copied dirs failed: {:?}",
                        r.error
                    );
                }
            }
        }
        if strip_quarantine {
            for chunk in target_all.chunks(BATCH) {
                let mut args = Vec::with_capacity(chunk.len() + 3);
                args.push("-d".to_string());
                args.push("--".to_string());
                args.push("com.apple.quarantine".to_string());
                args.extend(chunk.iter().cloned());
                let _ = self
                    .rpc_json(&serde_json::json!({
                        "op": "exec",
                        "cmd": "/usr/bin/xattr",
                        "args": args,
                    }))
                    .await;
            }
        }
        Ok(())
    }

    /// Download one guest path into `host_dest_dir` via `cp_download` (powers multi-stage `COPY --from`).
    pub async fn download_path(&self, guest_path: &str, host_dest_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(host_dest_dir)?;
        let mut stream = self.connect().await?;
        let req = serde_json::json!({
            "op": "cp_download",
            "path": guest_path,
            "follow_link": false,
        });
        let mut req_bytes = serde_json::to_vec(&req)?;
        req_bytes.push(b'\n');
        stream.write_all(&req_bytes).await?;
        stream.flush().await?;

        let mut br = BufReader::new(stream);
        let mut hdr_line = String::new();
        br.read_line(&mut hdr_line).await?;
        let hdr: AgentRespLine = serde_json::from_str(hdr_line.trim())?;
        if !hdr.ok {
            bail!("cp_download '{}' failed: {:?}", guest_path, hdr.error);
        }
        // Stream tar bytes straight from `cp_download` into host `tar -xpf -` (constant RAM).
        let mut child = tokio::process::Command::new("/usr/bin/tar")
            .arg("-C")
            .arg(host_dest_dir)
            .arg("-xpf")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn host /usr/bin/tar to extract stage artifact")?;
        let mut tar_stdin = child.stdin.take().expect("piped tar stdin");
        let mut tar_stderr = child.stderr.take().expect("piped tar stderr");
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = tar_stderr.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).trim().to_string()
        });
        let copy_res = tokio::io::copy_buf(&mut br, &mut tar_stdin).await;
        drop(tar_stdin);
        let status = child.wait().await?;
        let stderr_text = err_task.await.unwrap_or_default();
        copy_res?;
        if !status.success() {
            bail!(
                "extract stage artifact '{}' failed: {}",
                guest_path,
                stderr_text
            );
        }
        Ok(())
    }
}

/// JSON-RPC 2.0 client over `nai-vmm`'s `control.sock`.
#[derive(Clone, Debug)]
pub struct VmmControlClient {
    control_sock: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct SealLayerRpcResp {
    pub sealed: bool,
    pub empty: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
}

impl VmmControlClient {
    pub fn new(control_sock: PathBuf) -> Self {
        Self { control_sock }
    }

    pub async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        let mut stream = UnixStream::connect(&self.control_sock)
            .await
            .with_context(|| format!("connect control_sock '{}'", self.control_sock.display()))?;
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut bytes = serde_json::to_vec(&req)?;
        bytes.push(b'\n');
        stream.write_all(&bytes).await?;
        stream.flush().await?;

        let mut br = BufReader::new(stream);
        let mut line = String::new();
        let n = br.read_line(&mut line).await?;
        if n == 0 {
            bail!("nai-vmm control_sock closed on method '{method}'");
        }
        let resp: serde_json::Value = serde_json::from_str(line.trim())?;
        if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
            bail!("nai-vmm RPC '{method}' failed: {err}");
        }
        Ok(resp
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    pub async fn seal_layer(
        &self,
        dest_path: &Path,
        compression: &str,
    ) -> Result<SealLayerRpcResp> {
        self.seal_disk_layer(dest_path, compression, None).await
    }

    pub async fn seal_disk_layer(
        &self,
        dest_path: &Path,
        compression: &str,
        disk_id: Option<&str>,
    ) -> Result<SealLayerRpcResp> {
        let mut params = serde_json::json!({
            "dest_path": dest_path.display().to_string(),
            "compression": compression,
        });
        if let Some(id) = disk_id {
            params["disk_id"] = serde_json::Value::String(id.to_string());
        }
        let val = self.call("seal_layer", params).await?;
        Ok(serde_json::from_value(val)?)
    }

    /// Update a recorded lower-layer path inside `nai-vmm` (after `BlobStore::ingest_file`
    /// atomically relocates a scratch layer into `<data_dir>/blobs/sha256/<hex>`) so subsequent
    /// Warm Builder Snapshots persist durable immutable blob paths rather than ephemeral scratch paths.
    pub async fn repoint_lower_layer(&self, old_path: &Path, new_path: &Path) -> Result<bool> {
        let val = self
            .call(
                "repoint_lower_layer",
                serde_json::json!({
                    "old_path": old_path.display().to_string(),
                    "new_path": new_path.display().to_string(),
                }),
            )
            .await?;
        Ok(val
            .get("updated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    /// Capture a live VM snapshot into `SnapshotStore` via `nai-vmm`'s `"snapshot"` RPC,
    /// enabling pre-save memory reclaim (`reclaim_before_save: true`) so Warm Snapshots
    /// exclude cold UBC and freed pages from `ram.base`.
    pub async fn save_snapshot(&self, snap_id: &str) -> Result<serde_json::Value> {
        self.call(
            "snapshot",
            serde_json::json!({
                "snapshot_id": snap_id,
                "mode": "sealed",
                "reclaim_before_save": true,
            }),
        )
        .await
    }

    // Reserved for a future node-local zero-copy COPY fast path (`nai-build-design.md` §6.1).
    // Disabled until `nai-vmm/src/control_rpc.rs` implements live `virtiofs_rebind` / `virtiofs_unbind`
    // RPC handlers; streaming `cp_upload` is the universal default path.
    /*
    pub async fn virtiofs_rebind(
        &self,
        slot_index: usize,
        host_path: &Path,
        read_only: bool,
    ) -> Result<()> {
        let _ = self
            .call(
                "virtiofs_rebind",
                serde_json::json!({
                    "slot_index": slot_index,
                    "host_path": host_path.display().to_string(),
                    "read_only": read_only,
                }),
            )
            .await?;
        Ok(())
    }

    pub async fn virtiofs_unbind(&self, slot_index: usize) -> Result<()> {
        let _ = self
            .call(
                "virtiofs_unbind",
                serde_json::json!({ "slot_index": slot_index }),
            )
            .await?;
        Ok(())
    }
    */
}

/// Attached runtime backing inside a live Build VM for a `RUN --mount=type=bind` slot.
#[derive(Clone, Debug)]
pub enum LiveBindMount {
    /// Host context directory mounted inside Guest via `virtio-fs` at `guest_mount_path`.
    VirtioFs { guest_mount_path: String },
    /// Read-only OverlayBD block image attached via `virtio-blk` with serial `disk_id` and
    /// dispatched by `rootfs_fs` (`Apfs`, `Ext4`, extensible for future rootfs kinds).
    BlockDisk {
        disk_id: String,
        rootfs_fs: RootfsFsKind,
    },
}

/// Handle to a live build VM spawned by [`VmRuntimeProvider`] (implemented by `nai-manager`).
#[derive(Clone, Debug)]
pub struct LiveBuildVm {
    pub vm_id: String,
    pub pid: u32,
    pub control_sock: PathBuf,
    pub agent_endpoint: AgentEndpoint,
    /// Path to this VM's writable `upper/` directory (for `seal_upper_offline` after `Poweroff`).
    pub upper_dir: PathBuf,
    /// Optional path to this VM's writable `aux.raw` NVRAM/LocalPolicy disk (used when `--capture-aux` is set).
    pub aux_raw_path: Option<PathBuf>,
    /// Directory where intermediate sealed layers are staged before `BlobStore::ingest_file`.
    pub scratch_dir: PathBuf,
    /// Optional reserved `virtio-fs` slot index + guest mount path (reserved for future hot-rebind COPY fast path).
    pub virtiofs_slot: Option<(usize, String)>,
    /// True when started via COW fork from a Warm Builder Snapshot (requires `ApplyResume`).
    pub forked_from_snapshot: bool,
    /// Optional cache volume mount map (`cache_id -> guest_mount_path`) attached as `virtio-blk`.
    pub cache_mounts: HashMap<String, String>,
    /// Optional bind mount map (`slot_id -> LiveBindMount`) attached for `RUN --mount=type=bind`.
    pub bind_mounts: HashMap<String, LiveBindMount>,
    /// Optional raw disk mount map (`disk_id -> virtio_blk_serial`) attached for `RUN --mount=type=disk`.
    pub disk_mounts: HashMap<String, String>,
}

/// Host VM supervisor bridge implemented by `nai-manager` so `Stage1VmExecutor` can spawn, fork,
/// checkpoint, and destroy real `nai-vmm` processes.
#[async_trait]
pub trait VmRuntimeProvider: Send + Sync {
    fn host_abi(&self) -> String;
    fn data_dir(&self) -> PathBuf;

    /// Spawn (or COW-fork from `req.warm_snapshot_id`) a build VM and return its control handles.
    async fn start_build_vm(&self, req: &SessionStartReq) -> Result<LiveBuildVm>;

    /// Synchronize configured guest mounts (e.g. `RUN --mount=type=cache` OverlayBD APFS volumes)
    /// once `nai-agent` is reachable so cache directories are mounted before the first `RUN` step.
    async fn sync_build_vm_mounts(&self, _vm_id: &str) -> Result<()> {
        Ok(())
    }

    /// Toggle per-step airgapped networking (`RUN --network=none`) on a running build VM without
    /// restarting the VM or disrupting host-initiated `nai-agent` control connectivity.
    async fn set_build_vm_airgapped(&self, _vm_id: &str, _airgapped: bool) -> Result<()> {
        Ok(())
    }

    /// Register a newly saved Warm Builder Snapshot in `ManagerState` (marked `internal = true`).
    async fn register_builder_snapshot(
        &self,
        snap_id: &str,
        snap_dir: &Path,
        source_vm_id: &str,
    ) -> Result<()>;

    /// Wait for the build VM process (`pid`) to exit after guest `Poweroff`, up to `timeout`.
    /// Returns `true` if the VMM exited cleanly with code 0.
    async fn wait_vm_clean_exit(&self, vm_id: &str, pid: u32, timeout: Duration) -> Result<bool>;

    /// Commit any attached `RUN --mount=type=cache` volumes back to `<data_dir>/cache-volumes/` on
    /// stage success.
    async fn commit_cache_volumes(&self, vm_id: &str) -> Result<()>;

    /// Stop and destroy the build VM (or leave it intact for inspection when `keep_vm == true`).
    async fn destroy_build_vm(&self, vm_id: &str, keep_vm: bool) -> Result<()>;
}

/// Stage 1 concrete [`BuildExecutor`] backed by real `nai-vmm` MicroVMs + `nai-agent` v2.
pub struct Stage1VmExecutor {
    provider: Arc<dyn VmRuntimeProvider>,
    agent_ready_timeout: Duration,
    poweroff_timeout: Duration,
}

impl Stage1VmExecutor {
    pub fn new(provider: Arc<dyn VmRuntimeProvider>) -> Self {
        let poweroff_secs = std::env::var("NAI_BUILD_POWEROFF_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v >= 5)
            .unwrap_or(30);
        Self {
            provider,
            agent_ready_timeout: Duration::from_secs(180),
            poweroff_timeout: Duration::from_secs(poweroff_secs),
        }
    }
}

#[async_trait]
impl BuildExecutor for Stage1VmExecutor {
    fn rootfs_fs(&self) -> RootfsFsKind {
        RootfsFsKind::Apfs
    }

    fn supports_rootfs_fs(&self, fs: RootfsFsKind) -> bool {
        matches!(fs, RootfsFsKind::Apfs | RootfsFsKind::Ext4)
    }

    fn host_abi(&self) -> String {
        self.provider.host_abi()
    }

    fn supports_stage_bind_copy(&self) -> bool {
        self.rootfs_fs() == RootfsFsKind::Apfs
    }

    async fn start_session(
        &self,
        req: SessionStartReq,
        cancel: CancellationToken,
    ) -> Result<Box<dyn BuildSession>> {
        let progress = |message: &str, done: bool| {
            if let Some(observer) = req.observer.as_ref() {
                observer.on_event(BuildEvent::StepProgress {
                    step_index: 0,
                    phase: "vm".to_string(),
                    message: message.to_string(),
                    bytes_done: None,
                    bytes_total: None,
                    done,
                });
            }
        };
        progress(
            &if req.warm_snapshot_id.is_some() {
                format!("Forking builder VM from warm snapshot ({})", req.stage_name)
            } else {
                format!("Starting builder VM ({})", req.stage_name)
            },
            false,
        );
        let vm = self.provider.start_build_vm(&req).await?;
        let agent = AgentV2Client::new(vm.agent_endpoint.clone());
        progress(
            &format!("Waiting for nai-agent in builder VM {}", vm.vm_id),
            false,
        );
        if let Err(e) = agent.wait_ready(self.agent_ready_timeout, &cancel).await {
            let _ = self.provider.destroy_build_vm(&vm.vm_id, false).await;
            return Err(e);
        }
        if vm.forked_from_snapshot {
            let host_time_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let ctx = ResumeContext {
                sandbox_id: vm.vm_id.clone(),
                epoch: 1,
                host_time_ns,
                env: BTreeMap::new(),
                mounts: Vec::new(),
                unmount_paths: Vec::new(),
            };
            agent.apply_resume(&ctx).await?;
        }
        if !vm.cache_mounts.is_empty() || !vm.bind_mounts.is_empty() || !vm.disk_mounts.is_empty() {
            if let Err(e) = self.provider.sync_build_vm_mounts(&vm.vm_id).await {
                let _ = self.provider.destroy_build_vm(&vm.vm_id, false).await;
                return Err(e.context("sync cache/bind/disk volume mounts in build VM"));
            }
        }
        progress(&format!("Builder VM {} ready", vm.vm_id), true);
        let vmm = VmmControlClient::new(vm.control_sock.clone());
        Ok(Box::new(Stage1VmSession {
            provider: Arc::clone(&self.provider),
            vm,
            agent,
            vmm,
            poweroff_timeout: self.poweroff_timeout,
            powered_off: false,
            step_counter: 0,
            ensured_workdirs: HashSet::new(),
            dns_ready: false,
            observer: req.observer.clone(),
        }))
    }
}

struct Stage1VmSession {
    provider: Arc<dyn VmRuntimeProvider>,
    vm: LiveBuildVm,
    agent: AgentV2Client,
    vmm: VmmControlClient,
    poweroff_timeout: Duration,
    powered_off: bool,
    step_counter: usize,
    ensured_workdirs: HashSet<(String, Option<String>)>,
    dns_ready: bool,
    /// Emits `StepProgress` for slow session-level work (VM boot, `COPY` upload).
    observer: Option<Arc<dyn BuildObserver>>,
}

impl Stage1VmSession {
    async fn save_builder_snapshot_if_requested(&self, opts: &CommitLayerOpts) -> Option<String> {
        if !opts.save_builder_checkpoint || self.powered_off {
            return None;
        }
        let short = opts
            .checkpoint_tag
            .as_deref()
            .unwrap_or("step")
            .chars()
            .take(12)
            .collect::<String>();
        let snap_id = format!("builder-{short}");
        let snap_dir = self.provider.data_dir().join("snapshots").join(&snap_id);
        if snap_dir.join("manifest.json").is_file() {
            return Some(snap_id);
        }
        match self.vmm.save_snapshot(&snap_id).await {
            Ok(_) => match self
                .provider
                .register_builder_snapshot(&snap_id, &snap_dir, &self.vm.vm_id)
                .await
            {
                Ok(()) => Some(snap_id),
                Err(e) => {
                    tracing::warn!(
                        vm_id = %self.vm.vm_id,
                        snap_id = %snap_id,
                        error = %e,
                        "failed to register Warm Builder Snapshot"
                    );
                    None
                }
            },
            Err(e) => {
                tracing::warn!(
                    vm_id = %self.vm.vm_id,
                    snap_id = %snap_id,
                    error = %e,
                    "failed to save Warm Builder Snapshot via nai-vmm 'snapshot' RPC"
                );
                None
            }
        }
    }

    /// Unconditionally tear down temporary RAM secret tmpfs mounts, secret symlinks, and cache
    /// volume symlinks after a `RUN` step completes (or errors/cancels) so neither plaintext
    /// secrets nor dangling `/Volumes/nai-cache-*` symlinks ever leak into sealed OCI layers.
    async fn cleanup_run_mounts(
        &self,
        secret_tmpfs_mount: Option<&str>,
        secret_symlinks: &[String],
        cache_links: &[(String, Option<String>, bool)],
    ) -> Result<()> {
        for sym in secret_symlinks {
            let q = shell_single_quote(sym);
            let _ = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/sh",
                    "args": ["-c", format!("if [ -L {q} ]; then /bin/rm -f -- {q}; fi")],
                }))
                .await;
        }
        if let Some(tmpfs_dir) = secret_tmpfs_mount {
            let q = shell_single_quote(tmpfs_dir);
            let script = format!(
                "/sbin/umount -f {q} 2>/dev/null || true; /bin/rmdir {q} 2>/dev/null || true"
            );
            let _ = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/sh",
                    "args": ["-c", script],
                }))
                .await;
        }
        for (target, stash, recreate_empty_dir) in cache_links {
            let q_target = shell_single_quote(target);
            let script = if let Some(st) = stash {
                let q_stash = shell_single_quote(st);
                if *recreate_empty_dir {
                    format!(
                        "if [ -L {q_target} ]; then /bin/rm -f -- {q_target}; fi; \
                         if [ -e {q_stash} ]; then /bin/mv -- {q_stash} {q_target}; \
                         else /bin/mkdir -p -- {q_target}; fi"
                    )
                } else {
                    format!(
                        "if [ -L {q_target} ]; then /bin/rm -f -- {q_target}; fi; \
                         if [ -e {q_stash} ]; then /bin/mv -- {q_stash} {q_target}; fi"
                    )
                }
            } else if *recreate_empty_dir {
                format!(
                    "if [ -L {q_target} ]; then /bin/rm -f -- {q_target} && /bin/mkdir -p -- {q_target}; fi"
                )
            } else {
                format!("if [ -L {q_target} ]; then /bin/rm -f -- {q_target}; fi")
            };
            let _ = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/sh",
                    "args": ["-c", script],
                }))
                .await;
        }
        Ok(())
    }

    async fn unmount_bind_apfs_roots(&self, apfs_roots: &[String]) {
        for base in apfs_roots {
            let q_base = shell_single_quote(base);
            let script = format!(
                "for sub in preboot data sys ext4; do \
                   /sbin/umount -f -- {q_base}/$sub >/dev/null 2>&1 || true; \
                 done; \
                 /bin/rm -rf -- {q_base} >/dev/null 2>&1 || true"
            );
            let _ = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/sh",
                    "args": ["-c", script],
                }))
                .await;
        }
    }
}

/// Generate the zero-`diskutil`, zero-`awk` pure POSIX `/bin/sh` preamble that discovers the
/// read-only VirtIO-BLK APFS disk matching `disk_id` via `ioreg -r -c AppleVirtIOBlockStorageDevice -l`
/// and mounts its synthesized `System`, `Data`, and `Preboot` volumes read-only under `apfs_base`.
/// Sets `SYS_MP`, `DATA_MP`, `PREBOOT_MP`, and defines `resolve_apfs_rel <rel>`.
fn build_guest_apfs_mount_preamble(disk_id: &str, apfs_base: &str) -> String {
    let q_id = shell_single_quote(disk_id);
    let q_base = shell_single_quote(apfs_base);
    format!(
        r#"BASE={q_base}
ID={q_id}
/bin/mkdir -p -- "$BASE/sys" "$BASE/data" "$BASE/preboot"
SYS_DEV=""; DATA_DEV=""; PREBOOT_DEV=""; FIRST_DEV=""
IN_DEV=0; IN_VOL=0; ROLE=""; BSD=""
flush_vol() {{
  if [ "$IN_VOL" -eq 1 ] && [ -n "$BSD" ]; then
    case "$ROLE" in
      SYS) if [ -z "$SYS_DEV" ]; then SYS_DEV="/dev/$BSD"; fi ;;
      DATA) if [ -z "$DATA_DEV" ]; then DATA_DEV="/dev/$BSD"; fi ;;
      PREBOOT) if [ -z "$PREBOOT_DEV" ]; then PREBOOT_DEV="/dev/$BSD"; fi ;;
      *) if [ -z "$FIRST_DEV" ]; then FIRST_DEV="/dev/$BSD"; fi ;;
    esac
  fi
}}
TMP_IOREG="$BASE/.ioreg.txt"
/usr/sbin/ioreg -r -c AppleVirtIOBlockStorageDevice -l > "$TMP_IOREG"
while IFS= read -r line; do
  case "$line" in
    *"<class AppleVirtIOBlockStorageDevice"*)
      flush_vol; IN_DEV=0; IN_VOL=0; ROLE=""; BSD=""
      ;;
  esac
  case "$line" in
    *"\"$ID\""*|*" $ID Media"*)
      IN_DEV=1
      ;;
  esac
  if [ "$IN_DEV" -ne 1 ]; then continue; fi
  case "$line" in
    *"<class AppleAPFSVolume,"*)
      flush_vol; IN_VOL=1; ROLE=""; BSD=""
      continue
      ;;
    *"+-o "*)
      flush_vol; IN_VOL=0; ROLE=""; BSD=""
      continue
      ;;
  esac
  if [ "$IN_VOL" -ne 1 ]; then continue; fi
  case "$line" in
    *'"Role" ='*'"System"'*) ROLE="SYS" ;;
    *'"Role" ='*'"Data"'*) ROLE="DATA" ;;
    *'"Role" ='*'"Preboot"'*) ROLE="PREBOOT" ;;
    *'"Role" ='*) ROLE="" ;;
    *'"BSD Name" = "'*)
      v="${{line#*\"BSD Name\" = \"}}"
      BSD="${{v%%\"*}}"
      ;;
  esac
done < "$TMP_IOREG"
flush_vol
/bin/rm -f -- "$TMP_IOREG"
if [ -z "$SYS_DEV" ] && [ -z "$DATA_DEV" ] && [ -n "$FIRST_DEV" ]; then DATA_DEV="$FIRST_DEV"; fi
find_mounted_mp() {{
  dev="$1"
  [ -n "$dev" ] || return 0
  /sbin/mount | while IFS= read -r ml; do
    case "$ml" in
      "$dev on "*)
        rest="${{ml#"$dev on "}}"
        echo "${{rest%% (apfs,*}}"
        return 0
        ;;
    esac
  done
}}
SYS_MP=""
if [ -n "$SYS_DEV" ]; then
  SYS_MP="$(find_mounted_mp "$SYS_DEV")"
  if [ -z "$SYS_MP" ]; then
    if /sbin/mount -t apfs -o rdonly,nobrowse "$SYS_DEV" "$BASE/sys" 2>/dev/null; then
      SYS_MP="$BASE/sys"
    fi
  fi
fi
DATA_MP=""
if [ -n "$DATA_DEV" ]; then
  DATA_MP="$(find_mounted_mp "$DATA_DEV")"
  if [ -z "$DATA_MP" ]; then
    if /sbin/mount -t apfs -o rdonly,nobrowse "$DATA_DEV" "$BASE/data" 2>/dev/null; then
      DATA_MP="$BASE/data"
    fi
  fi
fi
PREBOOT_MP=""
if [ -n "$PREBOOT_DEV" ]; then
  PREBOOT_MP="$(find_mounted_mp "$PREBOOT_DEV")"
  if [ -z "$PREBOOT_MP" ]; then
    if /sbin/mount -t apfs -o rdonly,nobrowse "$PREBOOT_DEV" "$BASE/preboot" 2>/dev/null; then
      PREBOOT_MP="$BASE/preboot"
    fi
  fi
fi
resolve_apfs_rel() {{
  rel="$1"
  RESOLVED=""
  case "$rel" in
    System/Volumes/Preboot/*)
      sub="${{rel#System/Volumes/Preboot/}}"
      if [ -n "$PREBOOT_MP" ] && [ -e "$PREBOOT_MP/$sub" ]; then RESOLVED="$PREBOOT_MP/$sub"; fi
      ;;
    System/Volumes/Preboot)
      RESOLVED="$PREBOOT_MP"
      ;;
    System/Volumes/Data/*)
      sub="${{rel#System/Volumes/Data/}}"
      if [ -n "$DATA_MP" ] && [ -e "$DATA_MP/$sub" ]; then RESOLVED="$DATA_MP/$sub"; fi
      ;;
    System/Volumes/Data)
      RESOLVED="$DATA_MP"
      ;;
    ""|".")
      if [ -n "$DATA_MP" ]; then RESOLVED="$DATA_MP"; else RESOLVED="$SYS_MP"; fi
      ;;
    etc/*|var/*|tmp/*|etc|var|tmp)
      if [ -n "$DATA_MP" ] && [ -e "$DATA_MP/private/$rel" ]; then RESOLVED="$DATA_MP/private/$rel"
      elif [ -n "$DATA_MP" ] && [ -e "$DATA_MP/$rel" ]; then RESOLVED="$DATA_MP/$rel"
      elif [ -n "$SYS_MP" ] && [ -e "$SYS_MP/$rel" ]; then RESOLVED="$SYS_MP/$rel"
      fi
      ;;
    System/*|System)
      if [ -n "$SYS_MP" ] && [ -e "$SYS_MP/$rel" ]; then RESOLVED="$SYS_MP/$rel"
      elif [ -n "$DATA_MP" ] && [ -e "$DATA_MP/$rel" ]; then RESOLVED="$DATA_MP/$rel"
      fi
      ;;
    *)
      if [ -n "$DATA_MP" ] && [ -e "$DATA_MP/$rel" ]; then RESOLVED="$DATA_MP/$rel"
      elif [ -n "$SYS_MP" ] && [ -e "$SYS_MP/$rel" ]; then RESOLVED="$SYS_MP/$rel"
      elif [ -n "$PREBOOT_MP" ] && [ -e "$PREBOOT_MP/$rel" ]; then RESOLVED="$PREBOOT_MP/$rel"
      fi
      ;;
  esac
}}"#
    )
}

/// Dispatch guest read-only bind-mount script generation by [`RootfsFsKind`].
/// Clean extension boundary for future rootfs kinds (`Hfs`, etc.) without OS-name branching.
fn build_guest_block_bind_script(
    disk_id: &str,
    rootfs_fs: RootfsFsKind,
    mount_base: &str,
    src_rel: &str,
    target_clean: &str,
    parent: &str,
    stash: &str,
) -> String {
    match rootfs_fs {
        RootfsFsKind::Apfs => {
            build_guest_apfs_bind_script(disk_id, mount_base, src_rel, target_clean, parent, stash)
        }
        RootfsFsKind::Ext4 => {
            build_guest_ext4_bind_script(disk_id, mount_base, src_rel, target_clean, parent, stash)
        }
    }
}

/// Generate a pure POSIX `/bin/sh` guest script that locates a read-only ext4 VirtIO-BLK disk
/// matching `disk_id` via `ioreg` (supporting both PureDarwin `IOVirtIOBlock` and Apple
/// `AppleVirtIOBlockStorageDevice`), mounts its partition read-only with `/sbin/mount -t ext4`,
/// and links `target_clean` to `src_rel`.
fn build_guest_ext4_bind_script(
    disk_id: &str,
    mount_base: &str,
    src_rel: &str,
    target_clean: &str,
    parent: &str,
    stash: &str,
) -> String {
    let q_id = shell_single_quote(disk_id);
    let q_base = shell_single_quote(mount_base);
    let q_rel = shell_single_quote(src_rel);
    let q_target = shell_single_quote(target_clean);
    let q_parent = shell_single_quote(parent);
    let q_stash = shell_single_quote(stash);
    format!(
        r#"set -eu
BASE={q_base}
REL={q_rel}
ID={q_id}
/bin/mkdir -p -- "$BASE/ext4"
WHOLE=""; SLICE=""
IN_DEV=0
TMP_IOREG="$BASE/.ioreg.txt"
{{ /usr/sbin/ioreg -r -c IOVirtIOBlock -l 2>/dev/null || true; /usr/sbin/ioreg -r -c AppleVirtIOBlockStorageDevice -l 2>/dev/null || true; }} > "$TMP_IOREG"
while IFS= read -r line; do
  case "$line" in
    *"<class IOVirtIOBlock"*|*"<class AppleVirtIOBlockStorageDevice"*)
      IN_DEV=0
      ;;
  esac
  case "$line" in
    *"\"$ID\""*|*" $ID Media"*)
      IN_DEV=1
      ;;
  esac
  if [ "$IN_DEV" -ne 1 ]; then continue; fi
  case "$line" in
    *'"BSD Name" = "'*)
      v="${{line#*\"BSD Name\" = \"}}"
      bsd="${{v%%\"*}}"
      case "$bsd" in
        disk*s*) if [ -z "$SLICE" ]; then SLICE="/dev/$bsd"; fi ;;
        disk*)   if [ -z "$WHOLE" ]; then WHOLE="/dev/$bsd"; fi ;;
      esac
      ;;
  esac
done < "$TMP_IOREG"
/bin/rm -f -- "$TMP_IOREG"
DEV="${{SLICE:-$WHOLE}}"
if [ -z "$DEV" ]; then
  echo "bind mount disk '$ID' not found via ioreg" >&2
  exit 1
fi
/sbin/mount -t ext4 -o rdonly "$DEV" "$BASE/ext4"
SRC="$BASE/ext4"
if [ -n "$REL" ] && [ "$REL" != "." ]; then
  SRC="$BASE/ext4/$REL"
fi
test -e "$SRC"
/bin/mkdir -p -- {q_parent}
if [ -L {q_target} ]; then
  /bin/rm -f -- {q_target}
elif [ -e {q_target} ]; then
  /bin/rm -rf -- {q_stash}
  /bin/mv -- {q_target} {q_stash}
fi
/bin/ln -s -- "$SRC" {q_target}
"#
    )
}

/// Generate a zero-`diskutil`, zero-`awk` pure POSIX `/bin/sh` guest script that locates the
/// read-only VirtIO-BLK APFS disk matching `disk_id` via `ioreg -r -c AppleVirtIOBlockStorageDevice -l`,
/// mounts its synthesized `System`, `Data`, and `Preboot` APFS volumes read-only
/// (`mount -t apfs -o rdonly,nobrowse`), resolves `src_rel` across the appropriate volume,
/// and links `target_clean` to it.
fn build_guest_apfs_bind_script(
    disk_id: &str,
    apfs_base: &str,
    src_rel: &str,
    target_clean: &str,
    parent: &str,
    stash: &str,
) -> String {
    let preamble = build_guest_apfs_mount_preamble(disk_id, apfs_base);
    let q_rel = shell_single_quote(src_rel);
    let q_target = shell_single_quote(target_clean);
    let q_parent = shell_single_quote(parent);
    let q_stash = shell_single_quote(stash);
    format!(
        r#"set -eu
{preamble}
REL={q_rel}
resolve_apfs_rel "$REL"
if [ -z "$RESOLVED" ]; then
  echo "bind source '/$REL' not found in image disk '$ID' (sys=$SYS_DEV->$SYS_MP data=$DATA_DEV->$DATA_MP preboot=$PREBOOT_DEV->$PREBOOT_MP)" >&2
  exit 1
fi
/bin/mkdir -p -- {q_parent}
if [ -L {q_target} ]; then /bin/rm -f -- {q_target}
elif [ -e {q_target} ]; then /bin/rm -rf -- {q_stash} && /bin/mv -- {q_target} {q_stash}; fi
/bin/ln -s -- "$RESOLVED" {q_target}"#
    )
}

/// Generate a zero-`diskutil`, zero-`awk` pure POSIX `/bin/sh` guest script that executes
/// `COPY --from=<stage>` directly from the source stage's read-only APFS `virtio-blk` via
/// `/usr/bin/ditto` (preserving APFS `UF_COMPRESSED` / ResourceForks / xattrs / symlinks) and
/// unconditionally unmounts all temporary read-only mountpoints on exit.
fn build_guest_apfs_copy_script(
    disk_id: &str,
    apfs_base: &str,
    src_paths: &[String],
    dest: &str,
    chown: Option<&str>,
    chmod: Option<&str>,
    strip_quarantine: bool,
) -> String {
    let preamble = build_guest_apfs_mount_preamble(disk_id, apfs_base);
    let multi_or_dir_dest = src_paths.len() > 1 || dest.ends_with('/');
    let dst_clean = if dest == "/" {
        "/".to_string()
    } else {
        dest.trim_end_matches('/').to_string()
    };
    let q_dst = shell_single_quote(&dst_clean);

    let mut copy_cmds = String::new();
    for sp in src_paths {
        let rel = sp.trim_start_matches('/');
        let q_rel = shell_single_quote(rel);
        let q_raw = shell_single_quote(sp);
        copy_cmds.push_str(&format!(
            r#"resolve_apfs_rel {q_rel}
if [ -z "$RESOLVED" ]; then
  echo "COPY --from source {q_raw} not found in stage APFS disk '$ID' (sys=$SYS_DEV->$SYS_MP data=$DATA_DEV->$DATA_MP preboot=$PREBOOT_DEV->$PREBOOT_MP)" >&2
  exit 1
fi
"#
        ));
        if multi_or_dir_dest {
            copy_cmds.push_str(&format!(
                r#"/bin/mkdir -p -- {q_dst}
ITEM_NAME="$(/usr/bin/basename -- "$RESOLVED")"
TARGET_ITEM="{dst_prefix}/$ITEM_NAME"
/usr/bin/ditto -- "$RESOLVED" "$TARGET_ITEM"
"#,
                dst_prefix = if dst_clean == "/" { "" } else { &dst_clean }
            ));
        } else {
            copy_cmds.push_str(&format!(
                r#"if [ -d "$RESOLVED" ] && [ ! -L "$RESOLVED" ]; then
  /bin/mkdir -p -- {q_dst}
  /usr/bin/ditto -- "$RESOLVED" {q_dst}
else
  DST_PARENT="$(/usr/bin/dirname -- {q_dst})"
  /bin/mkdir -p -- "$DST_PARENT"
  /usr/bin/ditto -- "$RESOLVED" {q_dst}
fi
TARGET_ITEM={q_dst}
"#
            ));
        }
        if let Some(owner) = chown {
            let q_owner = shell_single_quote(owner);
            copy_cmds.push_str(&format!(
                "/usr/sbin/chown -Rh -- {q_owner} \"$TARGET_ITEM\"\n"
            ));
        }
        if let Some(mode) = chmod {
            let q_mode = shell_single_quote(mode);
            let dir_mode = effective_dir_mode(mode);
            let q_dir_mode = shell_single_quote(&dir_mode);
            copy_cmds.push_str(&format!(
                "if [ -d \"$TARGET_ITEM\" ] && [ ! -L \"$TARGET_ITEM\" ]; then \
                   /usr/bin/find \"$TARGET_ITEM\" -type d -exec /bin/chmod -- {q_dir_mode} {{}} + && \
                   /usr/bin/find \"$TARGET_ITEM\" -type f -exec /bin/chmod -- {q_mode} {{}} +; \
                 else /bin/chmod -- {q_mode} \"$TARGET_ITEM\"; fi\n"
            ));
        }
        if strip_quarantine {
            copy_cmds.push_str(
                "/usr/bin/xattr -dr com.apple.quarantine \"$TARGET_ITEM\" >/dev/null 2>&1 || true\n",
            );
        }
    }

    format!(
        r#"set -eu
{preamble}
cleanup_apfs_copy() {{
  for sub in preboot data sys; do
    /sbin/umount -f -- "$BASE/$sub" >/dev/null 2>&1 || true
  done
  /bin/rm -rf -- "$BASE" >/dev/null 2>&1 || true
}}
trap cleanup_apfs_copy EXIT
{copy_cmds}"#
    )
}

#[async_trait]
impl BuildSession for Stage1VmSession {
    fn vm_id(&self) -> Option<String> {
        Some(self.vm.vm_id.clone())
    }

    async fn ensure_workdir(&mut self, workdir: &str, user: Option<&str>) -> Result<()> {
        let trimmed = workdir.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return Ok(());
        }
        let cache_key = (trimmed.to_string(), user.map(str::to_string));
        if self.ensured_workdirs.contains(&cache_key) {
            return Ok(());
        }
        if user.is_none() {
            let exists = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "stat_path",
                    "path": trimmed,
                    "follow_link": true,
                }))
                .await
                .ok()
                .and_then(|r| r.stat)
                .is_some_and(|s| s.exists && s.is_dir);
            if exists {
                self.ensured_workdirs.insert(cache_key);
                return Ok(());
            }
        }
        let q_wd = shell_single_quote(trimmed);
        let script = if let Some(u) = user {
            let q_u = shell_single_quote(u);
            // Match Docker WORKDIR: create missing directory and apply active USER ownership ONLY
            // if the directory did not already exist (never clobbering pre-existing system dirs).
            format!(
                "if [ ! -d {q_wd} ]; then /bin/mkdir -p -- {q_wd} && /usr/sbin/chown -- {q_u} {q_wd}; fi"
            )
        } else {
            format!("/bin/mkdir -p -- {q_wd}")
        };
        let resp = self
            .agent
            .rpc_json(&serde_json::json!({
                "op": "exec",
                "cmd": "/bin/sh",
                "args": ["-c", script],
            }))
            .await?;
        if !resp.ok {
            bail!("guest ensure_workdir '{trimmed}' failed: {:?}", resp.error);
        }
        self.ensured_workdirs.insert(cache_key);
        Ok(())
    }

    async fn apply_copy(
        &mut self,
        op: &CopyOp,
        staged_host_dir: &Path,
        ctx: &StepExecCtx,
    ) -> Result<()> {
        // Reserved node-local zero-copy COPY fast path via `virtio-fs` hot-rebind (`nai-build-design.md` §6.1).
        // Kept commented out until `nai-vmm/src/control_rpc.rs` implements `virtiofs_rebind` / `virtiofs_unbind`;
        // streaming `cp_upload` below handles all COPY sizes with constant memory.
        /*
        if let Some((slot_idx, ref guest_mount)) = self.vm.virtiofs_slot {
            self.vmm
                .virtiofs_rebind(slot_idx, staged_host_dir, true)
                .await?;
            let copy_res = self
                .agent
                .copy_from_path(&AgentCopyFromPathParams {
                    src: guest_mount.clone(),
                    dst: op.dest.clone(),
                    chown: op.chown.clone(),
                    chmod: op.chmod.clone(),
                    unpack_archive: op.unpack_archive,
                    strip_quarantine: op.strip_quarantine,
                })
                .await;
            // SECURITY INVARIANT: ALWAYS unbind virtio-fs immediately after COPY!
            let _ = self.vmm.virtiofs_unbind(slot_idx).await;
            return copy_res;
        }
        */

        // Universal default path: stream tar over `cp_upload` (zero virtio-fs slots needed!).
        let unpack_archive_file = if op.unpack_archive {
            std::fs::read_dir(staged_host_dir)?
                .flatten()
                .map(|e| e.path())
                .find(|p| p.is_file())
        } else {
            None
        };
        let dest_dir = if op.dest.ends_with('/') || unpack_archive_file.is_some() {
            op.dest.trim_end_matches('/').to_string()
        } else {
            // Check whether staged_host_dir holds a single file copied to a file target (e.g. `COPY a.txt /app/b.txt`)
            let files: Vec<_> = std::fs::read_dir(staged_host_dir)?.flatten().collect();
            if files.len() == 1 && files[0].path().is_file() {
                let staged_name = files[0].file_name().to_string_lossy().into_owned();
                let target_p = Path::new(&op.dest);
                let target_name = target_p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let target_parent = target_p
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".to_string());
                if staged_name != target_name && !target_name.is_empty() {
                    // Rename inside staging dir so `cp_upload` into parent lands at exact target filename!
                    let _ = std::fs::rename(files[0].path(), staged_host_dir.join(&target_name));
                }
                target_parent
            } else {
                op.dest.clone()
            }
        };

        let total_bytes = match unpack_archive_file.as_deref() {
            Some(a) => std::fs::metadata(a).map(|m| m.len()).unwrap_or(0),
            None => dir_total_bytes(staged_host_dir),
        };
        let report = |done: u64, total: u64| {
            if let Some(observer) = self.observer.as_ref() {
                observer.on_event(BuildEvent::StepProgress {
                    step_index: ctx.step_index,
                    phase: "copy".to_string(),
                    message: format!("COPY -> {dest_dir}"),
                    bytes_done: Some(done),
                    bytes_total: Some(total),
                    done: false,
                });
            }
        };
        let res = self
            .agent
            .upload_staged_dir_with_progress(
                staged_host_dir,
                if dest_dir.is_empty() { "/" } else { &dest_dir },
                unpack_archive_file.as_deref(),
                op.chown.as_deref(),
                op.chmod.as_deref(),
                op.strip_quarantine,
                Some(&report),
            )
            .await;
        if res.is_ok() {
            if let Some(observer) = self.observer.as_ref() {
                observer.on_event(BuildEvent::StepProgress {
                    step_index: ctx.step_index,
                    phase: "copy".to_string(),
                    message: format!(
                        "COPY -> {dest_dir} ({:.1} MiB)",
                        total_bytes as f64 / 1048576.0
                    ),
                    bytes_done: Some(total_bytes),
                    bytes_total: Some(total_bytes),
                    done: true,
                });
            }
        }
        res
    }

    async fn apply_copy_from_stage_bind(
        &mut self,
        op: &CopyOp,
        slot_id: &str,
        src_paths: &[String],
        ctx: &StepExecCtx,
    ) -> Result<()> {
        let live_bind = self.vm.bind_mounts.get(slot_id).ok_or_else(|| {
            anyhow!("COPY --from stage bind slot '{slot_id}' was not attached to build VM")
        })?;
        let LiveBindMount::BlockDisk { disk_id, rootfs_fs } = live_bind else {
            bail!("COPY --from stage bind slot '{slot_id}' is not an APFS/ext4 block disk mount");
        };
        if *rootfs_fs != RootfsFsKind::Apfs {
            bail!("zero-copy COPY --from stage bind only supports APFS rootfs (got {rootfs_fs:?})");
        }
        let disk_id = disk_id.clone();
        let apfs_base = format!("/tmp/.nai-copy-apfs-{disk_id}-{}", ctx.step_index);
        let script = build_guest_apfs_copy_script(
            &disk_id,
            &apfs_base,
            src_paths,
            &op.dest,
            op.chown.as_deref(),
            op.chmod.as_deref(),
            op.strip_quarantine,
        );
        let resp = self
            .agent
            .rpc_json(&serde_json::json!({
                "op": "exec",
                "cmd": "/bin/sh",
                "args": ["-c", script],
            }))
            .await;
        // Belt-and-suspenders host-driven unmount in case guest script exited early.
        self.unmount_bind_apfs_roots(std::slice::from_ref(&apfs_base))
            .await;
        let resp = resp?;
        if !resp.ok {
            bail!(
                "zero-copy COPY --from ({:?} -> '{}') via APFS bind '{}' failed: {:?} (output: {})",
                src_paths,
                op.dest,
                slot_id,
                resp.error,
                resp.output.as_deref().unwrap_or("").trim()
            );
        }
        Ok(())
    }

    async fn apply_run(
        &mut self,
        op: &RunOp,
        ctx: &StepExecCtx,
        observer: &dyn BuildObserver,
        cancel: CancellationToken,
    ) -> Result<RunOutcome> {
        // Docker WORKDIR semantics: guarantee `ctx.workdir` exists before spawning `exec_stream`.
        self.ensure_workdir(&ctx.workdir, ctx.user.as_deref())
            .await?;

        // 1. Collect resolved `--mount=type=secret` items.
        let mut resolved_secrets: Vec<(String, String, Vec<u8>)> = Vec::new();
        for mount in &op.mounts {
            if let RunMount::Secret {
                id,
                target,
                mode,
                required,
            } = mount
            {
                match ctx.secrets.get(id) {
                    Some(bytes) => {
                        resolved_secrets.push((target.clone(), mode.clone(), bytes.clone()));
                    }
                    None if *required => {
                        bail!("required build secret '{id}' was not provided");
                    }
                    None => {}
                }
            }
        }

        // Materialize secrets strictly inside a RAM-backed macOS `tmpfs` so plaintext secret bytes
        // NEVER touch the writable APFS root disk or leak into sealed OverlayBD `upper.data` blocks!
        let mut secret_tmpfs_mount: Option<String> = None;
        let mut secret_symlinks: Vec<String> = Vec::new();
        if !resolved_secrets.is_empty() {
            const DEFAULT_SECRETS_DIR: &str = "/run/secrets";
            const STAGING_TMPFS_DIR: &str = "/private/var/run/nai-build-secrets";

            // Fast & O_NOFOLLOW-safe path: if every secret lives directly under `/run/secrets/<name>`
            // and `/run/secrets` doesn't already exist on rootfs, mount RAM tmpfs right at `/run/secrets`.
            let all_direct_run_secrets = resolved_secrets.iter().all(|(target, _, _)| {
                Path::new(target).parent().and_then(|p| p.to_str()) == Some(DEFAULT_SECRETS_DIR)
            });
            let run_secrets_absent = if all_direct_run_secrets {
                let st = self
                    .agent
                    .rpc_json(&serde_json::json!({
                        "op": "stat_path",
                        "path": DEFAULT_SECRETS_DIR,
                        "follow_link": false,
                    }))
                    .await
                    .ok()
                    .and_then(|r| r.stat);
                !st.map(|s| s.exists).unwrap_or(true)
            } else {
                false
            };

            let direct_mode = all_direct_run_secrets && run_secrets_absent;
            let tmpfs_dir = if direct_mode {
                DEFAULT_SECRETS_DIR
            } else {
                STAGING_TMPFS_DIR
            };
            let q_tmpfs = shell_single_quote(tmpfs_dir);
            let dir_perm = if ctx.user.is_some() { "0711" } else { "0700" };
            let mount_script = format!(
                "/bin/mkdir -p -- {q_tmpfs} && /sbin/mount_tmpfs -s 16m {q_tmpfs} && /bin/chmod -- {dir_perm} {q_tmpfs}"
            );
            let m_resp = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/sh",
                    "args": ["-c", mount_script],
                }))
                .await?;
            if !m_resp.ok {
                bail!(
                    "failed to mount RAM tmpfs at '{tmpfs_dir}' for build secrets (refusing to write plaintext secrets to APFS root disk): {:?}",
                    m_resp.error
                );
            }
            secret_tmpfs_mount = Some(tmpfs_dir.to_string());

            for (idx, (target, mode, bytes)) in resolved_secrets.iter().enumerate() {
                let target_path = Path::new(target);
                let target_fname = target_path
                    .file_name()
                    .ok_or_else(|| anyhow!("invalid secret target '{target}'"))?
                    .to_string_lossy()
                    .into_owned();
                let tmpfs_fname = if direct_mode {
                    target_fname
                } else {
                    format!("s{idx}")
                };
                let tmp_host = tempfile::tempdir()?;
                std::fs::write(tmp_host.path().join(&tmpfs_fname), bytes)?;
                let upload_res = self
                    .agent
                    .upload_staged_dir(
                        tmp_host.path(),
                        tmpfs_dir,
                        None,
                        ctx.user.as_deref(),
                        Some(mode),
                        false,
                    )
                    .await;
                if let Err(e) = upload_res {
                    let _ = self
                        .cleanup_run_mounts(secret_tmpfs_mount.as_deref(), &secret_symlinks, &[])
                        .await;
                    return Err(e);
                }

                if !direct_mode {
                    let backing_path = format!("{tmpfs_dir}/{tmpfs_fname}");
                    let parent = target_path
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/".to_string());
                    let q_parent = shell_single_quote(&parent);
                    let q_target = shell_single_quote(target);
                    let q_backing = shell_single_quote(&backing_path);
                    let link_script = format!(
                        "/bin/mkdir -p -- {q_parent} && /bin/rm -f -- {q_target} && /bin/ln -s -- {q_backing} {q_target}"
                    );
                    let l_resp = self
                        .agent
                        .rpc_json(&serde_json::json!({
                            "op": "exec",
                            "cmd": "/bin/sh",
                            "args": ["-c", link_script],
                        }))
                        .await;
                    match l_resp {
                        Ok(r) if r.ok => secret_symlinks.push(target.clone()),
                        Ok(r) => {
                            let _ = self
                                .cleanup_run_mounts(
                                    secret_tmpfs_mount.as_deref(),
                                    &secret_symlinks,
                                    &[],
                                )
                                .await;
                            bail!("failed to link secret target '{target}': {:?}", r.error);
                        }
                        Err(e) => {
                            let _ = self
                                .cleanup_run_mounts(
                                    secret_tmpfs_mount.as_deref(),
                                    &secret_symlinks,
                                    &[],
                                )
                                .await;
                            return Err(e);
                        }
                    }
                }
            }
        }

        // 2. Attach `RUN --mount=type=cache` symlinks as root right before RUN and unconditionally
        // tear them down right after RUN so ZERO dangling `/Volumes/nai-cache-*` symlinks leak into
        // the sealed OCI image layer!
        let mut mounted_cache_links: Vec<(String, Option<String>, bool)> = Vec::new();
        for mount in &op.mounts {
            if let RunMount::Cache { id, target, .. } = mount {
                let target_clean = target.trim_end_matches('/');
                if target_clean.is_empty() || target_clean == "/" {
                    continue;
                }
                let q_target = shell_single_quote(target_clean);
                if let Some(guest_vol_mount) = self.vm.cache_mounts.get(id) {
                    let parent = Path::new(target_clean)
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/".to_string());
                    let stash = format!("{target_clean}.nai-cache-orig-{}", ctx.step_index);
                    let q_parent = shell_single_quote(&parent);
                    let q_vol = shell_single_quote(guest_vol_mount);
                    let q_stash = shell_single_quote(&stash);
                    let chown_vol = match ctx.user.as_deref() {
                        Some(u) => {
                            format!(" && /usr/sbin/chown -- {} {q_vol}", shell_single_quote(u))
                        }
                        None => String::new(),
                    };
                    let script = format!(
                        "/bin/mkdir -p -- {q_vol} {q_parent}{chown_vol} && \
                         if [ -L {q_target} ]; then /bin/rm -f -- {q_target}; \
                         elif [ -e {q_target} ]; then /bin/rm -rf -- {q_stash} && /bin/mv -- {q_target} {q_stash}; fi && \
                         /bin/ln -s -- {q_vol} {q_target}"
                    );
                    let c_resp = self
                        .agent
                        .rpc_json(&serde_json::json!({
                            "op": "exec",
                            "cmd": "/bin/sh",
                            "args": ["-c", script],
                        }))
                        .await;
                    match c_resp {
                        Ok(r) if r.ok => {
                            mounted_cache_links.push((target_clean.to_string(), Some(stash), true));
                        }
                        Ok(r) => {
                            let _ = self
                                .cleanup_run_mounts(
                                    secret_tmpfs_mount.as_deref(),
                                    &secret_symlinks,
                                    &mounted_cache_links,
                                )
                                .await;
                            bail!(
                                "failed to bind cache mount '{id}' -> '{target_clean}': {:?}",
                                r.error
                            );
                        }
                        Err(e) => {
                            let _ = self
                                .cleanup_run_mounts(
                                    secret_tmpfs_mount.as_deref(),
                                    &secret_symlinks,
                                    &mounted_cache_links,
                                )
                                .await;
                            return Err(e);
                        }
                    }
                } else {
                    let script = format!("/bin/mkdir -p -- {q_target}");
                    let _ = self
                        .agent
                        .rpc_json(&serde_json::json!({
                            "op": "exec",
                            "cmd": "/bin/sh",
                            "args": ["-c", script],
                        }))
                        .await;
                }
            }
        }

        // 2b. Attach `RUN --mount=type=bind` mounts (zero-copy RO OverlayBD APFS disks for
        // `from=<image|stage>` or `virtio-fs` for build context) right before RUN, and tear down
        // all symlinks + temporary APFS mountpoints right after RUN so zero state leaks into upper!
        let mut mounted_bind_apfs_roots: Vec<String> = Vec::new();
        for mount in &op.mounts {
            if let RunMount::Bind {
                from,
                source,
                target,
                readonly,
            } = mount
            {
                let target_clean = target.trim_end_matches('/');
                if target_clean.is_empty() || target_clean == "/" {
                    continue;
                }
                let slot_id = from.slot_id(*readonly);
                let live_bind = self.vm.bind_mounts.get(&slot_id).ok_or_else(|| {
                    anyhow!(
                        "bind mount slot '{slot_id}' (target '{target_clean}') was not attached to build VM"
                    )
                })?;
                let parent = Path::new(target_clean)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".to_string());
                let stash = format!("{target_clean}.nai-bind-orig-{}", ctx.step_index);
                let q_target = shell_single_quote(target_clean);
                let q_parent = shell_single_quote(&parent);
                let q_stash = shell_single_quote(&stash);
                let src_rel = source.trim_start_matches('/');

                let bind_script = match live_bind {
                    LiveBindMount::VirtioFs { guest_mount_path } => {
                        let backing = if src_rel.is_empty() || src_rel == "." {
                            guest_mount_path.clone()
                        } else {
                            format!("{}/{}", guest_mount_path.trim_end_matches('/'), src_rel)
                        };
                        let q_backing = shell_single_quote(&backing);
                        format!(
                            "test -e {q_backing} && /bin/mkdir -p -- {q_parent} && \
                             if [ -L {q_target} ]; then /bin/rm -f -- {q_target}; \
                             elif [ -e {q_target} ]; then /bin/rm -rf -- {q_stash} && /bin/mv -- {q_target} {q_stash}; fi && \
                             /bin/ln -s -- {q_backing} {q_target}"
                        )
                    }
                    LiveBindMount::BlockDisk { disk_id, rootfs_fs } => {
                        let mount_base = format!("/tmp/.nai-bind-blk-{disk_id}");
                        mounted_bind_apfs_roots.push(mount_base.clone());
                        build_guest_block_bind_script(
                            disk_id,
                            *rootfs_fs,
                            &mount_base,
                            src_rel,
                            target_clean,
                            &parent,
                            &stash,
                        )
                    }
                };

                let b_resp = self
                    .agent
                    .rpc_json(&serde_json::json!({
                        "op": "exec",
                        "cmd": "/bin/sh",
                        "args": ["-c", bind_script],
                    }))
                    .await;
                match b_resp {
                    Ok(r) if r.ok => {
                        mounted_cache_links.push((target_clean.to_string(), Some(stash), false));
                    }
                    Ok(r) => {
                        let _ = self
                            .cleanup_run_mounts(
                                secret_tmpfs_mount.as_deref(),
                                &secret_symlinks,
                                &mounted_cache_links,
                            )
                            .await;
                        self.unmount_bind_apfs_roots(&mounted_bind_apfs_roots).await;
                        bail!(
                            "failed to mount bind '{slot_id}' (source '{source}' -> '{target_clean}'): {:?} (output: {})",
                            r.error,
                            r.output.as_deref().unwrap_or("").trim()
                        );
                    }
                    Err(e) => {
                        let _ = self
                            .cleanup_run_mounts(
                                secret_tmpfs_mount.as_deref(),
                                &secret_symlinks,
                                &mounted_cache_links,
                            )
                            .await;
                        self.unmount_bind_apfs_roots(&mounted_bind_apfs_roots).await;
                        return Err(e);
                    }
                }
            }
        }

        // 2c. Resolve any `# syntax=ghcr.io/nai-vm/syntax:1` `RUN --mount=type=disk,id=<id>` raw block
        // devices via `ioreg` by VirtIO-BLK serial and export `NAI_DISK_<UPPER_ID>=/dev/diskN`.
        let mut disk_env_vars: Vec<(String, String)> = Vec::new();
        for mount in &op.mounts {
            if let RunMount::Disk { id, .. } = mount {
                let serial = self
                    .vm
                    .disk_mounts
                    .get(id)
                    .ok_or_else(|| anyhow!("disk mount '{id}' was not attached to build VM"))?;
                let q_serial = shell_single_quote(serial);
                let probe_script = format!(
                    r#"ID={q_serial}; IN_DEV=0
/usr/sbin/ioreg -r -c AppleVirtIOBlockStorageDevice -l | while IFS= read -r line; do
  case "$line" in
    *"<class AppleVirtIOBlockStorageDevice"*) IN_DEV=0 ;;
  esac
  case "$line" in
    *"\"$ID\""*|*" $ID Media"*) IN_DEV=1 ;;
  esac
  [ "$IN_DEV" -eq 1 ] || continue
  case "$line" in
    *'"BSD Name" = "disk'*)
      v="${{line#*\"BSD Name\" = \"}}"
      b="${{v%%\"*}}"
      case "$b" in
        disk[0-9]|disk[0-9][0-9]) echo "/dev/$b"; exit 0 ;;
      esac
      ;;
  esac
done"#
                );
                let resp = self
                    .agent
                    .rpc_json(&serde_json::json!({
                        "op": "exec",
                        "cmd": "/bin/sh",
                        "args": ["-c", probe_script],
                    }))
                    .await?;
                let dev_path = resp.output.as_deref().unwrap_or("").trim().to_string();
                if !resp.ok || !dev_path.starts_with("/dev/disk") {
                    let _ = self
                        .cleanup_run_mounts(
                            secret_tmpfs_mount.as_deref(),
                            &secret_symlinks,
                            &mounted_cache_links,
                        )
                        .await;
                    self.unmount_bind_apfs_roots(&mounted_bind_apfs_roots).await;
                    bail!(
                        "failed to resolve VirtIO-BLK device for disk mount '{id}' (serial='{serial}'): {:?}",
                        resp.error
                    );
                }
                disk_env_vars.push((RunMount::disk_env_var(id), dev_path));
            }
        }

        let (cmd, args) = match &op.command {
            RunCommand::Shell { script, shell } => {
                let mut argv = shell.clone();
                let exe = if argv.is_empty() {
                    "/bin/sh".to_string()
                } else {
                    argv.remove(0)
                };
                argv.push(script.clone());
                (exe, argv)
            }
            RunCommand::Exec { argv } => {
                let exe = argv
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "/bin/sh".to_string());
                let rest = argv.iter().skip(1).cloned().collect();
                (exe, rest)
            }
        };

        let mut env_vec: Vec<(String, String)> = ctx
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        env_vec.extend(disk_env_vars);
        let params = AgentExecStreamParams {
            cmd,
            args,
            env: env_vec,
            workdir: Some(ctx.workdir.clone()),
            user: ctx.user.clone(),
            stdin: false,
            tty: false,
            cols: None,
            rows: None,
            detach: false,
            timeout_secs: op.timeout_secs,
            cancel_on_disconnect: true,
            isolation: None,
        };

        let step_airgapped = op.network == crate::plan::RunNetworkMode::None;
        if step_airgapped {
            if let Err(e) = self
                .provider
                .set_build_vm_airgapped(&self.vm.vm_id, true)
                .await
            {
                let _ = self
                    .cleanup_run_mounts(
                        secret_tmpfs_mount.as_deref(),
                        &secret_symlinks,
                        &mounted_cache_links,
                    )
                    .await;
                return Err(e.context("enable per-RUN --network=none isolation on build VM"));
            }
        } else if !self.dns_ready {
            // Wait up to 8s once per booted build VM for macOS `configd` to publish DNS into
            // `SCDynamicStore` (0ms fast-pass on static Manual Minimal images; absorbs DHCP lag
            // on Stock images so Dockerfiles never need manual curl retry loops).
            let dns_wait = r#"if [ -x /usr/sbin/scutil ]; then
  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32; do
    /usr/sbin/scutil --dns 2>/dev/null | /usr/bin/grep -q 'nameserver\[0\]' && exit 0
    /bin/sleep 0.25
  done
fi
exit 0"#;
            let _ = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/sh",
                    "args": ["-c", dns_wait],
                }))
                .await;
            self.dns_ready = true;
        }

        let run_res = self
            .agent
            .exec_stream(&params, ctx.step_index, observer, cancel)
            .await;

        if step_airgapped {
            let _ = self
                .provider
                .set_build_vm_airgapped(&self.vm.vm_id, false)
                .await;
        }

        // Unconditionally unmount RAM secret tmpfs, temporary APFS bind volumes & strip temporary symlinks!
        let _ = self
            .cleanup_run_mounts(
                secret_tmpfs_mount.as_deref(),
                &secret_symlinks,
                &mounted_cache_links,
            )
            .await;
        self.unmount_bind_apfs_roots(&mounted_bind_apfs_roots).await;

        run_res
    }

    async fn export_stage_files(
        &mut self,
        guest_paths: &[String],
        host_dest_dir: &Path,
    ) -> Result<()> {
        // Isolate each exported guest path inside its own `p{idx}/` directory so distinct source
        // paths sharing a basename (e.g. `/a/foo` and `/b/foo`) never overwrite each other.
        for (idx, gp) in guest_paths.iter().enumerate() {
            let slot_dir = host_dest_dir.join(format!("p{idx}"));
            self.agent.download_path(gp, &slot_dir).await?;
        }
        Ok(())
    }

    async fn commit_layer(
        &mut self,
        blob_store: &BlobStore,
        opts: CommitLayerOpts,
    ) -> Result<CommittedLayer> {
        self.step_counter += 1;
        let scratch_layer = self
            .vm
            .scratch_dir
            .join(format!("step-{:03}.obd", self.step_counter));
        let _ = std::fs::remove_file(&scratch_layer);

        // Flush guest filesystem buffers (writable `/System/Volumes/Data` + any mounted cache volumes).
        // Match Docker semantics: NEVER silently wipe `/tmp` or `/Library/Caches` (`clean_caches: false`);
        // users control cleanup explicitly in Dockerfile `RUN` instructions or via `--mount=type=cache`.
        let mut quiesce_paths = vec!["/System/Volumes/Data".to_string()];
        if opts.final_clean {
            for mp in self.vm.cache_mounts.values() {
                if !quiesce_paths.contains(mp) {
                    quiesce_paths.push(mp.clone());
                }
            }
        }
        self.agent
            .quiesce_fs(&AgentQuiesceFsParams {
                paths: quiesce_paths,
                clean_caches: false,
                trim: opts.final_clean && !opts.skip_root_seal,
                trim_ubc: false,
            })
            .await?;

        if opts.final_clean {
            // Capture final Warm Builder Snapshot BEFORE Poweroff (all earlier intermediate layers
            // were already repointed to durable `blobs/sha256/<hex>` paths!).
            let builder_snapshot_id = self.save_builder_snapshot_if_requested(&opts).await;

            // Final clean seal: `/sbin/halt` (no `-q`) -> XNU `vfs_unmountall` + `PSCI_SYSTEM_OFF`
            // -> `nai-vmm` flushes root/aux/data disks & exits 0 -> `seal_upper_offline`!
            // Fail closed if poweroff times out rather than sealing a mid-shutdown dirty APFS state.
            self.agent
                .poweroff(self.poweroff_timeout.as_secs())
                .await
                .context("request clean guest halt before final layer seal")?;
            let clean_exit = self
                .provider
                .wait_vm_clean_exit(&self.vm.vm_id, self.vm.pid, self.poweroff_timeout)
                .await?;
            if !clean_exit {
                bail!(
                    "build VM '{}' did not complete clean halt within {}s; refusing to seal mid-shutdown dirty APFS layer (override timeout via NAI_BUILD_POWEROFF_TIMEOUT_SECS)",
                    self.vm.vm_id,
                    self.poweroff_timeout.as_secs()
                );
            }

            self.powered_off = true;
            // Optionally capture the VM's flushed `aux.raw` (NVRAM / LocalPolicy edits) into BlobStore.
            let captured_aux = if opts.capture_aux {
                let aux_raw = self.vm.aux_raw_path.as_ref().ok_or_else(|| {
                    anyhow!(
                        "capture_aux requested for build VM '{}', but VM has no aux_raw_path configured",
                        self.vm.vm_id
                    )
                })?;
                let meta = std::fs::symlink_metadata(aux_raw).with_context(|| {
                    format!(
                        "capture_aux requested for build VM '{}', but exported aux bundle '{}' is missing",
                        self.vm.vm_id,
                        aux_raw.display()
                    )
                })?;
                if !meta.file_type().is_file() {
                    bail!(
                        "capture_aux requested for build VM '{}', but '{}' is not a regular file",
                        self.vm.vm_id,
                        aux_raw.display()
                    );
                }
                let (aux_digest, _sz, aux_blob) =
                    blob_store.ingest_copy_or_existing(aux_raw, None)?;
                Some((aux_digest, aux_blob))
            } else {
                None
            };

            if opts.skip_root_seal {
                return Ok(CommittedLayer {
                    empty: true,
                    digest: None,
                    size_bytes: 0,
                    blob_path: None,
                    builder_snapshot_id,
                    host_abi: Some(self.provider.host_abi()),
                    captured_aux,
                });
            }

            let comp = opts.compression.clone();
            let upper_dir = self.vm.upper_dir.clone();
            let dst = scratch_layer.clone();
            let seal_res =
                tokio::task::spawn_blocking(move || seal_upper_offline(&upper_dir, &dst, &comp))
                    .await??;
            return match seal_res {
                SealResult::Empty => Ok(CommittedLayer {
                    empty: true,
                    digest: None,
                    size_bytes: 0,
                    blob_path: None,
                    builder_snapshot_id,
                    host_abi: Some(self.provider.host_abi()),
                    captured_aux,
                }),
                SealResult::Sealed { path, sha256, .. } => {
                    let (digest, size_bytes, blob_path) =
                        blob_store.ingest_file(&path, Some(&sha256))?;
                    Ok(CommittedLayer {
                        empty: false,
                        digest: Some(digest),
                        size_bytes,
                        blob_path: Some(blob_path),
                        builder_snapshot_id,
                        host_abi: Some(self.provider.host_abi()),
                        captured_aux,
                    })
                }
            };
        }

        // Intermediate live seal:
        // 1. Seal active upper -> scratch_layer and restack empty upper;
        // 2. Ingest scratch_layer into durable immutable `blobs/sha256/<hex>`;
        // 3. Repoint `nai-vmm`'s recorded lower_layer path from ephemeral `scratch_layer` to `blob_path`;
        // 4. ONLY THEN capture Warm Builder Snapshot so `manifest.json`'s `base_lower_layers`
        //    references permanent `blobs/sha256/<hex>` paths that survive build VM teardown!
        let rpc_resp = self
            .vmm
            .seal_layer(&scratch_layer, &opts.compression)
            .await?;
        if rpc_resp.empty || !rpc_resp.sealed {
            let builder_snapshot_id = self.save_builder_snapshot_if_requested(&opts).await;
            return Ok(CommittedLayer {
                empty: true,
                digest: None,
                size_bytes: 0,
                blob_path: None,
                builder_snapshot_id,
                host_abi: Some(self.provider.host_abi()),
                captured_aux: None,
            });
        }
        let (digest, size_bytes, blob_path) =
            blob_store.ingest_file(&scratch_layer, rpc_resp.sha256.as_deref())?;
        if let Err(e) = self
            .vmm
            .repoint_lower_layer(&scratch_layer, &blob_path)
            .await
        {
            tracing::warn!(
                vm_id = %self.vm.vm_id,
                old = %scratch_layer.display(),
                new = %blob_path.display(),
                error = %e,
                "failed to repoint sealed lower layer path in nai-vmm"
            );
        }
        let builder_snapshot_id = self.save_builder_snapshot_if_requested(&opts).await;
        Ok(CommittedLayer {
            empty: false,
            digest: Some(digest),
            size_bytes,
            blob_path: Some(blob_path),
            builder_snapshot_id,
            host_abi: Some(self.provider.host_abi()),
            captured_aux: None,
        })
    }

    async fn finish(self: Box<Self>, keep_vm: bool) -> Result<Option<String>> {
        if !keep_vm {
            let _ = self.provider.commit_cache_volumes(&self.vm.vm_id).await;
        }
        let vm_id = self.vm.vm_id.clone();
        self.provider.destroy_build_vm(&vm_id, keep_vm).await?;
        Ok(if keep_vm { Some(vm_id) } else { None })
    }
}

#[cfg(test)]
mod apfs_script_tests {
    use super::*;

    #[test]
    fn apfs_bind_and_copy_scripts_pass_posix_sh_syntax_check() {
        let bind_sh = build_guest_apfs_bind_script(
            "bind-stg-0",
            "/tmp/.nai-bind-apfs-bind-stg-0",
            "Library/Developer/CommandLineTools",
            "/tmp/clt",
            "/tmp",
            "/tmp/clt.nai-bind-orig-1",
        );
        let copy_single = build_guest_apfs_copy_script(
            "bind-stg-0",
            "/tmp/.nai-copy-apfs-bind-stg-0-1",
            &["/Library/Developer/CommandLineTools".to_string()],
            "/Library/Developer/CommandLineTools",
            Some("nai:admin"),
            Some("0644"),
            true,
        );
        let copy_multi = build_guest_apfs_copy_script(
            "bind-stg-0",
            "/tmp/.nai-copy-apfs-bind-stg-0-2",
            &[
                "/Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.plist"
                    .to_string(),
                "/Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.bom"
                    .to_string(),
            ],
            "/Library/Apple/System/Library/Receipts/",
            None,
            None,
            false,
        );

        assert!(copy_single.contains("/usr/bin/ditto --"));
        assert!(copy_single.contains("trap cleanup_apfs_copy EXIT"));
        assert!(copy_single.contains("/usr/sbin/chown -Rh -- 'nai:admin'"));
        assert!(copy_single.contains("'0755'")); // effective_dir_mode("0644") -> "0755"
        assert!(copy_single.contains("com.apple.quarantine"));
        assert!(copy_multi.contains("ITEM_NAME="));

        for (label, script) in [
            ("bind", bind_sh),
            ("copy_single", copy_single),
            ("copy_multi", copy_multi),
        ] {
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-n")
                .stdin(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn /bin/sh -n");
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{label} script failed /bin/sh -n: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
