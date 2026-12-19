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
    AgentPathStat, AgentQuiesceFsParams, AgentStreamTag, BuildEvent, ImageKind, ResumeContext,
    RootfsFsKind, AGENT_FRAME_HEADER_LEN, NAI_AGENT_PROTOCOL_VERSION,
};
use nai_storage::{seal_upper_offline, SealResult};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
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
    /// and quarantine removal.
    pub async fn upload_staged_dir(
        &self,
        staged_host_dir: &Path,
        dest_dir: &str,
        unpack_single_archive: Option<&Path>,
        chown: Option<&str>,
        chmod: Option<&str>,
        strip_quarantine: bool,
    ) -> Result<()> {
        // Ensure destination directory exists in guest.
        let mkdir_resp = self
            .rpc_json(&serde_json::json!({
                "op": "exec",
                "cmd": "/bin/mkdir",
                "args": ["-p", dest_dir],
            }))
            .await?;
        if !mkdir_resp.ok {
            bail!("guest mkdir -p '{dest_dir}' failed: {:?}", mkdir_resp.error);
        }

        // Pack tar bytes from staged_host_dir (or read archive directly for ADD unpack).
        let tar_bytes = if let Some(archive_path) = unpack_single_archive {
            // Re-tar via BSD tar `-xf` inside guest by streaming archive bytes through tar `-C dest -xpf -`
            // Actually `cp_upload` invokes `/usr/bin/tar -C dest -xp -f -` which handles tar, gzip, bzip2, xz automatically!
            std::fs::read(archive_path)
                .with_context(|| format!("read archive '{}'", archive_path.display()))?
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
            let mut tar_cmd = std::process::Command::new("/usr/bin/tar");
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
            let out = tar_cmd.output().context("spawn host /usr/bin/tar for cp_upload")?;
            if !out.status.success() {
                bail!(
                    "host tar pack failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            out.stdout
        };

        let mut stream = self.connect().await?;
        let req = serde_json::json!({
            "op": "cp_upload",
            "dest_dir": dest_dir,
            "archive": true,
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

        br.get_mut().write_all(&tar_bytes).await?;
        br.get_mut().shutdown().await?;

        let mut done_line = String::new();
        br.read_line(&mut done_line).await?;
        let done: AgentRespLine = serde_json::from_str(done_line.trim())?;
        if !done.ok {
            bail!("cp_upload extract failed: {:?}", done.error);
        }

        // Apply optional chown / chmod / quarantine stripping cleanly inside guest.
        if let Some(owner) = chown {
            let r = self
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/usr/sbin/chown",
                    "args": ["-Rh", owner, dest_dir],
                }))
                .await?;
            if !r.ok {
                bail!("guest chown '{owner}' on '{dest_dir}' failed: {:?}", r.error);
            }
        }
        if let Some(mode) = chmod {
            let r = self
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/chmod",
                    "args": ["-R", mode, dest_dir],
                }))
                .await?;
            if !r.ok {
                bail!("guest chmod '{mode}' on '{dest_dir}' failed: {:?}", r.error);
            }
        }
        if strip_quarantine {
            let _ = self
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/usr/bin/xattr",
                    "args": ["-dr", "com.apple.quarantine", dest_dir],
                }))
                .await;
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
            bail!(
                "cp_download '{}' failed: {:?}",
                guest_path,
                hdr.error
            );
        }
        let mut tar_bytes = Vec::new();
        br.read_to_end(&mut tar_bytes).await?;

        let mut child = std::process::Command::new("/usr/bin/tar")
            .arg("-C")
            .arg(host_dest_dir)
            .arg("-xpf")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn host /usr/bin/tar to extract stage artifact")?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(&tar_bytes)?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "extract stage artifact '{}' failed: {}",
                guest_path,
                String::from_utf8_lossy(&out.stderr).trim()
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

    pub async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value> {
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
        Ok(resp.get("result").cloned().unwrap_or(serde_json::Value::Null))
    }

    pub async fn seal_layer(
        &self,
        dest_path: &Path,
        compression: &str,
    ) -> Result<SealLayerRpcResp> {
        let val = self
            .call(
                "seal_layer",
                serde_json::json!({
                    "dest_path": dest_path.display().to_string(),
                    "compression": compression,
                }),
            )
            .await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn save_snapshot(&self, snap_dir: &Path, snap_id: &str) -> Result<serde_json::Value> {
        self.call(
            "save_snapshot",
            serde_json::json!({
                "snapshot_dir": snap_dir.display().to_string(),
                "snapshot_id": snap_id,
                "mode": "cow",
            }),
        )
        .await
    }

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
    /// Directory where intermediate sealed layers are staged before `BlobStore::ingest_file`.
    pub scratch_dir: PathBuf,
    /// Optional reserved `virtio-fs` slot index + guest mount path for fast host-local `COPY`.
    pub virtiofs_slot: Option<(usize, String)>,
    /// True when started via COW fork from a Warm Builder Snapshot (requires `ApplyResume`).
    pub forked_from_snapshot: bool,
    /// Optional cache volume mount map (`cache_id -> guest_mount_path`) attached as `virtio-blk`.
    pub cache_mounts: HashMap<String, String>,
}

/// Host VM supervisor bridge implemented by `nai-manager` so `Stage1VmExecutor` can spawn, fork,
/// checkpoint, and destroy real `nai-vmm` processes.
#[async_trait]
pub trait VmRuntimeProvider: Send + Sync {
    fn host_abi(&self) -> String;
    fn data_dir(&self) -> PathBuf;

    /// Spawn (or COW-fork from `req.warm_snapshot_id`) a build VM and return its control handles.
    async fn start_build_vm(&self, req: &SessionStartReq) -> Result<LiveBuildVm>;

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
        Self {
            provider,
            agent_ready_timeout: Duration::from_secs(180),
            poweroff_timeout: Duration::from_secs(8),
        }
    }
}

#[async_trait]
impl BuildExecutor for Stage1VmExecutor {
    fn rootfs_fs(&self) -> RootfsFsKind {
        RootfsFsKind::Apfs
    }

    fn image_kind(&self) -> ImageKind {
        ImageKind::Macos
    }

    fn host_abi(&self) -> String {
        self.provider.host_abi()
    }

    async fn start_session(
        &self,
        req: SessionStartReq,
        cancel: CancellationToken,
    ) -> Result<Box<dyn BuildSession>> {
        let vm = self.provider.start_build_vm(&req).await?;
        let agent = AgentV2Client::new(vm.agent_endpoint.clone());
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
        let vmm = VmmControlClient::new(vm.control_sock.clone());
        Ok(Box::new(Stage1VmSession {
            provider: Arc::clone(&self.provider),
            vm,
            agent,
            vmm,
            poweroff_timeout: self.poweroff_timeout,
            powered_off: false,
            step_counter: 0,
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
}

#[async_trait]
impl BuildSession for Stage1VmSession {
    fn vm_id(&self) -> Option<String> {
        Some(self.vm.vm_id.clone())
    }

    async fn apply_copy(
        &mut self,
        op: &CopyOp,
        staged_host_dir: &Path,
        _ctx: &StepExecCtx,
    ) -> Result<()> {
        // Optional fast path: if a `virtio-fs` slot is reserved, rebind -> copy_from_path -> ALWAYS unbind!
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
            let files: Vec<_> = std::fs::read_dir(staged_host_dir)?
                .flatten()
                .collect();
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

        self.agent
            .upload_staged_dir(
                staged_host_dir,
                if dest_dir.is_empty() { "/" } else { &dest_dir },
                unpack_archive_file.as_deref(),
                op.chown.as_deref(),
                op.chmod.as_deref(),
                op.strip_quarantine,
            )
            .await
    }

    async fn apply_run(
        &mut self,
        op: &RunOp,
        ctx: &StepExecCtx,
        observer: &dyn BuildObserver,
        cancel: CancellationToken,
    ) -> Result<RunOutcome> {
        // Materialize ephemeral `--mount=type=secret` files right before RUN and unconditionally
        // shred & delete them immediately after RUN finishes!
        let mut mounted_secret_paths: Vec<String> = Vec::new();
        let mut pre_commands: Vec<String> = Vec::new();

        for mount in &op.mounts {
            match mount {
                RunMount::Secret {
                    id,
                    target,
                    mode,
                    required,
                } => {
                    let Some(secret_bytes) = ctx.secrets.get(id) else {
                        if *required {
                            bail!("required build secret '{id}' was not provided");
                        }
                        continue;
                    };
                    let tmp_host = tempfile::tempdir()?;
                    let target_path = Path::new(target);
                    let fname = target_path
                        .file_name()
                        .ok_or_else(|| anyhow!("invalid secret target '{target}'"))?
                        .to_string_lossy()
                        .into_owned();
                    let parent = target_path
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/".to_string());
                    std::fs::write(tmp_host.path().join(&fname), secret_bytes)?;
                    self.agent
                        .upload_staged_dir(
                            tmp_host.path(),
                            &parent,
                            None,
                            None,
                            Some(mode),
                            false,
                        )
                        .await?;
                    mounted_secret_paths.push(target.clone());
                }
                RunMount::Cache { id, target, .. } => {
                    if let Some(guest_vol_mount) = self.vm.cache_mounts.get(id) {
                        // Bind/symlink cache volume path into requested target directory.
                        pre_commands.push(format!(
                            "mkdir -p '{}' '{}' && if [ ! -L '{}' ]; then rm -rf '{}' && ln -s '{}' '{}'; fi",
                            guest_vol_mount,
                            Path::new(target).parent().map(|p| p.display().to_string()).unwrap_or_else(|| "/".to_string()),
                            target,
                            target,
                            guest_vol_mount,
                            target
                        ));
                    } else {
                        // Fallback if no external volume was pre-attached: ensure target directory exists.
                        pre_commands.push(format!("mkdir -p '{target}'"));
                    }
                }
            }
        }

        let (cmd, args) = match &op.command {
            RunCommand::Shell { script, shell } => {
                let full_script = if pre_commands.is_empty() {
                    script.clone()
                } else {
                    format!("{}\n{}", pre_commands.join(" && "), script)
                };
                let mut argv = shell.clone();
                let exe = if argv.is_empty() {
                    "/bin/sh".to_string()
                } else {
                    argv.remove(0)
                };
                argv.push(full_script);
                (exe, argv)
            }
            RunCommand::Exec { argv } => {
                if !pre_commands.is_empty() {
                    let _ = self
                        .agent
                        .rpc_json(&serde_json::json!({
                            "op": "exec",
                            "cmd": "/bin/sh",
                            "args": ["-c", pre_commands.join(" && ")],
                        }))
                        .await;
                }
                let exe = argv.first().cloned().unwrap_or_else(|| "/bin/sh".to_string());
                let rest = argv.iter().skip(1).cloned().collect();
                (exe, rest)
            }
        };

        let env_vec: Vec<(String, String)> =
            ctx.env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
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

        let run_res = self
            .agent
            .exec_stream(&params, ctx.step_index, observer, cancel)
            .await;

        // Unconditionally destroy ephemeral secret files immediately after RUN!
        for sec_path in &mounted_secret_paths {
            let _ = self
                .agent
                .rpc_json(&serde_json::json!({
                    "op": "exec",
                    "cmd": "/bin/rm",
                    "args": ["-f", sec_path],
                }))
                .await;
        }

        run_res
    }

    async fn export_stage_files(
        &mut self,
        guest_paths: &[String],
        host_dest_dir: &Path,
    ) -> Result<()> {
        for gp in guest_paths {
            self.agent.download_path(gp, host_dest_dir).await?;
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
            .join(format!("step-{:03}.zstd.obd", self.step_counter));
        let _ = std::fs::remove_file(&scratch_layer);

        // Flush guest filesystem buffers (including macOS writable `/System/Volumes/Data`) first!
        self.agent
            .quiesce_fs(&AgentQuiesceFsParams {
                paths: vec!["/System/Volumes/Data".to_string()],
                clean_caches: opts.final_clean,
                trim: opts.final_clean,
                trim_ubc: false,
            })
            .await?;

        // Optionally capture Warm Builder Snapshot BEFORE poweroff so next incremental build forks in ms!
        let mut builder_snapshot_id = None;
        if opts.save_builder_checkpoint && !self.powered_off {
            let short = opts
                .checkpoint_tag
                .as_deref()
                .unwrap_or("step")
                .chars()
                .take(12)
                .collect::<String>();
            let snap_id = format!("builder-{short}");
            let snap_dir = self.provider.data_dir().join("snapshots").join(&snap_id);
            if !snap_dir.exists() {
                if self.vmm.save_snapshot(&snap_dir, &snap_id).await.is_ok() {
                    if self
                        .provider
                        .register_builder_snapshot(&snap_id, &snap_dir, &self.vm.vm_id)
                        .await
                        .is_ok()
                    {
                        builder_snapshot_id = Some(snap_id);
                    }
                }
            } else {
                builder_snapshot_id = Some(snap_id);
            }
        }

        if opts.final_clean {
            // Final clean seal: Poweroff -> wait for PSCI_SYSTEM_OFF flush & exit 0 -> seal_upper_offline!
            let clean_exit = match self.agent.poweroff(self.poweroff_timeout.as_secs()).await {
                Ok(()) => self
                    .provider
                    .wait_vm_clean_exit(&self.vm.vm_id, self.vm.pid, self.poweroff_timeout)
                    .await
                    .unwrap_or(false),
                Err(_) => false,
            };

            if clean_exit {
                self.powered_off = true;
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
                    }),
                    SealResult::Sealed {
                        path,
                        sha256,
                        ..
                    } => {
                        let (digest, size_bytes, blob_path) =
                            blob_store.ingest_file(&path, Some(&sha256))?;
                        Ok(CommittedLayer {
                            empty: false,
                            digest: Some(digest),
                            size_bytes,
                            blob_path: Some(blob_path),
                            builder_snapshot_id,
                            host_abi: Some(self.provider.host_abi()),
                        })
                    }
                };
            }
            tracing::warn!(
                vm_id = %self.vm.vm_id,
                "guest poweroff timed out before final seal; falling back to online seal_layer"
            );
        }

        // Intermediate live seal (or fallback): pure-disk `seal_layer` Control RPC!
        let rpc_resp = self
            .vmm
            .seal_layer(&scratch_layer, &opts.compression)
            .await?;
        if rpc_resp.empty || !rpc_resp.sealed {
            return Ok(CommittedLayer {
                empty: true,
                digest: None,
                size_bytes: 0,
                blob_path: None,
                builder_snapshot_id,
                host_abi: Some(self.provider.host_abi()),
            });
        }
        let (digest, size_bytes, blob_path) =
            blob_store.ingest_file(&scratch_layer, rpc_resp.sha256.as_deref())?;
        Ok(CommittedLayer {
            empty: false,
            digest: Some(digest),
            size_bytes,
            blob_path: Some(blob_path),
            builder_snapshot_id,
            host_abi: Some(self.provider.host_abi()),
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
