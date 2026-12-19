//! Multi-Mac cluster agent for `nai-manager`:
//! - Apple Silicon host & UMA memory-pressure telemetry (`sysctl`, `statvfs`).
//! - Node-level `nai-storaged` integration (`ListCached`, `Stats`, `NotifyVmReady`, optional supervision).
//! - Dynamic cluster registration (`POST /v1/nodes/register`) and lease heartbeats (`POST /v1/nodes/heartbeat`).
//! - Outbound `yamux` reverse tunnel (`GET /internal/v1/tunnel/connect`, `Upgrade: nai-yamux/1`) for
//!   NAT / cross-DC Mac nodes, feeding multiplexed streams directly into `http_api::serve_yamux_server`.

use crate::http_api;
use crate::state::ManagerState;
use crate::yamux_mux::YamuxServer;
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONNECTION, HOST, UPGRADE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use nai_protocol::{MachineProfile, VmState};
use nai_storage::StorageDaemonClient;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

const TUNNEL_UPGRADE_PROTO: &str = "nai-yamux/1";

#[derive(Clone, Debug)]
pub(crate) struct ClusterJoinConfig {
    pub gateway_url: String,
    pub join_token: String,
    pub node_id: String,
    pub region: String,
    pub dc: String,
    pub advertise_endpoint: Option<String>,
    pub reverse_tunnel: bool,
    pub labels: HashMap<String, String>,
    pub max_vms: usize,
    pub gui_max_slots: usize,
}

impl ClusterJoinConfig {
    pub(crate) fn transport(&self) -> &'static str {
        if self.reverse_tunnel || self.advertise_endpoint.is_none() {
            "reverse-tunnel"
        } else {
            "direct"
        }
    }
}

// ---------------------------------------------------------------------------
// Wire models aligned with `services/pkg/model/types.go`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedLayerWire {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub digest: String,
    pub bytes_used: u64,
    pub total_bytes: u64,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnapshotSummaryWire {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub layer_digest: String,
    pub size_bytes: u64,
    pub committed: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct VmSummaryWire {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub image: String,
    pub vcpus: u32,
    pub memory_mb: u64,
    pub gui_enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub workload_kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct NodeCapacityWire {
    pub total_vcpus: usize,
    pub used_vcpus: usize,
    pub total_memory_mb: usize,
    pub free_memory_mb: usize,
    pub memory_pressure: String,
    pub disk_free_gb: usize,
    pub max_vms: usize,
    pub running_vms: usize,
    pub vm_starting_count: usize,
    pub gui_max_slots: usize,
    pub gui_used_slots: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storaged_used_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storaged_cap_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storaged_hit_ratio: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
struct RegisterNodeReq {
    node_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    join_token: String,
    hostname: String,
    arch: String,
    macos_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    region: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    dc: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    endpoint: String,
    transport: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    labels: HashMap<String, String>,
    capacity: NodeCapacityWire,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cached_layers: Vec<CachedLayerWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    local_snapshots: Vec<SnapshotSummaryWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vms: Vec<VmSummaryWire>,
}

#[derive(Debug, Clone, Deserialize)]
struct RegisterNodeResp {
    node_id: String,
    node_token: String,
    #[serde(default = "default_hb_interval")]
    heartbeat_interval_sec: u64,
    #[serde(default)]
    lease_ttl_sec: u64,
    #[serde(default)]
    transport: String,
}

fn default_hb_interval() -> u64 {
    5
}

#[derive(Debug, Clone, Serialize)]
struct HeartbeatReq {
    node_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    node_token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    endpoint: String,
    transport: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    labels: HashMap<String, String>,
    capacity: NodeCapacityWire,
    cached_layers: Vec<CachedLayerWire>,
    local_snapshots: Vec<SnapshotSummaryWire>,
    vms: Vec<VmSummaryWire>,
    tunnel_connected: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct HeartbeatResp {
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    state: String,
}

// ---------------------------------------------------------------------------
// Gateway URL parsing & HTTP/1.1 client helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedGatewayUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
    pub base_url: String,
}

impl ParsedGatewayUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("http://") {
            ("http".to_string(), r, 80u16)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            ("https".to_string(), r, 443u16)
        } else {
            bail!("gateway URL must start with http:// or https:// (got '{raw}')");
        };

        let (authority, path_part) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            bail!("empty host in gateway URL '{raw}'");
        }

        let (host, port) = if let Some(after_lbracket) = authority.strip_prefix('[') {
            let (ipv6, tail) = after_lbracket
                .split_once(']')
                .ok_or_else(|| anyhow!("invalid IPv6 host in '{raw}'"))?;
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .with_context(|| format!("invalid port in '{raw}'"))?
            } else if tail.is_empty() {
                default_port
            } else {
                bail!("invalid authority '{authority}' in '{raw}'");
            };
            (ipv6.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .with_context(|| format!("invalid port in '{raw}'"))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), default_port)
        };

        let host_header = if host.contains(':') {
            format!("[{host}]:{port}")
        } else if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        Ok(Self {
            scheme,
            host,
            port,
            host_header,
            base_path: path_part,
            base_url: trimmed.to_string(),
        })
    }

    pub(crate) fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_string()
        } else {
            format!("{}{}", self.base_path, suffix)
        }
    }

    pub(crate) fn url(&self, suffix: &str) -> String {
        format!("{}{}", self.base_url, suffix)
    }
}

async fn http_post_json<T: Serialize>(
    client: &reqwest::Client,
    base: &ParsedGatewayUrl,
    path: &str,
    bearer_token: Option<&str>,
    body: &T,
) -> Result<(u16, Vec<u8>)> {
    let mut req = client.post(base.url(path)).json(body);
    if let Some(tok) = bearer_token {
        if !tok.is_empty() {
            req = req.bearer_auth(tok);
        }
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("POST {}", base.url(path)))?;
    let status = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .await
        .context("read gateway HTTP response body")?
        .to_vec();
    Ok((status, bytes))
}

// ---------------------------------------------------------------------------
// Apple Silicon host & UMA memory-pressure telemetry
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &str) -> Option<u64> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut val64: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            (&mut val64 as *mut u64).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        if size == 4 {
            return Some((val64 as u32) as u64);
        }
        return Some(val64);
    }
    None
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut size: usize = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf).ok()
}

pub(crate) fn host_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "mac-node".to_string()
}

pub(crate) fn host_macos_version() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(v) = sysctl_string("kern.osproductversion") {
            return v;
        }
    }
    std::env::consts::OS.to_string()
}

pub(crate) fn host_total_vcpus() -> usize {
    #[cfg(target_os = "macos")]
    {
        if let Some(n) = sysctl_u64("hw.ncpu") {
            if n > 0 {
                return n as usize;
            }
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
}

pub(crate) fn host_total_memory_mb() -> usize {
    #[cfg(target_os = "macos")]
    {
        if let Some(bytes) = sysctl_u64("hw.memsize") {
            if bytes > 0 {
                return (bytes / (1024 * 1024)) as usize;
            }
        }
    }
    16384
}

pub(crate) fn host_memory_pressure() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        // macOS `kern.memorystatus_vm_pressure_level`:
        // 1 = NORMAL, 2 = WARN, 4 = CRITICAL
        if let Some(level) = sysctl_u64("kern.memorystatus_vm_pressure_level") {
            return match level {
                4.. => "critical",
                2..=3 => "warn",
                _ => "normal",
            };
        }
    }
    "normal"
}

pub(crate) fn disk_free_gb(path: &Path) -> usize {
    let Ok(c_path) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return 0;
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return 0;
    }
    let avail = (stat.f_bavail as u128).saturating_mul(stat.f_frsize as u128);
    (avail / (1024 * 1024 * 1024)) as usize
}

// ---------------------------------------------------------------------------
// `nai-storaged` supervision & telemetry helpers
// ---------------------------------------------------------------------------

/// Guard that terminates a managed `nai-storaged` child process on drop.
pub(crate) struct StoragedGuard {
    child: Option<Child>,
}

impl Drop for StoragedGuard {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Optionally spawn and supervise a sibling `nai-storaged` daemon if `sock_path` is not yet live.
pub(crate) async fn ensure_storaged_running(
    data_dir: &Path,
    sock_path: &Path,
    storaged_bin: &Path,
) -> Result<StoragedGuard> {
    if sock_path.exists() {
        if let Ok(Ok(client)) = tokio::time::timeout(
            Duration::from_secs(1),
            StorageDaemonClient::connect(sock_path),
        )
        .await
        {
            if client.ping().await.is_ok() {
                tracing::info!(
                    socket = %sock_path.display(),
                    "reusing existing node-level nai-storaged"
                );
                return Ok(StoragedGuard { child: None });
            }
        }
    }

    let log_path = data_dir.join("storaged.log");
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let child = Command::new(storaged_bin)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .with_context(|| format!("spawn nai-storaged ({})", storaged_bin.display()))?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if sock_path.exists() {
            if let Ok(Ok(client)) = tokio::time::timeout(
                Duration::from_millis(500),
                StorageDaemonClient::connect(sock_path),
            )
            .await
            {
                if client.ping().await.is_ok() {
                    tracing::info!(
                        socket = %sock_path.display(),
                        pid = child.id(),
                        "supervised node-level nai-storaged ready"
                    );
                    return Ok(StoragedGuard { child: Some(child) });
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    bail!(
        "spawned nai-storaged ({}) but {} did not respond within 5s (check {})",
        storaged_bin.display(),
        sock_path.display(),
        log_path.display()
    );
}

/// Query cached remote layer keys and pool stats from `nai-storaged` (best-effort).
pub(crate) async fn query_storaged_inventory(
    sock_path: &Path,
) -> (Vec<CachedLayerWire>, Option<(f64, f64, f64)>) {
    if !sock_path.exists() {
        return (Vec::new(), None);
    }
    let Ok(Ok(client)) =
        tokio::time::timeout(Duration::from_secs(2), StorageDaemonClient::connect(sock_path)).await
    else {
        return (Vec::new(), None);
    };

    let cached_layers = match tokio::time::timeout(Duration::from_secs(2), client.list_cached()).await {
        Ok(Ok(entries)) => entries
            .into_iter()
            .map(|e| CachedLayerWire {
                key: e.key,
                digest: e.digest.unwrap_or_default(),
                bytes_used: e.bytes_used,
                total_bytes: e.total_bytes,
                complete: e.complete,
            })
            .collect(),
        _ => Vec::new(),
    };

    let stats_tuple = match tokio::time::timeout(Duration::from_secs(2), client.stats()).await {
        Ok(Ok(st)) => {
            let gib = (1024.0 * 1024.0 * 1024.0) as f64;
            let used_gb = (st.bytes_used as f64) / gib;
            let cap_gb = (st.capacity_bytes as f64) / gib;
            let total_ops = st.cache_hits.saturating_add(st.cache_misses);
            let hit_ratio = if total_ops > 0 {
                (st.cache_hits as f64) / (total_ops as f64)
            } else {
                0.0
            };
            Some((used_gb, cap_gb, hit_ratio))
        }
        _ => None,
    };

    (cached_layers, stats_tuple)
}

/// Notify `nai-storaged` that VM `device_key` has booted so `download_gate` releases background prefetch.
pub(crate) async fn notify_storaged_vm_ready(sock_path: &Path, device_key: &str) {
    if !sock_path.exists() {
        return;
    }
    if let Ok(Ok(client)) =
        tokio::time::timeout(Duration::from_secs(2), StorageDaemonClient::connect(sock_path)).await
    {
        if let Err(e) = client.notify_vm_ready(device_key).await {
            tracing::debug!(
                vm_id = %device_key,
                error = %e,
                "nai-storaged notify_vm_ready returned error"
            );
        } else {
            tracing::debug!(
                vm_id = %device_key,
                "notified nai-storaged VM ready (QoS bk_download gate released)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Node inventory snapshot builder
// ---------------------------------------------------------------------------

async fn build_node_snapshot(
    state: &ManagerState,
    cfg: &ClusterJoinConfig,
) -> (
    NodeCapacityWire,
    Vec<CachedLayerWire>,
    Vec<SnapshotSummaryWire>,
    Vec<VmSummaryWire>,
) {
    state.reap_exited_children();

    let total_vcpus = host_total_vcpus();
    let total_memory_mb = host_total_memory_mb();
    let pressure = host_memory_pressure().to_string();
    let free_disk = disk_free_gb(&state.data_dir);

    let mut used_vcpus: usize = 0;
    let mut used_memory_mb: usize = 0;
    let mut running_vms: usize = 0;
    let mut gui_used_slots: usize = 0;
    let mut vm_summaries = Vec::new();

    {
        let vms = state.vms.lock();
        for p in vms.values() {
            let rec = ManagerState::normalized_vm_record(p);
            let active = matches!(rec.state, VmState::Running | VmState::Paused);
            let gui = matches!(rec.profile, MachineProfile::MacosGui);
            if active {
                running_vms += 1;
                used_vcpus = used_vcpus.saturating_add(rec.cpus as usize);
                used_memory_mb = used_memory_mb.saturating_add(rec.memory_mib as usize);
                if gui {
                    gui_used_slots += 1;
                }
            }
            let state_str = match rec.state {
                VmState::Created => "created",
                VmState::Running => "running",
                VmState::Paused => "paused",
                VmState::Stopped => "stopped",
                VmState::Failed => "failed",
            };
            vm_summaries.push(VmSummaryWire {
                id: rec.vm_id.clone(),
                name: rec.vm_id.clone(),
                state: state_str.to_string(),
                image: rec.image_id.clone().unwrap_or_default(),
                vcpus: rec.cpus,
                memory_mb: rec.memory_mib,
                gui_enabled: gui,
                workload_kind: "sandbox".to_string(),
                node_id: cfg.node_id.clone(),
            });
        }
    }

    // Reserve a modest host OS headroom slice so macOS kernel & desktop remain healthy while
    // keeping APFS file-cache RAM schedulable (pressure telemetry handles real host contention).
    let host_reserve_mb = (total_memory_mb / 8).min(4096);
    let free_memory_mb = total_memory_mb
        .saturating_sub(host_reserve_mb)
        .saturating_sub(used_memory_mb);

    let local_snapshots: Vec<SnapshotSummaryWire> = state
        .snapshots
        .list_published()
        .unwrap_or_default()
        .into_iter()
        .map(|s| SnapshotSummaryWire {
            id: s.snapshot_id.clone(),
            name: s.snapshot_id,
            layer_digest: String::new(),
            size_bytes: s.memory_bytes,
            committed: true,
            node_id: cfg.node_id.clone(),
        })
        .collect();

    let (cached_layers, storaged_stats) = match state.storaged_sock.as_deref() {
        Some(sock) => query_storaged_inventory(sock).await,
        None => {
            let default_sock = state.data_dir.join("storaged.sock");
            query_storaged_inventory(&default_sock).await
        }
    };

    let (storaged_used_gb, storaged_cap_gb, storaged_hit_ratio) = match storaged_stats {
        Some((u, c, h)) => (Some(u), Some(c), Some(h)),
        None => (None, None, None),
    };

    let capacity = NodeCapacityWire {
        total_vcpus,
        used_vcpus,
        total_memory_mb,
        free_memory_mb,
        memory_pressure: pressure,
        disk_free_gb: free_disk,
        max_vms: cfg.max_vms,
        running_vms,
        vm_starting_count: 0,
        gui_max_slots: cfg.gui_max_slots,
        gui_used_slots,
        storaged_used_gb,
        storaged_cap_gb,
        storaged_hit_ratio,
    };

    (capacity, cached_layers, local_snapshots, vm_summaries)
}

// ---------------------------------------------------------------------------
// Cluster Join + Heartbeat + Outbound Reverse Tunnel Agent
// ---------------------------------------------------------------------------

/// Spawn the background cluster agent that registers this Mac node with `nai-gateway`,
/// maintains an outbound `yamux` reverse tunnel (when configured), and streams periodic heartbeats.
pub(crate) fn spawn_cluster_agent(
    state: Arc<ManagerState>,
    cfg: ClusterJoinConfig,
) -> Result<tokio::task::JoinHandle<()>> {
    let gw_url = ParsedGatewayUrl::parse(&cfg.gateway_url)?;
    if cfg.transport() == "reverse-tunnel" && gw_url.scheme == "https" {
        bail!(
            "outbound yamux reverse tunnel requires an http:// gateway URL or local TLS proxy (got '{}')",
            cfg.gateway_url
        );
    }
    let http_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .build()
        .context("build cluster HTTP client")?;
    let handle = tokio::spawn(async move {
        run_cluster_agent_loop(state, cfg, gw_url, http_client).await;
    });
    Ok(handle)
}

async fn run_cluster_agent_loop(
    state: Arc<ManagerState>,
    cfg: ClusterJoinConfig,
    gw_url: ParsedGatewayUrl,
    http_client: reqwest::Client,
) {
    let transport = cfg.transport().to_string();
    let shared_token: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let tunnel_connected = Arc::new(AtomicBool::new(false));
    let token_ready = Arc::new(tokio::sync::Notify::new());
    let tunnel_reauth = Arc::new(tokio::sync::Notify::new());

    // Spawn outbound reverse-tunnel worker if this node uses `reverse-tunnel`.
    let tunnel_handle = if transport == "reverse-tunnel" {
        let st = Arc::clone(&state);
        let url = gw_url.clone();
        let node_id = cfg.node_id.clone();
        let tok = Arc::clone(&shared_token);
        let conn_flag = Arc::clone(&tunnel_connected);
        let ready = Arc::clone(&token_ready);
        let reauth = Arc::clone(&tunnel_reauth);
        Some(tokio::spawn(async move {
            run_reverse_tunnel_loop(st, url, node_id, tok, conn_flag, ready, reauth).await;
        }))
    } else {
        None
    };

    // Registration + Heartbeat loop (automatically re-registers on 401/restart).
    let mut backoff_secs = 1u64;
    loop {
        let reg = match register_once(&http_client, &state, &cfg, &gw_url).await {
            Ok(resp) => {
                backoff_secs = 1;
                resp
            }
            Err(e) => {
                tracing::warn!(
                    gateway = %cfg.gateway_url,
                    node_id = %cfg.node_id,
                    retry_in_secs = backoff_secs,
                    error = %e,
                    "cluster node registration failed; retrying"
                );
                tokio::select! {
                    _ = state.shutdown.notified() => break,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(15);
                continue;
            }
        };

        {
            *shared_token.lock() = reg.node_token.clone();
        }
        token_ready.notify_waiters();
        tunnel_reauth.notify_waiters();

        let interval_secs = reg.heartbeat_interval_sec.clamp(1, 60);
        tracing::info!(
            node_id = %reg.node_id,
            transport = %reg.transport,
            heartbeat_interval_sec = interval_secs,
            lease_ttl_sec = reg.lease_ttl_sec,
            gateway = %cfg.gateway_url,
            "registered Mac node with nai cluster"
        );

        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate tick so heartbeat loop starts cleanly on the next period.
        ticker.tick().await;

        let need_reregister;
        loop {
            tokio::select! {
                _ = state.shutdown.notified() => {
                    need_reregister = false;
                    break;
                }
                _ = ticker.tick() => {
                    let token = shared_token.lock().clone();
                    let is_tun = tunnel_connected.load(Ordering::Relaxed);
                    match send_heartbeat(&http_client, &state, &cfg, &gw_url, &token, is_tun).await {
                        Ok(hb) => {
                            tracing::debug!(
                                node_id = %hb.node_id,
                                state = %hb.state,
                                tunnel_connected = is_tun,
                                "cluster heartbeat ok"
                            );
                        }
                        Err(HeartbeatError::Unauthorized(msg)) => {
                            tracing::warn!(
                                node_id = %cfg.node_id,
                                error = %msg,
                                "cluster heartbeat unauthorized (scheduler restarted?); re-registering"
                            );
                            need_reregister = true;
                            break;
                        }
                        Err(HeartbeatError::Transient(msg)) => {
                            tracing::warn!(
                                node_id = %cfg.node_id,
                                error = %msg,
                                "cluster heartbeat failed (will retry next interval)"
                            );
                        }
                    }
                }
            }
        }

        if !need_reregister {
            break;
        }
    }

    if let Some(h) = tunnel_handle {
        h.abort();
    }
}

async fn register_once(
    http_client: &reqwest::Client,
    state: &ManagerState,
    cfg: &ClusterJoinConfig,
    gw_url: &ParsedGatewayUrl,
) -> Result<RegisterNodeResp> {
    let (capacity, cached_layers, local_snapshots, vms) = build_node_snapshot(state, cfg).await;
    let req = RegisterNodeReq {
        node_id: cfg.node_id.clone(),
        join_token: cfg.join_token.clone(),
        hostname: host_hostname(),
        arch: std::env::consts::ARCH.to_string(),
        macos_version: host_macos_version(),
        region: cfg.region.clone(),
        dc: cfg.dc.clone(),
        endpoint: cfg.advertise_endpoint.clone().unwrap_or_default(),
        transport: cfg.transport().to_string(),
        labels: cfg.labels.clone(),
        capacity,
        cached_layers,
        local_snapshots,
        vms,
    };

    let bearer = (!cfg.join_token.is_empty()).then_some(cfg.join_token.as_str());
    let (status, body) =
        http_post_json(http_client, gw_url, "/v1/nodes/register", bearer, &req).await?;
    if !(200..300).contains(&status) {
        bail!(
            "HTTP {} from POST /v1/nodes/register: {}",
            status,
            String::from_utf8_lossy(&body).trim()
        );
    }
    let resp: RegisterNodeResp =
        serde_json::from_slice(&body).context("parse RegisterNodeResponse")?;
    Ok(resp)
}

enum HeartbeatError {
    Unauthorized(String),
    Transient(String),
}

async fn send_heartbeat(
    http_client: &reqwest::Client,
    state: &ManagerState,
    cfg: &ClusterJoinConfig,
    gw_url: &ParsedGatewayUrl,
    node_token: &str,
    tunnel_connected: bool,
) -> std::result::Result<HeartbeatResp, HeartbeatError> {
    let (capacity, cached_layers, local_snapshots, vms) = build_node_snapshot(state, cfg).await;
    let req = HeartbeatReq {
        node_id: cfg.node_id.clone(),
        node_token: node_token.to_string(),
        endpoint: cfg.advertise_endpoint.clone().unwrap_or_default(),
        transport: cfg.transport().to_string(),
        labels: cfg.labels.clone(),
        capacity,
        cached_layers,
        local_snapshots,
        vms,
        tunnel_connected,
    };

    let bearer = (!node_token.is_empty()).then_some(node_token);
    let (status, body) = http_post_json(http_client, gw_url, "/v1/nodes/heartbeat", bearer, &req)
        .await
        .map_err(|e| HeartbeatError::Transient(format!("{e:#}")))?;

    if status == 401 || status == 404 {
        return Err(HeartbeatError::Unauthorized(format!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        )));
    }
    if !(200..300).contains(&status) {
        return Err(HeartbeatError::Transient(format!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        )));
    }
    serde_json::from_slice(&body)
        .map_err(|e| HeartbeatError::Transient(format!("parse HeartbeatResponse: {e}")))
}

async fn run_reverse_tunnel_loop(
    state: Arc<ManagerState>,
    gw_url: ParsedGatewayUrl,
    node_id: String,
    shared_token: Arc<Mutex<String>>,
    tunnel_connected: Arc<AtomicBool>,
    token_ready: Arc<tokio::sync::Notify>,
    tunnel_reauth: Arc<tokio::sync::Notify>,
) {
    // Wait until initial registration mints a node_token.
    loop {
        if !shared_token.lock().is_empty() {
            break;
        }
        tokio::select! {
            _ = state.shutdown.notified() => return,
            _ = token_ready.notified() => {}
        }
    }

    let mut backoff_secs = 1u64;
    loop {
        let token = shared_token.lock().clone();
        match connect_reverse_tunnel(&gw_url, &node_id, &token).await {
            Ok(server) => {
                backoff_secs = 1;
                tunnel_connected.store(true, Ordering::Relaxed);
                tracing::info!(
                    node_id = %node_id,
                    gateway = %gw_url.host_header,
                    "outbound yamux reverse tunnel established"
                );

                // Serve all multiplexed HTTP/1.1, SSE, WebSocket, and CONNECT streams via axum.
                let mut exited_by_shutdown = false;
                tokio::select! {
                    _ = http_api::serve_yamux_server(server, Arc::clone(&state)) => {}
                    _ = state.shutdown.notified() => {
                        exited_by_shutdown = true;
                    }
                }
                tunnel_connected.store(false, Ordering::Relaxed);
                if exited_by_shutdown {
                    return;
                }
                tracing::warn!(
                    node_id = %node_id,
                    "outbound yamux reverse tunnel closed; reconnecting"
                );
            }
            Err(e) => {
                tunnel_connected.store(false, Ordering::Relaxed);
                tracing::warn!(
                    node_id = %node_id,
                    gateway = %gw_url.host_header,
                    retry_in_secs = backoff_secs,
                    error = %e,
                    "reverse tunnel connect failed; retrying"
                );
                tokio::select! {
                    _ = state.shutdown.notified() => return,
                    _ = tunnel_reauth.notified() => {
                        backoff_secs = 1;
                        continue;
                    }
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(15);
            }
        }
    }
}

async fn connect_reverse_tunnel(
    gw_url: &ParsedGatewayUrl,
    node_id: &str,
    node_token: &str,
) -> Result<YamuxServer> {
    let addr = gw_url.connect_addr();
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .with_context(|| format!("connect timeout to tunnel gateway {addr}"))?
        .with_context(|| format!("connect to tunnel gateway {addr}"))?;
    let _ = stream.set_nodelay(true);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .context("HTTP/1.1 handshake for reverse tunnel")?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let req_path = gw_url.path("/internal/v1/tunnel/connect");
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(&req_path)
        .header(HOST, &gw_url.host_header)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, TUNNEL_UPGRADE_PROTO)
        .header("X-Nai-Node-Id", node_id);
    if !node_token.is_empty() {
        builder = builder.header(AUTHORIZATION, format!("Bearer {node_token}"));
    }
    let req = builder.body(Full::new(Bytes::new()))?;

    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .context("timeout waiting for reverse tunnel 101 Switching Protocols")?
        .context("send reverse tunnel upgrade request")?;

    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        bail!(
            "gateway rejected reverse tunnel upgrade with HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body).trim()
        );
    }

    let upgraded = hyper::upgrade::on(resp)
        .await
        .context("complete HTTP 101 upgrade for yamux reverse tunnel")?;
    Ok(YamuxServer::new(TokioIo::new(upgraded)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_gateway_url_variants() {
        let u = ParsedGatewayUrl::parse("http://127.0.0.1:8080/").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 8080);
        assert_eq!(u.host_header, "127.0.0.1:8080");
        assert_eq!(u.path("/v1/nodes/register"), "/v1/nodes/register");

        let u2 = ParsedGatewayUrl::parse("https://gw.example.com/api").unwrap();
        assert_eq!(u2.scheme, "https");
        assert_eq!(u2.port, 443);
        assert_eq!(u2.host_header, "gw.example.com");
        assert_eq!(u2.path("/v1/nodes/register"), "/api/v1/nodes/register");
        assert_eq!(
            u2.url("/v1/nodes/register"),
            "https://gw.example.com/api/v1/nodes/register"
        );

        let u3 = ParsedGatewayUrl::parse("http://[::1]:9090").unwrap();
        assert_eq!(u3.connect_addr(), "[::1]:9090");

        assert!(ParsedGatewayUrl::parse("ftp://gw.example.com").is_err());
    }

    #[test]
    fn host_telemetry_sanity() {
        assert!(host_total_vcpus() >= 1);
        assert!(host_total_memory_mb() >= 1024);
        assert!(matches!(
            host_memory_pressure(),
            "normal" | "warn" | "critical"
        ));
        assert!(!host_hostname().is_empty());
    }
}
