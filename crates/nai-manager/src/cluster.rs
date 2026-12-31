//! Multi-Mac cluster agent for `nai-manager`:
//! - Apple Silicon host & UMA memory-pressure telemetry (`sysctl`, `statvfs`).
//! - Node-level `nai-storaged` integration (`ListCached`, `Stats`, `NotifyVmReady`, optional supervision).
//! - Dynamic cluster registration (`POST /v1/nodes/register`) and lease heartbeats (`POST /v1/nodes/heartbeat`)
//!   over direct HTTP (LAN / VPC / WireGuard / Tailscale).

use crate::revdial::RevDialController;
use crate::state::ManagerState;
use anyhow::{anyhow, bail, Context, Result};
use nai_protocol::VmState;
use nai_storage::StorageDaemonClient;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub(crate) struct ClusterJoinConfig {
    pub gateway_url: String,
    pub join_token: String,
    pub node_id: String,
    pub region: String,
    pub dc: String,
    pub advertise_endpoint: String,
    pub listen_addr: SocketAddr,
    pub connectivity_preference: String,
    pub relay_urls: Vec<String>,
    pub relay_api_token: String,
    pub labels: HashMap<String, String>,
    pub max_vms: usize,
    pub gui_max_slots: usize,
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
    endpoint: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    connectivity_preference: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    relay_endpoint: String,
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
    connectivity: String,
    #[serde(default)]
    relay_urls: Vec<String>,
}

fn default_hb_interval() -> u64 {
    5
}

#[derive(Debug, Clone, Serialize)]
struct HeartbeatReq {
    node_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    node_token: String,
    endpoint: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    connectivity_preference: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    relay_endpoint: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    labels: HashMap<String, String>,
    capacity: NodeCapacityWire,
    cached_layers: Vec<CachedLayerWire>,
    local_snapshots: Vec<SnapshotSummaryWire>,
    vms: Vec<VmSummaryWire>,
}

#[derive(Debug, Clone, Deserialize)]
struct HeartbeatResp {
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    connectivity: String,
    #[serde(default)]
    relay_urls: Vec<String>,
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

/// Guard that supervises a managed `nai-storaged` child process (auto-restarting on unexpected
/// crashes with exponential backoff) and terminates it cleanly on drop.
pub(crate) struct StoragedGuard {
    child: Arc<std::sync::Mutex<Option<Child>>>,
    stop: Arc<AtomicBool>,
    supervisor: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for StoragedGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.supervisor.take() {
            handle.abort();
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(ref mut c) = *guard {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

async fn spawn_and_wait_storaged(
    data_dir: &Path,
    sock_path: &Path,
    storaged_bin: &Path,
) -> Result<Child> {
    let log_path = data_dir.join("storaged.log");
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let mut child = Command::new(storaged_bin)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .with_context(|| format!("spawn nai-storaged ({})", storaged_bin.display()))?;
    let pid = child.id();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            bail!(
                "nai-storaged ({}) exited immediately with status {status} (check {})",
                storaged_bin.display(),
                log_path.display()
            );
        }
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
                        pid,
                        "supervised node-level nai-storaged ready"
                    );
                    return Ok(child);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = child.kill();
    let _ = child.wait();
    bail!(
        "spawned nai-storaged ({}) but {} did not respond within 5s (check {})",
        storaged_bin.display(),
        sock_path.display(),
        log_path.display()
    );
}

/// Optionally spawn and supervise a sibling `nai-storaged` daemon if `sock_path` is not yet live.
///
/// When `nai-manager` owns the spawned child, a lightweight background task monitors it and
/// automatically respawns `nai-storaged` with exponential backoff (1s -> 10s) if it crashes.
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
                return Ok(StoragedGuard {
                    child: Arc::new(std::sync::Mutex::new(None)),
                    stop: Arc::new(AtomicBool::new(false)),
                    supervisor: None,
                });
            }
        }
    }

    let child = spawn_and_wait_storaged(data_dir, sock_path, storaged_bin).await?;
    let shared_child = Arc::new(std::sync::Mutex::new(Some(child)));
    let stop = Arc::new(AtomicBool::new(false));

    let sup_child = Arc::clone(&shared_child);
    let sup_stop = Arc::clone(&stop);
    let sup_data_dir = data_dir.to_path_buf();
    let sup_sock = sock_path.to_path_buf();
    let sup_bin = storaged_bin.to_path_buf();

    let supervisor = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if sup_stop.load(Ordering::Acquire) {
                break;
            }
            let exited = {
                let Ok(mut guard) = sup_child.lock() else {
                    break;
                };
                match guard.as_mut() {
                    Some(c) => match c.try_wait() {
                        Ok(Some(status)) => {
                            *guard = None;
                            Some(status)
                        }
                        Ok(None) => None,
                        Err(_) => None,
                    },
                    None => None,
                }
            };
            if let Some(status) = exited {
                if sup_stop.load(Ordering::Acquire) {
                    break;
                }
                tracing::warn!(
                    socket = %sup_sock.display(),
                    status = %status,
                    backoff_secs = backoff.as_secs(),
                    "supervised nai-storaged exited unexpectedly; respawning"
                );
                tokio::time::sleep(backoff).await;
                if sup_stop.load(Ordering::Acquire) {
                    break;
                }
                match spawn_and_wait_storaged(&sup_data_dir, &sup_sock, &sup_bin).await {
                    Ok(new_child) => {
                        backoff = Duration::from_secs(1);
                        if let Ok(mut guard) = sup_child.lock() {
                            if sup_stop.load(Ordering::Acquire) {
                                let mut c = new_child;
                                let _ = c.kill();
                                let _ = c.wait();
                                break;
                            }
                            *guard = Some(new_child);
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            socket = %sup_sock.display(),
                            error = %err,
                            "failed to respawn nai-storaged; retrying"
                        );
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                    }
                }
            }
        }
    });

    Ok(StoragedGuard {
        child: shared_child,
        stop,
        supervisor: Some(supervisor),
    })
}

/// Query cached remote layer keys and pool stats from `nai-storaged` (best-effort).
pub(crate) async fn query_storaged_inventory(
    sock_path: &Path,
) -> (Vec<CachedLayerWire>, Option<(f64, f64, f64)>) {
    if !sock_path.exists() {
        return (Vec::new(), None);
    }
    let Ok(Ok(client)) = tokio::time::timeout(
        Duration::from_secs(2),
        StorageDaemonClient::connect(sock_path),
    )
    .await
    else {
        return (Vec::new(), None);
    };

    let cached_layers =
        match tokio::time::timeout(Duration::from_secs(2), client.list_cached()).await {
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
            let gib = 1024.0 * 1024.0 * 1024.0;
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

/// Query detailed node-level storage cache stats & cached layer inventory for local HTTP APIs.
pub(crate) async fn query_storaged_details(sock_path: Option<&Path>) -> Value {
    let Some(path) = sock_path else {
        return json!({
            "connected": false,
            "socket": null,
            "stats": null,
            "cached_layers": [],
        });
    };
    if !path.exists() {
        return json!({
            "connected": false,
            "socket": path.to_string_lossy(),
            "stats": null,
            "cached_layers": [],
        });
    }
    let Ok(Ok(client)) =
        tokio::time::timeout(Duration::from_secs(2), StorageDaemonClient::connect(path)).await
    else {
        return json!({
            "connected": false,
            "socket": path.to_string_lossy(),
            "stats": null,
            "cached_layers": [],
        });
    };

    let stats = tokio::time::timeout(Duration::from_secs(2), client.stats())
        .await
        .ok()
        .and_then(|r| r.ok());
    let cached_layers = tokio::time::timeout(Duration::from_secs(2), client.list_cached())
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();

    json!({
        "connected": stats.is_some(),
        "socket": path.to_string_lossy(),
        "stats": stats,
        "cached_layers": cached_layers,
    })
}

/// Request `nai-storaged` to evict idle cache entries down to `max_bytes`.
/// Returns `Some((evicted_bytes, remaining_bytes))` when `nai-storaged` is reachable.
pub(crate) async fn evict_storaged_cache(sock_path: &Path, max_bytes: u64) -> Option<(u64, u64)> {
    if !sock_path.exists() {
        return None;
    }
    let client = tokio::time::timeout(
        Duration::from_secs(2),
        StorageDaemonClient::connect(sock_path),
    )
    .await
    .ok()?
    .ok()?;
    let before = tokio::time::timeout(Duration::from_secs(2), client.stats())
        .await
        .ok()?
        .ok()?;
    if before.bytes_used <= max_bytes {
        return Some((0, before.bytes_used));
    }
    let target = before.bytes_used.saturating_sub(max_bytes);
    let evicted = tokio::time::timeout(Duration::from_secs(10), client.evict(target))
        .await
        .ok()?
        .ok()?;
    let after_bytes = tokio::time::timeout(Duration::from_secs(2), client.stats())
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|s| s.bytes_used)
        .unwrap_or_else(|| before.bytes_used.saturating_sub(evicted));
    Some((evicted, after_bytes))
}

/// Notify `nai-storaged` that VM `device_key` has booted so `download_gate` releases background prefetch.
pub(crate) async fn notify_storaged_vm_ready(sock_path: &Path, device_key: &str) {
    if !sock_path.exists() {
        return;
    }
    if let Ok(Ok(client)) = tokio::time::timeout(
        Duration::from_secs(2),
        StorageDaemonClient::connect(sock_path),
    )
    .await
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
            let gui = rec.devices.display();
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
                VmState::Starting => "starting",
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
        vm_starting_count: state.vm_starting_count.load(Ordering::Relaxed),
        gui_max_slots: cfg.gui_max_slots,
        gui_used_slots,
        storaged_used_gb,
        storaged_cap_gb,
        storaged_hit_ratio,
    };

    (capacity, cached_layers, local_snapshots, vm_summaries)
}

// ---------------------------------------------------------------------------
// Cluster Join + Heartbeat Agent (Direct LAN / VPN HTTP)
// ---------------------------------------------------------------------------

/// Zero-packet OS FIB route lookup to determine the Mac's current outbound local IP toward gateway.
pub(crate) fn detect_local_outbound_ip(gw_host: &str, gw_port: u16) -> Option<IpAddr> {
    let target = (gw_host, gw_port).to_socket_addrs().ok()?.next()?;
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(target).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

fn resolve_advertise_endpoint(cfg: &ClusterJoinConfig, gw_url: &ParsedGatewayUrl) -> String {
    let raw = cfg.advertise_endpoint.trim();
    if !raw.is_empty() && !raw.eq_ignore_ascii_case("auto") {
        return raw.to_string();
    }
    let port = cfg.listen_addr.port();
    if let Some(ip) = detect_local_outbound_ip(&gw_url.host, gw_url.port) {
        return match ip {
            IpAddr::V4(v4) => format!("http://{v4}:{port}"),
            IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
        };
    }
    if !cfg.listen_addr.ip().is_unspecified() {
        return format!("http://{}", cfg.listen_addr);
    }
    format!("http://127.0.0.1:{port}")
}

fn apply_connectivity_directive(
    cfg: &ClusterJoinConfig,
    revdial: &mut RevDialController,
    server_connectivity: &str,
    server_relay_urls: &[String],
) {
    let pref = cfg.connectivity_preference.trim().to_ascii_lowercase();
    let want_reverse = if pref == "reverse" {
        true
    } else if pref == "direct" {
        false
    } else {
        server_connectivity.eq_ignore_ascii_case("reverse")
    };

    if want_reverse {
        let urls = if !cfg.relay_urls.is_empty() {
            cfg.relay_urls.clone()
        } else {
            server_relay_urls.to_vec()
        };
        if urls.is_empty() {
            tracing::warn!(
                node_id = %cfg.node_id,
                "reverse connectivity requested but no nai-relay URLs were provided by gateway or --relay-url"
            );
            return;
        }
        revdial.ensure_running(urls);
    } else {
        revdial.stop();
    }
}

/// Spawn the background cluster agent that registers this Mac node with `nai-gateway`,
/// refreshes dynamic outbound IP on every heartbeat, and activates `revdial` only when needed.
pub(crate) fn spawn_cluster_agent(
    state: Arc<ManagerState>,
    cfg: ClusterJoinConfig,
) -> Result<tokio::task::JoinHandle<()>> {
    let gw_url = ParsedGatewayUrl::parse(&cfg.gateway_url)?;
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
    let immediate_hb = Arc::new(tokio::sync::Notify::new());
    let mut revdial = RevDialController::new(
        cfg.node_id.clone(),
        cfg.relay_api_token.clone(),
        cfg.listen_addr,
        Arc::clone(&immediate_hb),
    );
    if cfg.connectivity_preference.eq_ignore_ascii_case("reverse") && !cfg.relay_urls.is_empty() {
        revdial.ensure_running(cfg.relay_urls.clone());
    }

    // Registration + Heartbeat loop (automatically re-registers on 401/404 after scheduler restart).
    let mut backoff_secs = 1u64;
    loop {
        let endpoint = resolve_advertise_endpoint(&cfg, &gw_url);
        let relay_ep = revdial.active_relay_endpoint().unwrap_or_default();
        let reg =
            match register_once(&http_client, &state, &cfg, &gw_url, &endpoint, &relay_ep).await {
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

        let mut last_reported_ep = endpoint.clone();
        apply_connectivity_directive(&cfg, &mut revdial, &reg.connectivity, &reg.relay_urls);

        let node_token = reg.node_token;
        let interval_secs = reg.heartbeat_interval_sec.clamp(1, 60);
        tracing::info!(
            node_id = %reg.node_id,
            endpoint = %endpoint,
            connectivity = %if reg.connectivity.is_empty() { "direct" } else { reg.connectivity.as_str() },
            heartbeat_interval_sec = interval_secs,
            lease_ttl_sec = reg.lease_ttl_sec,
            gateway = %cfg.gateway_url,
            "registered Mac node with naiv cluster"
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
                _ = immediate_hb.notified() => {
                    let cur_ep = resolve_advertise_endpoint(&cfg, &gw_url);
                    let cur_relay = revdial.active_relay_endpoint().unwrap_or_default();
                    match send_heartbeat(&http_client, &state, &cfg, &gw_url, &node_token, &cur_ep, &cur_relay).await {
                        Ok(hb) => {
                            last_reported_ep = cur_ep;
                            apply_connectivity_directive(&cfg, &mut revdial, &hb.connectivity, &hb.relay_urls);
                            tracing::info!(
                                node_id = %hb.node_id,
                                relay_endpoint = %cur_relay,
                                connectivity = %hb.connectivity,
                                "sent immediate cluster heartbeat after relay connect"
                            );
                        }
                        Err(HeartbeatError::Unauthorized(msg)) => {
                            tracing::warn!(node_id = %cfg.node_id, error = %msg, "immediate heartbeat unauthorized; re-registering");
                            need_reregister = true;
                            break;
                        }
                        Err(HeartbeatError::Transient(msg)) => {
                            tracing::warn!(node_id = %cfg.node_id, error = %msg, "immediate heartbeat failed (will retry on next tick)");
                        }
                    }
                }
                _ = ticker.tick() => {
                    let cur_ep = resolve_advertise_endpoint(&cfg, &gw_url);
                    if cur_ep != last_reported_ep {
                        tracing::info!(
                            node_id = %cfg.node_id,
                            old_endpoint = %last_reported_ep,
                            new_endpoint = %cur_ep,
                            "detected outbound IP change; refreshing cluster advertise_endpoint"
                        );
                    }
                    let cur_relay = revdial.active_relay_endpoint().unwrap_or_default();
                    match send_heartbeat(&http_client, &state, &cfg, &gw_url, &node_token, &cur_ep, &cur_relay).await {
                        Ok(hb) => {
                            last_reported_ep = cur_ep;
                            apply_connectivity_directive(&cfg, &mut revdial, &hb.connectivity, &hb.relay_urls);
                            tracing::debug!(
                                node_id = %hb.node_id,
                                state = %hb.state,
                                connectivity = %hb.connectivity,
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
    revdial.stop();
}

async fn register_once(
    http_client: &reqwest::Client,
    state: &ManagerState,
    cfg: &ClusterJoinConfig,
    gw_url: &ParsedGatewayUrl,
    endpoint: &str,
    relay_endpoint: &str,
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
        endpoint: endpoint.to_string(),
        connectivity_preference: cfg.connectivity_preference.clone(),
        relay_endpoint: relay_endpoint.to_string(),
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
    endpoint: &str,
    relay_endpoint: &str,
) -> std::result::Result<HeartbeatResp, HeartbeatError> {
    let (capacity, cached_layers, local_snapshots, vms) = build_node_snapshot(state, cfg).await;
    let req = HeartbeatReq {
        node_id: cfg.node_id.clone(),
        node_token: node_token.to_string(),
        endpoint: endpoint.to_string(),
        connectivity_preference: cfg.connectivity_preference.clone(),
        relay_endpoint: relay_endpoint.to_string(),
        labels: cfg.labels.clone(),
        capacity,
        cached_layers,
        local_snapshots,
        vms,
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
        assert_eq!(
            u.url("/v1/nodes/register"),
            "http://127.0.0.1:8080/v1/nodes/register"
        );

        let u2 = ParsedGatewayUrl::parse("https://gw.example.com/api").unwrap();
        assert_eq!(u2.scheme, "https");
        assert_eq!(u2.port, 443);
        assert_eq!(u2.host_header, "gw.example.com");
        assert_eq!(u2.base_path, "/api");
        assert_eq!(
            u2.url("/v1/nodes/register"),
            "https://gw.example.com/api/v1/nodes/register"
        );

        let u3 = ParsedGatewayUrl::parse("http://[::1]:9090").unwrap();
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 9090);
        assert_eq!(
            u3.url("/v1/nodes/heartbeat"),
            "http://[::1]:9090/v1/nodes/heartbeat"
        );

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

    #[test]
    fn detects_local_outbound_ip_via_udp_fib() {
        let ip = detect_local_outbound_ip("127.0.0.1", 8080).unwrap();
        assert_eq!(ip.to_string(), "127.0.0.1");
    }
}
