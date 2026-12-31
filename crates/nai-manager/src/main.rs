//! `nai-manager`: Control-plane daemon for `nai`.
//!
//! - Serves unified HTTP/1.1 + SSE + RFC 6455 WebSocket OpenAPI v1 over `<data_dir>/nai.sock` (`0600`).
//! - Retains legacy JSON-line RPC (`RpcRequest` / `RpcResponse`) over `<data_dir>/manager.sock` during transition.
//! - Hosts the rootless `agentenv`-compatible `DynamicProxyServer` (`127.0.0.1:8000`).
//! - Manages base images (OverlayBD / raw APFS), VM lifecycles, COW snapshot forks,
//!   ancestor `flock(LOCK_SH)` lease inheritance into `nai-vmm`, async tasks, events, metrics, and GC.

mod build;
mod cluster;
mod display_stream;
mod events;
mod http_api;
mod metrics;
mod mounts;
mod revdial;
mod services;
mod state;
mod tasks;
mod tools;

use anyhow::{bail, Context, Result};
use clap::Parser;
use cluster::ClusterJoinConfig;
use nai_net::DynamicProxyServer;
use nai_protocol::{RpcRequest, RpcResponse};
use serde_json::Value;
use state::ManagerState;
use std::collections::HashMap;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};

#[derive(Parser, Debug)]
#[command(
    name = "nai-manager",
    about = "Control-plane daemon and dynamic proxy for naiv"
)]
struct Args {
    /// Persistent data directory (images, snapshots, metadata, sockets).
    #[arg(long, env = "NAI_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Control-plane HTTP/SSE/WS UNIX socket path (defaults to `<data_dir>/nai.sock`).
    #[arg(long, env = "NAI_SOCKET")]
    api_sock: Option<PathBuf>,

    /// Optional TCP bind address for direct LAN / VPN cluster mode (e.g. `0.0.0.0:9090`).
    #[arg(long, env = "NAI_LISTEN")]
    listen: Option<SocketAddr>,

    /// Optional shared API key enforced on TCP control-plane requests (`X-API-Key` or `Authorization: Bearer`).
    /// Local UNIX socket `<data_dir>/nai.sock` (mode `0600`) and Mode A guest data-plane proxy requests are exempt.
    #[arg(long, env = "NAI_API_TOKEN")]
    api_token: Option<String>,

    /// Bind address for the dynamic reverse proxy (`Mode A`, default `127.0.0.1:8000`).
    #[arg(long, env = "NAI_PROXY_BIND", default_value = "127.0.0.1:8000")]
    proxy_bind: SocketAddr,

    /// Subdomain suffixes recognized by Mode A `DynamicProxyServer` (comma-separated).
    #[arg(
        long = "proxy-domains",
        env = "NAI_PROXY_DOMAINS",
        value_delimiter = ',',
        default_values_t = vec!["localhost".to_string(), "127.0.0.1.nip.io".to_string()]
    )]
    proxy_domains: Vec<String>,

    /// Additional node-level non-overridable denied egress CIDRs (comma-separated, e.g. `10.0.0.0/8,192.168.0.0/16`).
    #[arg(
        long = "net-always-deny",
        env = "NAI_NET_ALWAYS_DENY_CIDRS",
        value_delimiter = ','
    )]
    net_always_deny: Vec<String>,

    /// Optional shared HMAC seed for deriving private Mode A `trafficAccessToken` values across cluster nodes.
    #[arg(long = "access-token-seed", env = "NAI_ACCESS_TOKEN_SEED")]
    access_token_seed: Option<String>,

    /// Path to the signed `nai-vmm` binary (defaults to sibling of `nai-manager`).
    #[arg(long)]
    vmm_bin: Option<PathBuf>,

    /// Path to the signed `nai-vmm-vphone` binary for `vphone` / `ios` guests (defaults to sibling of `nai-manager`).
    #[arg(long, env = "NAI_VMM_VPHONE_BIN")]
    vmm_vphone_bin: Option<PathBuf>,

    /// Path to host `nai-tools` directory (`bin/nai-agent`, optional `lib/*.dylib`) mounted read-only
    /// at `/opt/nai` inside guest VMs via `virtio-fs` (`tag=nai-tools`).
    #[arg(long, env = "NAI_TOOLS_DIR")]
    tools_dir: Option<PathBuf>,

    /// Path to the guest `nai-agent` binary (defaults to sibling `nai-agent` or `<prefix>/libexec/nai/nai-agent`).
    #[arg(long, env = "NAI_AGENT_BIN")]
    agent_bin: Option<PathBuf>,

    /// Path to node-level `nai-storaged` UNIX socket (defaults to `<data_dir>/storaged.sock`).
    #[arg(long, env = "NAI_STORAGED_SOCK")]
    storaged_sock: Option<PathBuf>,

    /// Path to `nai-storaged` binary when automatic supervision is enabled (defaults to sibling of `nai-manager`).
    #[arg(long)]
    storaged_bin: Option<PathBuf>,

    /// Automatically start and supervise `nai-storaged` on `--storaged-sock` (enabled by default,
    /// matching AgentENV's `uvm-ublk-daemon`; pass `--no-manage-storaged` or `NAI_MANAGE_STORAGED=0` to disable).
    #[arg(long, conflicts_with = "no_manage_storaged")]
    manage_storaged: bool,

    /// Disable automatic startup and supervision of `nai-storaged` (env: `NAI_MANAGE_STORAGED=0`).
    #[arg(long, conflicts_with = "manage_storaged")]
    no_manage_storaged: bool,

    // --- Multi-Mac Cluster Join Options ---
    /// Control-plane gateway URL to join as a Mac worker node (e.g. `http://10.0.0.1:8080`).
    #[arg(long, env = "NAI_CLUSTER_JOIN")]
    join: Option<String>,

    /// Bootstrap cluster join token (sent as `join_token` and `Authorization: Bearer`).
    #[arg(long, env = "NAI_JOIN_TOKEN", default_value = "")]
    join_token: String,

    /// Stable node identifier within the cluster (defaults to host hostname).
    #[arg(long, env = "NAI_NODE_ID")]
    node_id: Option<String>,

    /// Cluster region label (e.g. `us-west`, `cn-sh`).
    #[arg(long, env = "NAI_REGION", default_value = "")]
    region: String,

    /// Cluster datacenter / rack / room label (e.g. `rack-a`, `office-mac-lab`).
    #[arg(long, env = "NAI_DC", default_value = "")]
    dc: String,

    /// Reachable direct HTTP endpoint advertised to `nai-gateway` (e.g. `http://10.0.1.12:9090` or `auto`).
    /// When omitted or `auto`, dynamically detects the outbound local IP toward `--join` on every heartbeat.
    #[arg(long, env = "NAI_ADVERTISE_ENDPOINT")]
    advertise_endpoint: Option<String>,

    /// Cluster connectivity mode: `auto` (direct-first, auto-fallback to `nai-relay` if unreachable),
    /// `direct` (never use relay), or `reverse` (always connect outbound via `nai-relay`).
    #[arg(long, env = "NAI_CONNECTIVITY", default_value = "auto")]
    connectivity: String,

    /// Optional explicit `nai-relay` URL(s) (comma-separated or repeatable; otherwise learned dynamically from `nai-gateway`).
    #[arg(long = "relay-url", env = "NAI_RELAY_URL", value_delimiter = ',')]
    relay_urls: Vec<String>,

    /// Custom node scheduling labels (`key=value`, repeatable, e.g. `--label chip=m4max`).
    #[arg(long = "label")]
    labels: Vec<String>,

    /// Maximum concurrent VMs schedulable on this Mac node.
    #[arg(long, env = "NAI_MAX_VMS", default_value_t = 32)]
    max_vms: usize,

    /// Maximum concurrent macOS GUI (`macos-gui`) VM slots on this Mac node.
    #[arg(long, env = "NAI_GUI_MAX_SLOTS", default_value_t = 2)]
    gui_max_slots: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(
            std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
        )
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let vmm_bin = args.vmm_bin.unwrap_or_else(default_vmm_bin);
    let vmm_vphone_bin = args.vmm_vphone_bin.unwrap_or_else(default_vmm_vphone_bin);
    let storaged_sock = args
        .storaged_sock
        .clone()
        .unwrap_or_else(|| data_dir.join("storaged.sock"));
    let env_manage = std::env::var("NAI_MANAGE_STORAGED").ok().map(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    });
    let require_storaged = std::env::var("NAI_STORAGED_REQUIRED")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    // Align with AgentENV (`uvm-ublk-daemon`): supervise `nai-storaged` by default unless
    // explicitly disabled via `--no-manage-storaged` or `NAI_MANAGE_STORAGED=0`.
    let manage_storaged = if args.no_manage_storaged {
        false
    } else if args.manage_storaged {
        true
    } else {
        env_manage.unwrap_or(true)
    };
    let explicit_manage = args.manage_storaged
        || args.storaged_bin.is_some()
        || env_manage == Some(true)
        || require_storaged;

    std::fs::create_dir_all(&data_dir)?;
    let (configured_storaged, _storaged_guard) = if manage_storaged {
        let storaged_bin = args
            .storaged_bin
            .clone()
            .unwrap_or_else(|| default_sibling_bin("nai-storaged"));
        if storaged_bin.exists() || explicit_manage {
            let guard =
                cluster::ensure_storaged_running(&data_dir, &storaged_sock, &storaged_bin).await?;
            (Some(storaged_sock.clone()), Some(guard))
        } else if storaged_sock.exists() {
            match cluster::ensure_storaged_running(&data_dir, &storaged_sock, &storaged_bin).await {
                Ok(guard) => (Some(storaged_sock.clone()), Some(guard)),
                Err(err) => {
                    tracing::warn!(
                        socket = %storaged_sock.display(),
                        storaged_bin = %storaged_bin.display(),
                        error = %err,
                        "stale storaged.sock found and sibling nai-storaged binary is missing; falling back to in-process cache"
                    );
                    (args.storaged_sock.clone(), None)
                }
            }
        } else {
            tracing::warn!(
                storaged_bin = %storaged_bin.display(),
                "sibling nai-storaged binary not found; remote layers will fall back to in-process cache (build `nai-storaged` or pass `--no-manage-storaged`)"
            );
            (args.storaged_sock.clone(), None)
        }
    } else {
        (args.storaged_sock.clone(), None)
    };

    let api_token = args
        .api_token
        .clone()
        .or_else(|| std::env::var("NAI_API_KEY").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let node_network = nai_protocol::NodeNetworkConfig {
        always_denied_cidrs: args
            .net_always_deny
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        proxy_domains: args.proxy_domains.clone(),
        ..Default::default()
    };
    let mut state = ManagerState::new(
        data_dir.clone(),
        args.proxy_bind,
        configured_storaged,
        api_token,
    )?
    .with_network(node_network, args.access_token_seed.as_deref())?
    .with_vmm_bin(vmm_bin)
    .with_vmm_vphone_bin(vmm_vphone_bin);
    state.set_tools_source(tools::ToolsSource {
        tools_dir: args.tools_dir,
        agent_bin: args.agent_bin,
    });

    // Start Mode A dynamic reverse proxy (agentenv-compatible + private ingress token enforcement)
    let proxy = DynamicProxyServer::new(args.proxy_bind, state.dial_registry.clone())
        .with_domains(&state.node_network.proxy_domains)
        .with_access_tokens(Arc::clone(&state.access_tokens));
    let (proxy_addr, _proxy_handle) = proxy.start().await?;
    if let Some(s) = Arc::get_mut(&mut state) {
        s.proxy_bind = proxy_addr;
    }
    tracing::info!(%proxy_addr, "nai-manager dynamic proxy ready (Mode A, rootless)");

    display_stream::warm_h264_standby();

    // Start background child reaper (250ms) and per-VM metrics sampler (1Hz)
    let _reaper = state.spawn_child_reaper();
    let _sampler = state.spawn_metrics_sampler();

    // Start unified HTTP/1.1 + SSE + WebSocket + CONNECT API server on `<data_dir>/nai.sock` (mode 0600)
    let api_sock = args.api_sock.unwrap_or_else(|| data_dir.join("nai.sock"));
    let api_listener = http_api::bind_api_socket(&api_sock)?;
    tracing::info!(socket = %api_sock.display(), "nai-manager HTTP/SSE/WS API v1 ready");
    let api_state = Arc::clone(&state);
    let api_task = tokio::spawn(async move {
        http_api::serve_http_listener(api_listener, api_state).await;
    });

    // Optional TCP listener for same-DC LAN direct cluster mode
    let mut tcp_task = None;
    let mut bound_tcp_addr = None;
    if let Some(listen_addr) = args.listen {
        let tcp_listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("bind TCP API listener at {listen_addr}"))?;
        let local_addr = tcp_listener.local_addr()?;
        bound_tcp_addr = Some(local_addr);
        tracing::info!(addr = %local_addr, "nai-manager TCP HTTP/SSE/WS/CONNECT API ready");
        let tcp_state = Arc::clone(&state);
        tcp_task = Some(tokio::spawn(async move {
            http_api::serve_tcp_listener(tcp_listener, tcp_state).await;
        }));
    }

    // Optional cluster join agent (direct LAN / VPN registration + UMA/storaged heartbeat)
    let cluster_task = if let Some(gateway_url) = args.join.clone() {
        let mut labels = HashMap::new();
        for raw in &args.labels {
            let Some((k, v)) = raw.split_once('=') else {
                bail!("invalid --label '{raw}' (expected key=value)");
            };
            labels.insert(k.trim().to_string(), v.trim().to_string());
        }
        let listen_addr = match bound_tcp_addr {
            Some(addr) => addr,
            None => bail!(
                "--join requires --listen <ip:port> (e.g. --listen 0.0.0.0:9090, or --listen 127.0.0.1:9090 with --connectivity reverse)"
            ),
        };
        let advertise_endpoint = match args
            .advertise_endpoint
            .clone()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(ep) => ep,
            None => {
                if !listen_addr.ip().is_unspecified() {
                    format!("http://{listen_addr}")
                } else {
                    "auto".to_string()
                }
            }
        };
        let connectivity_preference = args.connectivity.trim().to_ascii_lowercase();
        if !matches!(
            connectivity_preference.as_str(),
            "auto" | "direct" | "reverse"
        ) {
            bail!(
                "invalid --connectivity '{}' (expected auto, direct, or reverse)",
                args.connectivity
            );
        }
        let relay_api_token = state
            .api_token
            .clone()
            .unwrap_or_else(|| args.join_token.clone());
        let node_id = args.node_id.clone().unwrap_or_else(cluster::host_hostname);
        let cfg = ClusterJoinConfig {
            gateway_url,
            join_token: args.join_token.clone(),
            node_id,
            region: args.region.clone(),
            dc: args.dc.clone(),
            advertise_endpoint,
            listen_addr,
            connectivity_preference,
            relay_urls: args.relay_urls.clone(),
            relay_api_token,
            labels,
            max_vms: args.max_vms,
            gui_max_slots: args.gui_max_slots,
        };
        Some(cluster::spawn_cluster_agent(Arc::clone(&state), cfg)?)
    } else {
        None
    };

    // Keep legacy JSON-line RPC server on `<data_dir>/manager.sock` during transition
    let rpc_sock = data_dir.join("manager.sock");
    let _ = std::fs::remove_file(&rpc_sock);
    let rpc_listener = UnixListener::bind(&rpc_sock)
        .with_context(|| format!("bind manager.sock at {}", rpc_sock.display()))?;
    tracing::info!(socket = %rpc_sock.display(), "nai-manager legacy RPC ready");

    let rpc_state = Arc::clone(&state);
    let rpc_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rpc_state.shutdown.notified() => break,
                res = rpc_listener.accept() => {
                    let Ok((stream, _)) = res else {
                        continue;
                    };
                    let st = Arc::clone(&rpc_state);
                    tokio::spawn(async move {
                        if let Err(e) = handle_rpc_client(stream, st).await {
                            tracing::debug!(error = %e, "rpc client disconnected");
                        }
                    });
                }
            }
        }
    });

    // Wait for graceful shutdown via POST /v1/daemon/shutdown or SIGINT/SIGTERM
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = state.shutdown.notified() => {
            tracing::info!("shutdown requested via /v1/daemon/shutdown");
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown requested via SIGINT");
            state.shutdown.notify_waiters();
        }
        _ = sigterm.recv() => {
            tracing::info!("shutdown requested via SIGTERM");
            state.shutdown.notify_waiters();
        }
    }

    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let _ = api_task.await;
        let _ = rpc_task.await;
        if let Some(t) = tcp_task {
            let _ = t.await;
        }
        if let Some(c) = cluster_task {
            let _ = c.await;
        }
    })
    .await;
    let _ = std::fs::remove_file(&api_sock);
    let _ = std::fs::remove_file(&rpc_sock);
    Ok(())
}

async fn handle_rpc_client(stream: UnixStream, state: Arc<ManagerState>) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    while reader.read_line(&mut line).await? > 0 {
        let resp = match serde_json::from_str::<RpcRequest>(line.trim()) {
            Ok(req) => state.handle_rpc(req).await,
            Err(e) => RpcResponse::err(0, -32700, format!("bad json: {e}")),
        };
        let mut out = serde_json::to_vec(&resp)?;
        out.push(b'\n');
        w.write_all(&out).await?;
        w.flush().await?;
        line.clear();
    }
    Ok(())
}

pub(crate) async fn send_uds_rpc(sock_path: &Path, method: &str, params: Value) -> Result<Value> {
    let stream = UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("connect UDS {}", sock_path.display()))?;
    let (r, mut w) = stream.into_split();
    let req = RpcRequest {
        id: 1,
        method: method.to_string(),
        params,
    };
    let mut line = serde_json::to_vec(&req)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await?;
    let mut reader = BufReader::new(r);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let resp: RpcResponse = serde_json::from_str(resp_line.trim())?;
    if let Some(err) = resp.error {
        bail!("vmm rpc error {}: {}", err.code, err.message);
    }
    Ok(resp.result.unwrap_or(Value::Null))
}

fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join(".nai")
}

pub(crate) fn default_vmm_bin() -> PathBuf {
    default_sibling_bin("nai-vmm")
}

pub(crate) fn default_vmm_vphone_bin() -> PathBuf {
    default_sibling_bin("nai-vmm-vphone")
}

fn default_sibling_bin(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
            if let Some(prefix) = dir.parent() {
                let libexec = prefix.join("libexec").join("nai").join(name);
                if libexec.is_file() {
                    return libexec;
                }
            }
        }
    }
    PathBuf::from(name)
}

pub(crate) fn load_json_map<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<HashMap<String, T>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let data = std::fs::read(path)?;
    Ok(serde_json::from_slice(&data)?)
}

pub(crate) fn save_json_map<T: serde::Serialize>(
    path: &Path,
    map: &HashMap<String, T>,
) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(map)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub(crate) fn req_str<'a>(params: &'a Value, key: &str) -> Result<&'a str> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .with_context(|| format!("missing string parameter `{key}`"))
}

pub(crate) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}
