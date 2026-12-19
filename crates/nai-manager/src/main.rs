//! `nai-manager`: Control-plane daemon for `nai`.
//!
//! - Serves unified HTTP/1.1 + SSE + RFC 6455 WebSocket OpenAPI v1 over `<data_dir>/nai.sock` (`0600`).
//! - Retains legacy JSON-line RPC (`RpcRequest` / `RpcResponse`) over `<data_dir>/manager.sock` during transition.
//! - Hosts the rootless `agentenv`-compatible `DynamicProxyServer` (`127.0.0.1:8000`).
//! - Manages base images (OverlayBD / raw APFS), VM lifecycles, COW snapshot forks,
//!   ancestor `flock(LOCK_SH)` lease inheritance into `nai-vmm`, async tasks, events, metrics, and GC.

mod events;
mod http_api;
mod metrics;
mod mounts;
mod services;
mod state;
mod tasks;

use anyhow::{bail, Context, Result};
use clap::Parser;
use nai_net::DynamicProxyServer;
use nai_protocol::{RpcRequest, RpcResponse};
use serde_json::Value;
use state::ManagerState;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

#[derive(Parser, Debug)]
#[command(name = "nai-manager", about = "Control-plane daemon and dynamic proxy for nai")]
struct Args {
    /// Persistent data directory (images, snapshots, metadata, sockets).
    #[arg(long, env = "NAI_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Bind address for the dynamic reverse proxy (`Mode A`, default `127.0.0.1:8000`).
    #[arg(long, default_value = "127.0.0.1:8000")]
    proxy_bind: SocketAddr,

    /// Path to the signed `nai-vmm` binary (defaults to sibling of `nai-manager`).
    #[arg(long)]
    vmm_bin: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let vmm_bin = args.vmm_bin.unwrap_or_else(default_vmm_bin);
    let state = ManagerState::new(data_dir.clone(), vmm_bin, args.proxy_bind)?;

    // Start Mode A dynamic reverse proxy (agentenv-compatible)
    let proxy = DynamicProxyServer::new(args.proxy_bind, state.dial_registry.clone());
    let (proxy_addr, _proxy_handle) = proxy.start().await?;
    tracing::info!(%proxy_addr, "nai-manager dynamic proxy ready (Mode A, rootless)");

    // Start background child reaper (250ms) and per-VM metrics sampler (1Hz)
    let _reaper = state.spawn_child_reaper();
    let _sampler = state.spawn_metrics_sampler();

    // Start unified HTTP/1.1 + SSE + WebSocket API server on `<data_dir>/nai.sock` (mode 0600)
    let api_sock = data_dir.join("nai.sock");
    let api_listener = http_api::bind_api_socket(&api_sock)?;
    tracing::info!(socket = %api_sock.display(), "nai-manager HTTP/SSE/WS API v1 ready");
    let api_state = Arc::clone(&state);
    let api_task = tokio::spawn(async move {
        http_api::serve_http_listener(api_listener, api_state).await;
    });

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

fn default_vmm_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("nai-vmm");
            if sibling.is_file() {
                return sibling;
            }
            if let Some(prefix) = dir.parent() {
                let libexec = prefix.join("libexec").join("nai").join("nai-vmm");
                if libexec.is_file() {
                    return libexec;
                }
            }
        }
    }
    PathBuf::from("nai-vmm")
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
