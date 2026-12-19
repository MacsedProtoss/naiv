//! `nai-storaged`: Node-level shared OverlayBD read-only storage & cache daemon for Mac clusters.
//!
//! - Owns ONE node-wide `SharedRemotePool` (`FileCacheBackend` with `miss_fanouts` single-flight
//!   deduplication, global LRU/disk-pressure eviction, `PremergedIndexCache`, and `bk_download`).
//! - Serves dozens of concurrent `nai-vmm` processes over `<data_dir>/storaged.sock` using
//!   `SCM_RIGHTS` anonymous shared-memory slots for zero-copy read-only lower-layer block I/O.
//! - Writable `upper.data` / `upper.index` stay local on APFS inside each `nai-vmm` process
//!   (read-shared / write-local split).

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nai_storage::{
    serve_storaged_connection, SharedRemotePool, SharedRemotePoolConfig, StorageDaemonClient,
};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixListener;

#[derive(Parser, Debug)]
#[command(
    name = "nai-storaged",
    about = "Node-level shared OverlayBD read-only storage & cache daemon for nai"
)]
struct Args {
    /// Persistent nai data directory (default: `~/.nai`).
    #[arg(long, env = "NAI_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Unix domain socket path (default: `<data_dir>/storaged.sock`).
    #[arg(long, env = "NAI_STORAGED_SOCK")]
    socket: Option<PathBuf>,

    /// Shared cache directory (default: `<data_dir>/storaged-cache`).
    #[arg(long, env = "NAI_STORAGED_CACHE_DIR")]
    cache_dir: Option<PathBuf>,

    /// Global cache capacity in GiB (default: 64 GiB or `NAI_STORAGED_CACHE_GB`).
    #[arg(long, env = "NAI_STORAGED_CACHE_GB")]
    cache_gb: Option<u64>,

    #[command(subcommand)]
    cmd: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Query live node-level cache & stack pool statistics from a running `nai-storaged`.
    Stats,
    /// List cached remote layer keys and hit/miss counters from a running `nai-storaged`.
    ListCached,
    /// Ask a running `nai-storaged` to evict up to `--bytes` from the shared cache.
    Evict {
        /// Target bytes to evict.
        #[arg(long)]
        bytes: u64,
    },
    /// Release held background downloads (`bk_download`) for a booted VM (`device_key`).
    NotifyReady {
        #[arg(long)]
        device_key: String,
    },
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".nai")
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
    let sock_path = args
        .socket
        .unwrap_or_else(|| data_dir.join("storaged.sock"));

    if let Some(cmd) = args.cmd {
        let client = StorageDaemonClient::connect(&sock_path).await?;
        match cmd {
            Command::Stats => {
                let st = client.stats().await?;
                println!("{}", serde_json::to_string_pretty(&st)?);
            }
            Command::ListCached => {
                let keys = client.list_cached().await?;
                println!("{}", serde_json::to_string_pretty(&keys)?);
            }
            Command::Evict { bytes } => {
                let evicted = client.evict(bytes).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "requested_bytes": bytes,
                        "evicted_bytes": evicted,
                    }))?
                );
            }
            Command::NotifyReady { device_key } => {
                client.notify_vm_ready(&device_key).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "device_key": device_key,
                        "notified": true,
                    }))?
                );
            }
        }
        return Ok(());
    }

    let cache_dir = args
        .cache_dir
        .unwrap_or_else(|| data_dir.join("storaged-cache"));
    let mut cfg = SharedRemotePoolConfig::from_env(&cache_dir);
    if let Some(gb) = args.cache_gb.filter(|&g| g > 0) {
        cfg.capacity_bytes = gb.saturating_mul(1024 * 1024 * 1024);
    }

    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create socket parent dir `{}`", parent.display()))?;
    }
    let shm_dir = data_dir.join("storaged-shm");
    std::fs::create_dir_all(&shm_dir)?;

    let pool = SharedRemotePool::new(cfg).await?;

    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind nai-storaged socket at `{}`", sock_path.display()))?;

    tracing::info!(
        socket = %sock_path.display(),
        cache_dir = %pool.cache_dir().display(),
        "nai-storaged ready"
    );

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("install SIGTERM handler")?;

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let (stream, _) = accept_res.context("accept UDS connection")?;
                let pool_c = Arc::clone(&pool);
                let shm_c = shm_dir.clone();
                tokio::spawn(async move {
                    if let Err(err) = serve_storaged_connection(stream, pool_c, shm_c).await {
                        tracing::debug!(error = %err, "nai-storaged client disconnected");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received SIGINT, shutting down nai-storaged");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM, shutting down nai-storaged");
                break;
            }
        }
    }

    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}
