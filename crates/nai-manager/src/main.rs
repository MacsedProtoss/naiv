//! `nai-manager`: Control-plane daemon for `nai`.
//!
//! - Serves JSON-line RPC (`RpcRequest` / `RpcResponse`) over `<data_dir>/manager.sock`.
//! - Hosts the rootless `agentenv`-compatible `DynamicProxyServer` (`127.0.0.1:8000`).
//! - Manages base images (OverlayBD / raw APFS), VM lifecycles, COW snapshot forks,
//!   ancestor `flock(LOCK_SH)` lease inheritance into `nai-vmm`, and crash-safe GC.

use anyhow::{bail, Context, Result};
use clap::Parser;
use nai_net::{default_dial_sock_path, DynamicProxyServer, VmDialRegistry};
use nai_protocol::{
    BootMode, DiskBackendKind, ImageRecord, NetworkMode, RpcRequest, RpcResponse,
    VmConfig, VmRecord, VmState,
};
use nai_snapshot::SnapshotStore;
use nai_storage::import_raw_to_layer;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedVm {
    record: VmRecord,
    config: VmConfig,
}

struct ManagerState {
    data_dir: PathBuf,
    vmm_bin: PathBuf,
    proxy_bind: SocketAddr,
    snapshots: SnapshotStore,
    dial_registry: Arc<VmDialRegistry>,
    images: Mutex<HashMap<String, ImageRecord>>,
    vms: Mutex<HashMap<String, PersistedVm>>,
    children: Mutex<HashMap<String, Child>>,
}

impl ManagerState {
    fn new(data_dir: PathBuf, vmm_bin: PathBuf, proxy_bind: SocketAddr) -> Result<Arc<Self>> {
        std::fs::create_dir_all(data_dir.join("images"))?;
        std::fs::create_dir_all(data_dir.join("run"))?;
        let snapshots = SnapshotStore::new(data_dir.join("snapshots"))?;
        let images = load_json_map(&data_dir.join("images.json"))?;
        let vms = load_json_map(&data_dir.join("vms.json"))?;
        Ok(Arc::new(Self {
            data_dir,
            vmm_bin,
            proxy_bind,
            snapshots,
            dial_registry: VmDialRegistry::new(),
            images: Mutex::new(images),
            vms: Mutex::new(vms),
            children: Mutex::new(HashMap::new()),
        }))
    }

    fn persist_images(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("images.json"), &self.images.lock())
    }

    fn persist_vms(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("vms.json"), &self.vms.lock())
    }

    fn handle_rpc(&self, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        match self.dispatch_rpc(&req.method, req.params) {
            Ok(val) => RpcResponse::ok(id, val),
            Err(e) => RpcResponse::err(id, -32000, format!("{e:#}")),
        }
    }

    fn dispatch_rpc(&self, method: &str, params: Value) -> Result<Value> {
        match method {
            "ping" => Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "proxy_addr": self.proxy_bind.to_string(),
            })),
            "list_images" => {
                let mut list: Vec<ImageRecord> = self.images.lock().values().cloned().collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(serde_json::to_value(list)?)
            }
            "import_raw_image" => {
                let image_id = req_str(&params, "image_id")?;
                let raw_path = PathBuf::from(req_str(&params, "raw_path")?);
                let compression = params
                    .get("compression")
                    .and_then(|v| v.as_str())
                    .unwrap_or("zstd");
                let dst_dir = self.data_dir.join("images").join(image_id);
                std::fs::create_dir_all(&dst_dir)?;
                let layer_path = dst_dir.join("base.obd");
                let virtual_size = import_raw_to_layer(&raw_path, &layer_path, compression)?;
                let rec = ImageRecord {
                    name: image_id.to_string(),
                    backend: DiskBackendKind::OverlayBd,
                    root_path: layer_path,
                    aux_path: None,
                    kernel_path: None,
                    boot_args: None,
                    virtual_size,
                    created_at_unix_ms: now_unix_ms(),
                };
                self.images.lock().insert(image_id.to_string(), rec.clone());
                self.persist_images()?;
                Ok(serde_json::to_value(rec)?)
            }
            "list_vms" => {
                let mut list: Vec<VmRecord> =
                    self.vms.lock().values().map(|v| v.record.clone()).collect();
                list.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
                Ok(serde_json::to_value(list)?)
            }
            "create_vm" => {
                let mut config: VmConfig = serde_json::from_value(
                    params.get("config").cloned().context("missing config")?,
                )?;
                let run_dir = self.data_dir.join("run").join(&config.vm_id);
                std::fs::create_dir_all(&run_dir)?;
                let dial_sock = default_dial_sock_path(&run_dir, &config.vm_id);
                let control_sock = run_dir.join(format!("vm-{}.ctrl.sock", config.vm_id));
                config.dial_sock = dial_sock.clone();
                config.control_sock = control_sock.clone();

                let rec = VmRecord {
                    vm_id: config.vm_id.clone(),
                    name: config.name.clone(),
                    profile: config.profile,
                    state: VmState::Created,
                    pid: None,
                    cpus: config.cpus,
                    memory_mib: config.memory_mib,
                    dial_sock,
                    control_sock,
                    network_mode: config.network_mode.clone(),
                    parent_snapshot: config.snapshot_parent_id.clone(),
                    created_at_unix_ms: now_unix_ms(),
                };
                self.vms.lock().insert(
                    config.vm_id.clone(),
                    PersistedVm {
                        record: rec.clone(),
                        config,
                    },
                );
                self.persist_vms()?;
                Ok(serde_json::to_value(rec)?)
            }
            "start_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let rec = self.start_vm(vm_id)?;
                Ok(serde_json::to_value(rec)?)
            }
            "stop_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let rec = self.stop_vm(vm_id)?;
                Ok(serde_json::to_value(rec)?)
            }
            "fork_vm" => {
                let snapshot_id = req_str(&params, "snapshot_id")?;
                let new_vm_id = params
                    .get("vm_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        format!("fork-{}", &uuid::Uuid::new_v4().to_string()[..8])
                    });
                let manifest = self.snapshots.load_manifest(snapshot_id)?;
                let cpus = params
                    .get("cpus")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32)
                    .unwrap_or(manifest.cpus);
                let memory_mib = params
                    .get("memory_mib")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(manifest.memory_bytes / (1024 * 1024));

                let run_dir = self.data_dir.join("run").join(&new_vm_id);
                std::fs::create_dir_all(&run_dir)?;
                let dial_sock = default_dial_sock_path(&run_dir, &new_vm_id);
                let control_sock = run_dir.join(format!("vm-{new_vm_id}.ctrl.sock"));

                let cfg = VmConfig {
                    vm_id: new_vm_id.clone(),
                    name: new_vm_id.clone(),
                    profile: manifest.profile,
                    boot_mode: BootMode::Ambrosia {
                        firmware_path: std::env::var_os("HOME")
                            .map(|h| PathBuf::from(h).join(".nai/firmware/ambrosia.bin"))
                            .unwrap_or_else(|| PathBuf::from("ambrosia.bin")),
                        boot_args: None,
                        ecid: None,
                    },
                    cpus,
                    memory_mib,
                    disk_backend: manifest.disk_artifact.backend,
                    root_disk: run_dir.join("root.raw"),
                    aux_disk: None,
                    overlaybd_lower_layers: vec![],
                    overlaybd_upper_dir: Some(run_dir.join("root-upper")),
                    image_id: None,
                    snapshot_parent_id: Some(snapshot_id.to_string()),
                    restore_from: Some(self.snapshots.snapshot_dir(snapshot_id)),
                    network_mode: NetworkMode::DynamicProxy,
                    serial_log: Some(run_dir.join("serial.log")),
                    control_sock: control_sock.clone(),
                    dial_sock: dial_sock.clone(),
                    vsock_sock: None,
                    inherited_lease_fds: vec![],
                    display_width: params
                        .get("display_width")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32),
                    display_height: params
                        .get("display_height")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32),
                };
                let rec = VmRecord {
                    vm_id: new_vm_id.clone(),
                    name: new_vm_id.clone(),
                    profile: manifest.profile,
                    state: VmState::Created,
                    pid: None,
                    cpus,
                    memory_mib,
                    dial_sock,
                    control_sock,
                    network_mode: NetworkMode::DynamicProxy,
                    parent_snapshot: Some(snapshot_id.to_string()),
                    created_at_unix_ms: now_unix_ms(),
                };
                self.vms.lock().insert(
                    new_vm_id.clone(),
                    PersistedVm {
                        record: rec,
                        config: cfg,
                    },
                );
                self.persist_vms()?;
                let started = self.start_vm(&new_vm_id)?;
                Ok(serde_json::to_value(started)?)
            }
            "list_snapshots" => {
                let list = self.snapshots.list_published()?;
                Ok(serde_json::to_value(list)?)
            }
            "gc_snapshots" => {
                let report = self.snapshots.run_gc(&std::collections::HashSet::new())?;
                Ok(serde_json::to_value(report)?)
            }
            other => bail!("unknown RPC method: {other}"),
        }
    }

    fn start_vm(&self, vm_id: &str) -> Result<VmRecord> {
        let persisted = self
            .vms
            .lock()
            .get(vm_id)
            .cloned()
            .with_context(|| format!("unknown vm_id {vm_id}"))?;

        let run_dir = self.data_dir.join("run").join(vm_id);
        std::fs::create_dir_all(&run_dir)?;
        let cfg_path = run_dir.join("config.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&persisted.config)?)?;

        // Acquire ancestor-chain `flock(LOCK_SH)` leases and mark inheritable across exec!
        let _inherited_leases = if let Some(ref snap_id) = persisted.config.snapshot_parent_id {
            let (_chain, leases) = self.snapshots.acquire_chain_leases(snap_id)?;
            let _fds = leases.clear_cloexec_for_exec()?;
            Some(leases)
        } else {
            None
        };

        let mut cmd = Command::new(&self.vmm_bin);
        cmd.arg("--config")
            .arg(&cfg_path)
            .arg("--snapshots-dir")
            .arg(self.data_dir.join("snapshots"))
            .arg("--run-dir")
            .arg(&run_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        if let Some(ref img_id) = persisted.config.image_id {
            if let Some(img) = self.images.lock().get(img_id) {
                cmd.arg("--root-disk").arg(&img.root_path);
                if let Some(ref aux) = img.aux_path {
                    cmd.arg("--aux-disk").arg(aux);
                }
            }
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("spawn nai-vmm ({})", self.vmm_bin.display()))?;
        let pid = child.id();

        self.children.lock().insert(vm_id.to_string(), child);
        self.dial_registry
            .register(vm_id.to_string(), persisted.record.dial_sock.clone());

        let mut vms = self.vms.lock();
        let entry = vms.get_mut(vm_id).unwrap();
        entry.record.state = VmState::Running;
        entry.record.pid = Some(pid);
        let out = entry.record.clone();
        drop(vms);
        self.persist_vms()?;
        Ok(out)
    }

    fn stop_vm(&self, vm_id: &str) -> Result<VmRecord> {
        if let Some(mut child) = self.children.lock().remove(vm_id) {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.dial_registry.unregister(vm_id);
        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = VmState::Stopped;
        entry.record.pid = None;
        let out = entry.record.clone();
        drop(vms);
        self.persist_vms()?;
        Ok(out)
    }
}

fn req_str<'a>(params: &'a Value, key: &str) -> Result<&'a str> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .with_context(|| format!("missing string parameter `{key}`"))
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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

    // Start JSON-line RPC UDS server
    let rpc_sock = data_dir.join("manager.sock");
    let _ = std::fs::remove_file(&rpc_sock);
    let listener = UnixListener::bind(&rpc_sock)
        .with_context(|| format!("bind manager.sock at {}", rpc_sock.display()))?;
    tracing::info!(socket = %rpc_sock.display(), "nai-manager RPC ready");

    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_rpc_client(stream, st).await {
                tracing::debug!(error = %e, "rpc client disconnected");
            }
        });
    }
}

async fn handle_rpc_client(stream: UnixStream, state: Arc<ManagerState>) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    while reader.read_line(&mut line).await? > 0 {
        let resp = match serde_json::from_str::<RpcRequest>(line.trim()) {
            Ok(req) => state.handle_rpc(req),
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

fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join(".nai")
}

fn default_vmm_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("nai-vmm");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from("nai-vmm")
}

fn load_json_map<T: serde::de::DeserializeOwned>(path: &Path) -> Result<HashMap<String, T>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let data = std::fs::read(path)?;
    Ok(serde_json::from_slice(&data)?)
}

fn save_json_map<T: serde::Serialize>(path: &Path, map: &HashMap<String, T>) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(map)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}
