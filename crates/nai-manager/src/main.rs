//! `nai-manager`: Control-plane daemon for `nai`.
//!
//! - Serves JSON-line RPC (`RpcRequest` / `RpcResponse`) over `<data_dir>/manager.sock`.
//! - Hosts the rootless `agentenv`-compatible `DynamicProxyServer` (`127.0.0.1:8000`).
//! - Manages base images (OverlayBD / raw APFS), VM lifecycles, COW snapshot forks,
//!   ancestor `flock(LOCK_SH)` lease inheritance into `nai-vmm`, and crash-safe GC.

use anyhow::{bail, Context, Result};
use clap::Parser;
use nai_net::{default_dial_sock_path, dial_guest_tcp, DynamicProxyServer, VmDialRegistry};
use nai_protocol::{
    AgentMountDirective, AgentMountKind, BindMountSpec, BootMode, DiskBackendKind, DiskMountMode,
    DiskMountSpec, ImageRecord, MountSlotKind, MountSpec, NetworkMode, ResumeContext, RpcRequest,
    RpcResponse, SnapshotMountSlot, VmConfig, VmRecord, VmState,
};
use nai_snapshot::SnapshotStore;
use nai_storage::{create_empty_obd_disk, import_raw_to_layer};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

const NAI_AGENT_GUEST_PORT: u16 = 9900;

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

    async fn handle_rpc(&self, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        match self.dispatch_rpc(&req.method, req.params).await {
            Ok(val) => RpcResponse::ok(id, val),
            Err(e) => RpcResponse::err(id, -32000, format!("{e:#}")),
        }
    }

    async fn dispatch_rpc(&self, method: &str, params: Value) -> Result<Value> {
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
                nai_protocol::validate_mount_specs(
                    config.profile,
                    config.aux_disk.is_some(),
                    &config.mounts,
                    config.reserved_fs_slots,
                )
                .map_err(|e| anyhow::anyhow!(e))?;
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
                let rec = self.start_vm(vm_id, None)?;
                Ok(serde_json::to_value(rec)?)
            }
            "stop_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let rec = self.stop_vm(vm_id)?;
                Ok(serde_json::to_value(rec)?)
            }
            "list_mounts" => {
                let vm_id = req_str(&params, "vm_id")?;
                let persisted = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .cloned()
                    .with_context(|| format!("unknown vm_id {vm_id}"))?;
                let live_vmm = if persisted.record.control_sock.exists() {
                    send_uds_rpc(&persisted.record.control_sock, "mounts", json!({}))
                        .await
                        .ok()
                } else {
                    None
                };
                Ok(json!({
                    "vm_id": vm_id,
                    "configured_mounts": persisted.config.mounts,
                    "reserved_fs_slots": persisted.config.reserved_fs_slots,
                    "live_vmm": live_vmm,
                }))
            }
            "sync_mounts" => {
                let vm_id = req_str(&params, "vm_id")?;
                let persisted = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .cloned()
                    .with_context(|| format!("unknown vm_id {vm_id}"))?;
                let directives = build_agent_directives(&persisted.config.mounts);
                let agent_resp = push_agent_request(
                    &persisted.record.dial_sock,
                    json!({
                        "op": "apply_mounts",
                        "mounts": directives,
                        "unmount_paths": Vec::<PathBuf>::new(),
                    }),
                )
                .await?;
                Ok(agent_resp)
            }
            "create_disk" => {
                let path = PathBuf::from(req_str(&params, "path")?);
                let size_bytes = params
                    .get("size_bytes")
                    .and_then(|v| v.as_u64())
                    .context("missing `size_bytes`")?;
                let format = params
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("raw");
                create_host_data_disk(&path, size_bytes, format)?;
                Ok(json!({
                    "path": path,
                    "size_bytes": size_bytes,
                    "format": format,
                }))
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
                let requested_mounts: Vec<MountSpec> = params
                    .get("mounts")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `mounts`")?
                    .unwrap_or_default();

                let (effective_mounts, unmount_paths) =
                    reconcile_fork_mounts(&manifest.mount_slots, &requested_mounts)?;
                let reserved_fs_slots = manifest
                    .mount_slots
                    .iter()
                    .filter(|s| s.kind == MountSlotKind::VirtioFs && s.reserved)
                    .count() as u8;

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
                    mounts: effective_mounts.clone(),
                    reserved_fs_slots,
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

                let resume_ctx = ResumeContext {
                    sandbox_id: new_vm_id.clone(),
                    epoch: (manifest.layer_depth + 1) as u64,
                    host_time_ns: now_unix_ns(),
                    env: BTreeMap::new(),
                    mounts: build_agent_directives(&effective_mounts),
                    unmount_paths,
                };
                let started = self.start_vm(&new_vm_id, Some(resume_ctx))?;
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

    fn start_vm(&self, vm_id: &str, resume_ctx: Option<ResumeContext>) -> Result<VmRecord> {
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

        // Asynchronously push mounts / ResumeContext to in-guest `nai-agent` once reachable.
        if let Some(ctx) = resume_ctx {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            tokio::spawn(async move {
                let payload = json!({ "op": "apply_resume", "ctx": ctx });
                if let Err(e) =
                    push_agent_with_retry(&dial_sock, payload, Duration::from_secs(20)).await
                {
                    tracing::warn!(
                        vm_id = %vm_id_owned,
                        error = %e,
                        "post-fork nai-agent resume push did not complete (agent may not be running in guest)"
                    );
                } else {
                    tracing::info!(
                        vm_id = %vm_id_owned,
                        "post-fork ResumeContext & mounts applied via nai-agent"
                    );
                }
            });
        } else if !persisted.config.mounts.is_empty() {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let directives = build_agent_directives(&persisted.config.mounts);
            tokio::spawn(async move {
                let payload = json!({
                    "op": "apply_mounts",
                    "mounts": directives,
                    "unmount_paths": Vec::<PathBuf>::new(),
                });
                if let Err(e) =
                    push_agent_with_retry(&dial_sock, payload, Duration::from_secs(90)).await
                {
                    tracing::debug!(
                        vm_id = %vm_id_owned,
                        error = %e,
                        "auto-mount via nai-agent timed out (run `nai vm mount-sync` once guest boots)"
                    );
                } else {
                    tracing::info!(
                        vm_id = %vm_id_owned,
                        "auto-mounted configured volumes via nai-agent"
                    );
                }
            });
        }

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

fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn build_agent_directives(mounts: &[MountSpec]) -> Vec<AgentMountDirective> {
    mounts
        .iter()
        .map(|m| match m {
            MountSpec::Bind(b) => AgentMountDirective {
                kind: AgentMountKind::VirtioFs {
                    tag: b.tag.clone(),
                    uid: b.uid,
                    gid: b.gid,
                },
                guest_path: Some(b.guest_path.clone()),
                read_only: b.read_only,
            },
            MountSpec::Disk(d) => AgentMountDirective {
                kind: AgentMountKind::VirtioBlk {
                    serial: d.id.clone(),
                    fs_type: d.fs_type.clone(),
                },
                guest_path: d.guest_path.clone(),
                read_only: d.mode == DiskMountMode::ReadOnly,
            },
        })
        .collect()
}

/// Reconcile requested fork mounts against the parent snapshot's frozen PCIe `mount_slots`.
///
/// Rules:
/// - Existing `VirtioFs` slots are matched first by exact `tag == slot.tag_or_id` or
///   exact `guest_path == slot.guest_path`.
/// - Remaining requested `Bind` mounts are dynamically bound into free pre-allocated
///   `reserved` `VirtioFs` slots (`nai-slot-0..N-1`), rewriting their tag to `slot.tag_or_id`.
/// - Unreferenced non-reserved parent `VirtioFs` slots are inherited automatically (e.g. `:ro` apps).
/// - Existing `VirtioBlk` slots can be overridden by matching `id` (or inherited in `:ro`/`:cow`).
///   Adding brand-new `VirtioBlk` PCIe devices on fork is rejected with a clear error.
/// - Returns `(effective_mounts, unmount_paths)` where `unmount_paths` lists stale parent
///   mountpoints that changed guest path on a rebound slot.
fn reconcile_fork_mounts(
    parent_slots: &[SnapshotMountSlot],
    requested: &[MountSpec],
) -> Result<(Vec<MountSpec>, Vec<PathBuf>)> {
    let mut req_binds: Vec<Option<BindMountSpec>> = Vec::new();
    let mut req_disks: Vec<Option<DiskMountSpec>> = Vec::new();
    for m in requested {
        match m {
            MountSpec::Bind(b) => req_binds.push(Some(b.clone())),
            MountSpec::Disk(d) => req_disks.push(Some(d.clone())),
        }
    }

    let mut slot_binds: Vec<Option<BindMountSpec>> = vec![None; parent_slots.len()];
    let mut slot_disks: Vec<Option<DiskMountSpec>> = vec![None; parent_slots.len()];
    let mut unmount_paths: Vec<PathBuf> = Vec::new();

    // Pass 1: exact tag / guest_path matches on existing VirtioFs & VirtioBlk slots
    for (idx, slot) in parent_slots.iter().enumerate() {
        match slot.kind {
            MountSlotKind::VirtioFs => {
                let matched_pos = req_binds.iter().position(|opt| {
                    opt.as_ref().is_some_and(|b| {
                        b.tag == slot.tag_or_id
                            || slot
                                .guest_path
                                .as_ref()
                                .is_some_and(|gp| gp == &b.guest_path)
                    })
                });
                if let Some(pos) = matched_pos {
                    let mut b = req_binds[pos].take().unwrap();
                    if let Some(ref old_gp) = slot.guest_path {
                        if old_gp != &b.guest_path {
                            unmount_paths.push(old_gp.clone());
                        }
                    }
                    b.tag = slot.tag_or_id.clone();
                    slot_binds[idx] = Some(b);
                }
            }
            MountSlotKind::VirtioBlk => {
                let matched_pos = req_disks.iter().position(|opt| {
                    opt.as_ref().is_some_and(|d| {
                        d.id == slot.tag_or_id
                            || slot
                                .guest_path
                                .as_ref()
                                .is_some_and(|gp| d.guest_path.as_ref() == Some(gp))
                    })
                });
                if let Some(pos) = matched_pos {
                    let mut d = req_disks[pos].take().unwrap();
                    if let Some(ref old_gp) = slot.guest_path {
                        if d.guest_path.as_ref() != Some(old_gp) {
                            unmount_paths.push(old_gp.clone());
                        }
                    }
                    d.id = slot.tag_or_id.clone();
                    slot_disks[idx] = Some(d);
                }
            }
        }
    }

    // Pass 2: assign remaining requested Bind mounts into free reserved VirtioFs slots
    for req_opt in &mut req_binds {
        let Some(mut b) = req_opt.take() else {
            continue;
        };
        let free_reserved = parent_slots.iter().enumerate().position(|(idx, slot)| {
            slot.kind == MountSlotKind::VirtioFs && slot.reserved && slot_binds[idx].is_none()
        });
        if let Some(idx) = free_reserved {
            b.tag = parent_slots[idx].tag_or_id.clone();
            slot_binds[idx] = Some(b);
        } else {
            let total_reserved = parent_slots
                .iter()
                .filter(|s| s.kind == MountSlotKind::VirtioFs && s.reserved)
                .count();
            bail!(
                "cannot attach new bind mount '{}' -> '{}' on fork: no free reserved virtio-fs slots \
                 (parent snapshot has {} reserved slot(s); recreate the base VM with `--mount-slots N`)",
                b.host_path.display(),
                b.guest_path.display(),
                total_reserved
            );
        }
    }

    // Reject any brand-new Disk mounts that do not match an existing VirtioBlk PCIe slot
    if let Some(extra_disk) = req_disks.into_iter().flatten().next() {
        bail!(
            "cannot hot-add new virtio-blk data disk '{}' during snapshot fork; \
             attach it before snapshotting or use a virtio-fs bind mount with `--mount-slots`",
            extra_disk.id
        );
    }

    // Pass 3: inherit unreferenced parent mounts in deterministic slot order
    let mut effective = Vec::new();
    for (idx, slot) in parent_slots.iter().enumerate() {
        match slot.kind {
            MountSlotKind::VirtioFs => {
                if let Some(b) = slot_binds[idx].take() {
                    effective.push(MountSpec::Bind(b));
                } else if !slot.reserved {
                    if let (Some(hp), Some(gp)) = (&slot.host_path, &slot.guest_path) {
                        effective.push(MountSpec::Bind(BindMountSpec {
                            tag: slot.tag_or_id.clone(),
                            host_path: hp.clone(),
                            guest_path: gp.clone(),
                            read_only: slot.read_only,
                            uid: slot.uid,
                            gid: slot.gid,
                            cache: slot.cache,
                            xattr: slot.xattr,
                        }));
                    }
                }
            }
            MountSlotKind::VirtioBlk => {
                if let Some(d) = slot_disks[idx].take() {
                    effective.push(MountSpec::Disk(d));
                } else if let Some(ref hp) = slot.host_path {
                    effective.push(MountSpec::Disk(DiskMountSpec {
                        id: slot.tag_or_id.clone(),
                        source_path: hp.clone(),
                        guest_path: slot.guest_path.clone(),
                        backend: slot.backend,
                        mode: if slot.read_only {
                            DiskMountMode::ReadOnly
                        } else {
                            // Never share LOCK_EX direct writes across forks; default to COW
                            DiskMountMode::Cow
                        },
                        snapshot: slot.snapshot_disk,
                        fs_type: slot.fs_type.clone(),
                        overlaybd_lower_layers: Vec::new(),
                    }));
                }
            }
        }
    }

    Ok((effective, unmount_paths))
}

fn create_host_data_disk(path: &Path, size_bytes: u64, format: &str) -> Result<()> {
    if size_bytes == 0 || size_bytes % 512 != 0 {
        bail!("disk size ({size_bytes}) must be a non-zero multiple of 512 bytes");
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match format {
        "obd" | "overlaybd" => {
            create_empty_obd_disk(path, size_bytes)?;
        }
        "raw" | "img" => {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(path)
                .with_context(|| format!("create raw disk {}", path.display()))?;
            f.set_len(size_bytes)?;
        }
        other => bail!("unsupported disk format '{other}' (expected raw or obd)"),
    }
    Ok(())
}

async fn send_uds_rpc(sock_path: &Path, method: &str, params: Value) -> Result<Value> {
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

async fn push_agent_request(dial_sock: &Path, payload: Value) -> Result<Value> {
    let stream = dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT)
        .await
        .with_context(|| {
            format!(
                "dial guest nai-agent (port {NAI_AGENT_GUEST_PORT}) via {}",
                dial_sock.display()
            )
        })?;
    let (r, mut w) = stream.into_split();
    let mut line = serde_json::to_vec(&payload)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await?;
    let mut reader = BufReader::new(r);
    let mut resp_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(30), reader.read_line(&mut resp_line))
        .await
        .context("timed out waiting for nai-agent response")??;
    if n == 0 {
        bail!("nai-agent closed connection without response");
    }
    let val: Value = serde_json::from_str(resp_line.trim())?;
    Ok(val)
}

async fn push_agent_with_retry(
    dial_sock: &Path,
    payload: Value,
    max_wait: Duration,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + max_wait;
    let mut delay = Duration::from_millis(250);
    loop {
        match push_agent_request(dial_sock, payload.clone()).await {
            Ok(v) => return Ok(v),
            Err(e) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(e);
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::FsXattrMode;

    fn make_fs_slot(dev: u8, tag: &str, host: Option<&str>, guest: Option<&str>, reserved: bool) -> SnapshotMountSlot {
        SnapshotMountSlot {
            dev_index: dev,
            kind: MountSlotKind::VirtioFs,
            tag_or_id: tag.into(),
            host_path: host.map(PathBuf::from),
            guest_path: guest.map(PathBuf::from),
            capacity_bytes: None,
            read_only: true,
            reserved,
            mode: None,
            snapshot_disk: false,
            backend: None,
            fs_type: None,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::NoQuarantine,
        }
    }

    #[test]
    fn fork_rebind_uses_reserved_slot_and_inherits_parent_app() {
        let parent_slots = vec![
            make_fs_slot(
                6,
                "app-xcode",
                Some("/Applications/Xcode.app"),
                Some("/Applications/Xcode.app"),
                false,
            ),
            make_fs_slot(7, "nai-slot-0", None, None, true),
        ];
        let requested = vec![MountSpec::Bind(BindMountSpec {
            tag: "workspace".into(),
            host_path: PathBuf::from("/tmp/repo-branch-a"),
            guest_path: PathBuf::from("/workspace"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
        })];

        let (eff, unmounts) = reconcile_fork_mounts(&parent_slots, &requested).unwrap();
        assert!(unmounts.is_empty());
        assert_eq!(eff.len(), 2);
        match &eff[0] {
            MountSpec::Bind(b) => {
                assert_eq!(b.tag, "app-xcode");
                assert_eq!(b.host_path, PathBuf::from("/Applications/Xcode.app"));
            }
            _ => panic!("expected bind"),
        }
        match &eff[1] {
            MountSpec::Bind(b) => {
                // Rewritten to the reserved slot's frozen PCIe tag!
                assert_eq!(b.tag, "nai-slot-0");
                assert_eq!(b.host_path, PathBuf::from("/tmp/repo-branch-a"));
                assert_eq!(b.guest_path, PathBuf::from("/workspace"));
                assert!(!b.read_only);
            }
            _ => panic!("expected bind"),
        }
    }

    #[test]
    fn fork_rejects_excess_bind_mounts_without_reserved_slots() {
        let parent_slots = vec![make_fs_slot(
            6,
            "app-vscode",
            Some("/Applications/Visual Studio Code.app"),
            Some("/Applications/Visual Studio Code.app"),
            false,
        )];
        let requested = vec![MountSpec::Bind(BindMountSpec {
            tag: "extra".into(),
            host_path: PathBuf::from("/tmp/work"),
            guest_path: PathBuf::from("/work"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
        })];
        let err = reconcile_fork_mounts(&parent_slots, &requested).unwrap_err();
        assert!(err.to_string().contains("--mount-slots"));
    }
}
