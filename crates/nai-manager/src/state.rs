use crate::mounts::{
    build_agent_directives, create_host_data_disk, push_agent_request, push_agent_with_retry,
    reconcile_fork_mounts,
};
use crate::{load_json_map, now_unix_ms, now_unix_ns, req_str, save_json_map, send_uds_rpc};
use anyhow::{bail, Context, Result};
use nai_net::{default_dial_sock_path, VmDialRegistry};
use nai_protocol::{
    BootMode, DiskBackendKind, ImageRecord, MountSlotKind, MountSpec, NetworkMode, PortMapping,
    ResumeContext, RpcRequest, RpcResponse, VmConfig, VmRecord, VmState,
};
use nai_snapshot::SnapshotStore;
use nai_storage::import_raw_to_layer;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedVm {
    record: VmRecord,
    config: VmConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct VolumeRecord {
    pub name: String,
    pub path: PathBuf,
    pub format: String,
    pub mode: String,
    pub size_bytes: u64,
    pub created_at_unix_ms: u64,
}

pub(crate) struct ManagerState {
    data_dir: PathBuf,
    vmm_bin: PathBuf,
    proxy_bind: SocketAddr,
    snapshots: SnapshotStore,
    pub(crate) dial_registry: Arc<VmDialRegistry>,
    images: Mutex<HashMap<String, ImageRecord>>,
    vms: Mutex<HashMap<String, PersistedVm>>,
    volumes: Mutex<HashMap<String, VolumeRecord>>,
    children: Mutex<HashMap<String, Child>>,
}

impl ManagerState {
    pub(crate) fn new(
        data_dir: PathBuf,
        vmm_bin: PathBuf,
        proxy_bind: SocketAddr,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(data_dir.join("images"))?;
        std::fs::create_dir_all(data_dir.join("run"))?;
        std::fs::create_dir_all(data_dir.join("volumes"))?;
        let snapshots = SnapshotStore::new(data_dir.join("snapshots"))?;
        let images = load_json_map(&data_dir.join("images.json"))?;
        let vms = load_json_map(&data_dir.join("vms.json"))?;
        let volumes = load_json_map(&data_dir.join("volumes.json"))?;
        Ok(Arc::new(Self {
            data_dir,
            vmm_bin,
            proxy_bind,
            snapshots,
            dial_registry: VmDialRegistry::new(),
            images: Mutex::new(images),
            vms: Mutex::new(vms),
            volumes: Mutex::new(volumes),
            children: Mutex::new(HashMap::new()),
        }))
    }

    fn persist_images(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("images.json"), &self.images.lock())
    }

    fn persist_vms(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("vms.json"), &self.vms.lock())
    }

    fn persist_volumes(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("volumes.json"), &self.volumes.lock())
    }

    fn reap_exited_children(&self) {
        let mut exited: Vec<(String, bool)> = Vec::new();
        {
            let mut children = self.children.lock();
            let ids: Vec<String> = children.keys().cloned().collect();
            for id in ids {
                if let Some(child) = children.get_mut(&id) {
                    if let Ok(Some(status)) = child.try_wait() {
                        exited.push((id.clone(), status.success()));
                        children.remove(&id);
                    }
                }
            }
        }
        if exited.is_empty() {
            return;
        }
        {
            let mut vms = self.vms.lock();
            for (id, ok) in &exited {
                self.dial_registry.unregister(id);
                if let Some(entry) = vms.get_mut(id) {
                    entry.record.state = if *ok {
                        VmState::Stopped
                    } else {
                        VmState::Failed
                    };
                    entry.record.pid = None;
                }
            }
        }
        let _ = self.persist_vms();
    }

    fn normalized_vm_record(p: &PersistedVm) -> VmRecord {
        let mut rec = p.record.clone();
        if rec.image_id.is_none() {
            rec.image_id = p.config.image_id.clone();
        }
        if rec.ports.is_empty() && !p.config.ports.is_empty() {
            rec.ports = p.config.ports.clone();
        }
        rec
    }

    pub(crate) async fn handle_rpc(&self, req: RpcRequest) -> RpcResponse {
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
                "data_dir": self.data_dir,
                "pid": std::process::id(),
            })),
            "list_images" => {
                let mut list: Vec<ImageRecord> = self.images.lock().values().cloned().collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(serde_json::to_value(list)?)
            }
            "inspect_image" => {
                let image_id = req_str(&params, "image_id")?;
                let rec = self
                    .images
                    .lock()
                    .get(image_id)
                    .cloned()
                    .with_context(|| format!("unknown image '{image_id}'"))?;
                Ok(serde_json::to_value(rec)?)
            }
            "delete_image" => {
                let image_id = req_str(&params, "image_id")?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                self.reap_exited_children();

                if !self.images.lock().contains_key(image_id) {
                    bail!("unknown image '{image_id}'");
                }

                let referencing_vms: Vec<String> = self
                    .vms
                    .lock()
                    .values()
                    .filter(|v| v.config.image_id.as_deref() == Some(image_id))
                    .map(|v| v.record.vm_id.clone())
                    .collect();
                if !referencing_vms.is_empty() && !force {
                    let mut refs = referencing_vms;
                    refs.sort();
                    bail!(
                        "image '{image_id}' is referenced by VM(s): {} (remove them first or pass --force)",
                        refs.join(", ")
                    );
                }

                self.images.lock().remove(image_id);
                self.persist_images()?;
                if let Some(dir) = safe_child_path(&self.data_dir.join("images"), image_id) {
                    if dir.exists() {
                        let _ = std::fs::remove_dir_all(&dir);
                    }
                }
                Ok(json!({
                    "image_id": image_id,
                    "deleted": true,
                }))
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
                    root_path: layer_path.clone(),
                    layers: vec![layer_path],
                    aux_path: None,
                    ecid: None,
                    kernel_path: None,
                    boot_args: None,
                    oci_reference: None,
                    oci_digest: None,
                    virtual_size,
                    created_at_unix_ms: now_unix_ms(),
                };
                self.images.lock().insert(image_id.to_string(), rec.clone());
                self.persist_images()?;
                Ok(serde_json::to_value(rec)?)
            }
            "register_image" => {
                let rec: ImageRecord = serde_json::from_value(
                    params.get("record").cloned().context("missing record")?,
                )?;
                self.images.lock().insert(rec.name.clone(), rec.clone());
                self.persist_images()?;
                Ok(serde_json::to_value(rec)?)
            }
            "list_vms" => {
                self.reap_exited_children();
                let mut list: Vec<VmRecord> = self
                    .vms
                    .lock()
                    .values()
                    .map(Self::normalized_vm_record)
                    .collect();
                list.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
                Ok(serde_json::to_value(list)?)
            }
            "inspect_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let persisted = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .cloned()
                    .with_context(|| format!("unknown vm '{vm_id}'"))?;
                let record = Self::normalized_vm_record(&persisted);
                let live_status = if record.state == VmState::Running
                    && record.control_sock.exists()
                {
                    send_uds_rpc(&record.control_sock, "status", json!({}))
                        .await
                        .ok()
                } else {
                    None
                };
                Ok(json!({
                    "type": "vm",
                    "record": record,
                    "config": persisted.config,
                    "live_status": live_status,
                }))
            }
            "delete_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let state = self
                    .vms
                    .lock()
                    .get(vm_id)
                    .map(|v| v.record.state)
                    .with_context(|| format!("unknown vm '{vm_id}'"))?;
                if matches!(state, VmState::Running | VmState::Paused) {
                    if !force {
                        bail!("VM '{vm_id}' is running; stop it first or pass --force");
                    }
                    self.stop_vm(vm_id)?;
                }
                self.vms.lock().remove(vm_id);
                self.persist_vms()?;
                if let Some(run_dir) = safe_child_path(&self.data_dir.join("run"), vm_id) {
                    if run_dir.exists() {
                        let _ = std::fs::remove_dir_all(&run_dir);
                    }
                }
                Ok(json!({
                    "vm_id": vm_id,
                    "deleted": true,
                }))
            }
            "create_vm" => {
                let mut config: VmConfig = serde_json::from_value(
                    params.get("config").cloned().context("missing config")?,
                )?;
                if safe_child_path(&self.data_dir.join("run"), &config.vm_id).is_none() {
                    bail!("invalid vm_id '{}'", config.vm_id);
                }
                if self.vms.lock().contains_key(&config.vm_id) {
                    bail!("VM '{}' already exists", config.vm_id);
                }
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
                    image_id: config.image_id.clone(),
                    parent_snapshot: config.snapshot_parent_id.clone(),
                    ports: config.ports.clone(),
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
                if safe_child_path(&self.data_dir.join("run"), &new_vm_id).is_none() {
                    bail!("invalid vm_id '{new_vm_id}'");
                }
                if self.vms.lock().contains_key(&new_vm_id) {
                    bail!("VM '{new_vm_id}' already exists");
                }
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
                let requested_ports: Vec<PortMapping> = params
                    .get("ports")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `ports`")?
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
                        firmware_path: nai_protocol::default_firmware_path(),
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
                    display_hidpi: params
                        .get("display_hidpi")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    mounts: effective_mounts.clone(),
                    reserved_fs_slots,
                    ports: requested_ports.clone(),
                    camera: params
                        .get("camera")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    camera_label: params
                        .get("camera_label")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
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
                    image_id: None,
                    parent_snapshot: Some(snapshot_id.to_string()),
                    ports: requested_ports,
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
            "inspect_snapshot" => {
                let snapshot_id = req_str(&params, "snapshot_id")?;
                let manifest = self.snapshots.load_manifest(snapshot_id)?;
                let size_bytes = self.snapshots.snapshot_dir_size(snapshot_id);
                let leased = self.snapshots.is_leased(snapshot_id)?;
                Ok(json!({
                    "type": "snapshot",
                    "manifest": manifest,
                    "size_bytes": size_bytes,
                    "leased": leased,
                }))
            }
            "delete_snapshot" => {
                self.reap_exited_children();
                let snapshot_id = req_str(&params, "snapshot_id")?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut referencing: Vec<String> = Vec::new();
                for v in self.vms.lock().values() {
                    if v.record.parent_snapshot.as_deref() == Some(snapshot_id) {
                        if matches!(v.record.state, VmState::Running | VmState::Paused) {
                            bail!(
                                "snapshot '{snapshot_id}' is in use by running VM '{}'",
                                v.record.vm_id
                            );
                        }
                        referencing.push(v.record.vm_id.clone());
                    }
                }
                if !referencing.is_empty() && !force {
                    referencing.sort();
                    bail!(
                        "snapshot '{snapshot_id}' is referenced by VM(s): {} (remove them first or pass --force)",
                        referencing.join(", ")
                    );
                }
                let bytes = self.snapshots.delete_snapshot(snapshot_id)?;
                Ok(json!({
                    "snapshot_id": snapshot_id,
                    "deleted": true,
                    "bytes_reclaimed": bytes,
                }))
            }
            "gc_snapshots" => {
                let dry_run = params
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let report = self
                    .snapshots
                    .run_gc_with_options(&std::collections::HashSet::new(), dry_run)?;
                Ok(serde_json::to_value(report)?)
            }
            "list_volumes" => {
                let mut list: Vec<VolumeRecord> = self.volumes.lock().values().cloned().collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(serde_json::to_value(list)?)
            }
            "inspect_volume" => {
                let name = req_str(&params, "name")?;
                let rec = self
                    .volumes
                    .lock()
                    .get(name)
                    .cloned()
                    .with_context(|| format!("unknown volume '{name}'"))?;
                Ok(serde_json::to_value(rec)?)
            }
            "create_volume" => {
                let name = req_str(&params, "name")?;
                if safe_child_path(&self.data_dir.join("volumes"), name).is_none() {
                    bail!("invalid volume name '{name}'");
                }
                if self.volumes.lock().contains_key(name) {
                    bail!("volume '{name}' already exists");
                }
                let size_bytes = params
                    .get("size_bytes")
                    .and_then(|v| v.as_u64())
                    .context("missing `size_bytes`")?;
                let format = params
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("raw")
                    .to_string();
                let mode = params
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("exclusive")
                    .to_string();
                if !matches!(mode.as_str(), "exclusive" | "ro") {
                    bail!("invalid volume mode '{mode}' (expected exclusive or ro)");
                }
                let ext = match format.as_str() {
                    "obd" | "overlaybd" => "obd",
                    "raw" | "img" => "raw",
                    other => bail!("unsupported volume format '{other}' (expected raw or obd)"),
                };
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.data_dir.join("volumes").join(format!("{name}.{ext}")));
                create_host_data_disk(&path, size_bytes, &format)?;
                let rec = VolumeRecord {
                    name: name.to_string(),
                    path,
                    format: ext.to_string(),
                    mode,
                    size_bytes,
                    created_at_unix_ms: now_unix_ms(),
                };
                self.volumes.lock().insert(name.to_string(), rec.clone());
                self.persist_volumes()?;
                Ok(serde_json::to_value(rec)?)
            }
            "delete_volume" => {
                self.reap_exited_children();
                let name = req_str(&params, "name")?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rec = self
                    .volumes
                    .lock()
                    .get(name)
                    .cloned()
                    .with_context(|| format!("unknown volume '{name}'"))?;
                let mut attached: Vec<String> = Vec::new();
                for v in self.vms.lock().values() {
                    let uses = v.config.mounts.iter().any(|m| match m {
                        MountSpec::Disk(d) => d.source_path == rec.path || d.id == rec.name,
                        MountSpec::Bind(b) => b.host_path == rec.path,
                    });
                    if uses {
                        attached.push(v.record.vm_id.clone());
                    }
                }
                if !attached.is_empty() && !force {
                    attached.sort();
                    bail!(
                        "volume '{name}' is referenced by VM(s): {} (remove them first or pass --force)",
                        attached.join(", ")
                    );
                }
                self.volumes.lock().remove(name);
                self.persist_volumes()?;
                if rec.path.exists() {
                    let _ = std::fs::remove_file(&rec.path);
                }
                Ok(json!({
                    "name": name,
                    "deleted": true,
                }))
            }
            "system_df" => {
                self.reap_exited_children();
                let images_count = self.images.lock().len();
                let vms_count = self.vms.lock().len();
                let volumes_count = self.volumes.lock().len();
                let snapshots_count = self.snapshots.list_published().map(|s| s.len()).unwrap_or(0);
                let images_bytes = dir_size_recursive(&self.data_dir.join("images"));
                let lazy_cache_bytes = dir_size_recursive(&self.data_dir.join("registryfs-cache"));
                let snapshots_bytes = dir_size_recursive(&self.data_dir.join("snapshots"));
                let vm_uppers_bytes = dir_size_recursive(&self.data_dir.join("run"));
                let volumes_bytes = dir_size_recursive(&self.data_dir.join("volumes"));
                let reclaimable_snapshots = self
                    .snapshots
                    .run_gc_with_options(&std::collections::HashSet::new(), true)
                    .map(|r| r.bytes_reclaimed)
                    .unwrap_or(0);
                Ok(json!({
                    "data_dir": self.data_dir,
                    "categories": [
                        {
                            "kind": "images",
                            "count": images_count,
                            "size_bytes": images_bytes,
                            "reclaimable_bytes": 0u64,
                        },
                        {
                            "kind": "lazy_cache",
                            "count": 0usize,
                            "size_bytes": lazy_cache_bytes,
                            "reclaimable_bytes": lazy_cache_bytes,
                        },
                        {
                            "kind": "snapshots",
                            "count": snapshots_count,
                            "size_bytes": snapshots_bytes,
                            "reclaimable_bytes": reclaimable_snapshots,
                        },
                        {
                            "kind": "vm_uppers",
                            "count": vms_count,
                            "size_bytes": vm_uppers_bytes,
                            "reclaimable_bytes": 0u64,
                        },
                        {
                            "kind": "volumes",
                            "count": volumes_count,
                            "size_bytes": volumes_bytes,
                            "reclaimable_bytes": 0u64,
                        },
                    ],
                    "total_bytes": images_bytes + lazy_cache_bytes + snapshots_bytes + vm_uppers_bytes + volumes_bytes,
                }))
            }
            other => bail!("unknown RPC method: {other}"),
        }
    }

    fn start_vm(&self, vm_id: &str, resume_ctx: Option<ResumeContext>) -> Result<VmRecord> {
        let mut persisted = self
            .vms
            .lock()
            .get(vm_id)
            .cloned()
            .with_context(|| format!("unknown vm_id {vm_id}"))?;

        let resolved_img = persisted.config.image_id.as_ref().and_then(|img_id| {
            let images = self.images.lock();
            images.get(img_id).cloned().or_else(|| {
                images
                    .values()
                    .find(|rec| rec.oci_reference.as_deref() == Some(img_id.as_str()))
                    .cloned()
            })
        });
        if let Some(ref img) = resolved_img {
            if persisted.config.overlaybd_lower_layers.is_empty() && !img.layers.is_empty() {
                persisted.config.overlaybd_lower_layers = img.layers.clone();
            }
            if let nai_protocol::BootMode::Ambrosia {
                ref mut ecid,
                ref mut boot_args,
                ..
            } = persisted.config.boot_mode
            {
                if ecid.is_none() {
                    *ecid = img.ecid;
                }
                if boot_args.is_none() {
                    *boot_args = img.boot_args.clone();
                }
            }
        }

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

        if let Some(ref img) = resolved_img {
            cmd.arg("--root-disk").arg(&img.root_path);
            if let Some(ref aux) = img.aux_path {
                cmd.arg("--aux-disk").arg(aux);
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
                        "auto-mount via nai-agent timed out (run `nai mount sync {vm_id_owned}` once guest boots)"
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
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        self.persist_vms()?;
        Ok(out)
    }
}

fn safe_child_path(base: &std::path::Path, name: &str) -> Option<PathBuf> {
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let rel = std::path::Path::new(name);
    let mut components = rel.components();
    let first = components.next()?;
    if !matches!(first, std::path::Component::Normal(_)) || components.next().is_some() {
        return None;
    }
    Some(base.join(first.as_os_str()))
}

fn dir_size_recursive(dir: &std::path::Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                if md.is_file() {
                    total += md.len();
                } else if md.is_dir() {
                    total += dir_size_recursive(&e.path());
                }
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{DiskSnapshotArtifact, MachineProfile, SnapshotCommitMode, SnapshotManifest};

    fn test_state(tmp: &tempfile::TempDir) -> Arc<ManagerState> {
        ManagerState::new(
            tmp.path().to_path_buf(),
            PathBuf::from("/usr/bin/true"),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap()
    }

    async fn call(st: &ManagerState, method: &str, params: Value) -> RpcResponse {
        st.handle_rpc(RpcRequest {
            id: 1,
            method: method.to_string(),
            params,
        })
        .await
    }

    fn dummy_vm_config(data_dir: &std::path::Path, id: &str, image: &str) -> VmConfig {
        let run_dir = data_dir.join("run").join(id);
        VmConfig {
            vm_id: id.to_string(),
            name: id.to_string(),
            profile: MachineProfile::MacosHeadless,
            boot_mode: BootMode::Ambrosia {
                firmware_path: PathBuf::from("/tmp/ambrosia.bin"),
                boot_args: None,
                ecid: None,
            },
            cpus: 4,
            memory_mib: 4096,
            disk_backend: DiskBackendKind::OverlayBd,
            root_disk: run_dir.join("root.raw"),
            aux_disk: None,
            overlaybd_lower_layers: vec![],
            overlaybd_upper_dir: Some(run_dir.join("root-upper")),
            image_id: Some(image.to_string()),
            snapshot_parent_id: None,
            restore_from: None,
            network_mode: NetworkMode::DynamicProxy,
            serial_log: Some(run_dir.join("serial.log")),
            control_sock: run_dir.join(format!("vm-{id}.ctrl.sock")),
            dial_sock: default_dial_sock_path(&run_dir, id),
            vsock_sock: None,
            inherited_lease_fds: vec![],
            display_width: Some(1280),
            display_height: Some(800),
            display_hidpi: false,
            mounts: vec![],
            reserved_fs_slots: 0,
            ports: vec![PortMapping::parse_docker_spec("18080:8080").unwrap()],
            camera: None,
            camera_label: None,
        }
    }

    #[tokio::test]
    async fn vm_and_image_crud_and_reference_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        // Register an image
        let img_dir = tmp.path().join("images").join("demo:v1");
        std::fs::create_dir_all(&img_dir).unwrap();
        let root_file = img_dir.join("base.obd");
        std::fs::write(&root_file, b"demo").unwrap();
        let img = ImageRecord {
            name: "demo:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: root_file.clone(),
            layers: vec![root_file],
            aux_path: None,
            ecid: None,
            kernel_path: None,
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let r = call(&st, "register_image", json!({ "record": img })).await;
        assert!(r.error.is_none(), "{:?}", r.error);

        // Create VM referencing demo:v1
        let cfg = dummy_vm_config(tmp.path(), "vm-1", "demo:v1");
        let r = call(&st, "create_vm", json!({ "config": cfg })).await;
        assert!(r.error.is_none(), "{:?}", r.error);

        // Duplicate create must fail
        let dup = call(&st, "create_vm", json!({ "config": cfg })).await;
        assert!(dup.error.is_some());

        // Inspect VM returns record + config
        let insp = call(&st, "inspect_vm", json!({ "vm_id": "vm-1" })).await;
        assert!(insp.error.is_none());
        let val = insp.result.unwrap();
        assert_eq!(val["record"]["image_id"], "demo:v1");
        assert_eq!(val["record"]["ports"][0]["host_port"], 18080);

        // Deleting referenced image without force fails
        let r = call(&st, "delete_image", json!({ "image_id": "demo:v1" })).await;
        assert!(r.error.is_some());
        assert!(r.error.unwrap().message.contains("vm-1"));

        // Delete VM succeeds and removes run dir
        let r = call(&st, "delete_vm", json!({ "vm_id": "vm-1" })).await;
        assert!(r.error.is_none());
        assert!(!tmp.path().join("run").join("vm-1").exists());

        // Now deleting image succeeds and removes image dir
        let r = call(&st, "delete_image", json!({ "image_id": "demo:v1" })).await;
        assert!(r.error.is_none());
        assert!(!img_dir.exists());
    }

    #[tokio::test]
    async fn snapshot_delete_and_dry_run_gc_and_volumes_and_df() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        let manifest = SnapshotManifest {
            schema_version: 1,
            snapshot_id: "snap-1".to_string(),
            name: "snap-1".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            profile: MachineProfile::MacosHeadless,
            cpus: 4,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 4096,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![],
        };
        st.snapshots
            .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
            .unwrap();

        // Inspect snapshot
        let insp = call(&st, "inspect_snapshot", json!({ "snapshot_id": "snap-1" })).await;
        assert!(insp.error.is_none());
        assert_eq!(insp.result.unwrap()["leased"], false);

        // Dry-run GC keeps snapshot on disk
        let dry = call(&st, "gc_snapshots", json!({ "dry_run": true })).await;
        assert!(dry.error.is_none());
        assert_eq!(dry.result.unwrap()["dry_run"], true);
        assert!(st.snapshots.snapshot_dir("snap-1").exists());

        // Delete snapshot removes it
        let del = call(&st, "delete_snapshot", json!({ "snapshot_id": "snap-1" })).await;
        assert!(del.error.is_none());
        assert!(!st.snapshots.snapshot_dir("snap-1").exists());

        // Managed volume CRUD
        let v = call(
            &st,
            "create_volume",
            json!({ "name": "cache-vol", "size_bytes": 4096, "format": "raw", "mode": "exclusive" }),
        )
        .await;
        assert!(v.error.is_none(), "{:?}", v.error);
        let list = call(&st, "list_volumes", json!({})).await;
        assert_eq!(list.result.unwrap().as_array().unwrap().len(), 1);
        let df = call(&st, "system_df", json!({})).await;
        assert!(df.error.is_none());
        assert_eq!(df.result.unwrap()["categories"].as_array().unwrap().len(), 5);
        let dv = call(&st, "delete_volume", json!({ "name": "cache-vol" })).await;
        assert!(dv.error.is_none());
        assert!(!tmp.path().join("volumes").join("cache-vol.raw").exists());
    }

    #[test]
    fn safe_child_path_blocks_traversal() {
        let base = std::path::Path::new("/tmp/nai/run");
        assert!(safe_child_path(base, "vm-1").is_some());
        assert!(safe_child_path(base, "naios:26.5-core").is_some());
        assert!(safe_child_path(base, "").is_none());
        assert!(safe_child_path(base, "..").is_none());
        assert!(safe_child_path(base, "../etc").is_none());
        assert!(safe_child_path(base, "/abs").is_none());
        assert!(safe_child_path(base, "a/b").is_none());
    }
}
