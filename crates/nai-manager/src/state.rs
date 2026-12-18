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

pub(crate) struct ManagerState {
    data_dir: PathBuf,
    vmm_bin: PathBuf,
    proxy_bind: SocketAddr,
    snapshots: SnapshotStore,
    pub(crate) dial_registry: Arc<VmDialRegistry>,
    images: Mutex<HashMap<String, ImageRecord>>,
    vms: Mutex<HashMap<String, PersistedVm>>,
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
                    ports: requested_ports,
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
