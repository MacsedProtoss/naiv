use crate::events::EventBus;
use crate::metrics::MetricsStore;
use crate::mounts::{
    build_agent_directives, create_host_data_disk, push_agent_request, push_agent_with_retry,
    reconcile_fork_mounts,
};
use crate::tasks::TaskManager;
use crate::{load_json_map, now_unix_ms, now_unix_ns, req_str, save_json_map, send_uds_rpc};
use anyhow::{bail, Context, Result};
use nai_net::{default_dial_sock_path, AccessTokenManager, CompiledNetworkPolicy, VmDialRegistry};
use nai_protocol::{
    normalize_and_validate_networks, BootMode, DiskBackendKind, ImageRecord, MountSlotKind,
    MountSpec, NetworkAttachmentSpec, NetworkMode, NodeNetworkConfig, PortMapping, ResumeContext,
    RpcRequest, RpcResponse, SnapshotManifest, VmConfig, VmNetworkInfo, VmNetworkPolicy,
    VmNetworkPolicyUpdate, VmNetworkStats, VmRecord, VmState, NONE_NETWORK_NAME,
};
use nai_snapshot::SnapshotStore;
use nai_storage::import_raw_to_layer;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct StartingVmGuard(Arc<AtomicUsize>);

impl StartingVmGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for StartingVmGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PersistedVm {
    pub(crate) record: VmRecord,
    pub(crate) config: VmConfig,
}

/// Default virtual capacity (10 GiB sparse) when `nai volume create` or auto-created named/anonymous
/// volumes omit `--size`.
const DEFAULT_VOLUME_SIZE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct VolumeRecord {
    pub name: String,
    pub path: PathBuf,
    pub format: String,
    pub mode: String,
    pub size_bytes: u64,
    pub created_at_unix_ms: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub anonymous: bool,
    /// Optional ordered remote OverlayBD layer URIs (bottom-to-top: `oci://`, `s3://`, `oss://`,
    /// `http://`, `https://`) for zero-download lazy remote volumes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_layers: Vec<String>,
}

pub(crate) struct VmOperation<'a>(&'a Mutex<HashSet<String>>, &'a str);
impl Drop for VmOperation<'_> {
    fn drop(&mut self) {
        self.0.lock().remove(self.1);
    }
}

pub(crate) struct ManagerState {
    vm_operations: Mutex<HashSet<String>>,
    pub(crate) data_dir: PathBuf,
    vmm_bin: PathBuf,
    pub(crate) vmm_vphone_bin: PathBuf,
    tools_source: Mutex<crate::tools::ToolsSource>,
    pub(crate) proxy_bind: SocketAddr,
    pub(crate) storaged_sock: Option<PathBuf>,
    pub(crate) api_token: Option<String>,
    pub(crate) vm_starting_count: Arc<AtomicUsize>,
    pub(crate) snapshots: SnapshotStore,
    pub(crate) dial_registry: Arc<VmDialRegistry>,
    pub(crate) node_network: NodeNetworkConfig,
    pub(crate) access_tokens: Arc<AccessTokenManager>,
    pub(crate) network_update_lock: tokio::sync::Mutex<()>,
    pub(crate) images: Mutex<HashMap<String, ImageRecord>>,
    /// Per-reference single-flight locks serializing concurrent on-demand OCI pulls on this node.
    pub(crate) pull_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Single-flight set of canonical image names currently undergoing background warm-snapshot refresh.
    pub(crate) rewarm_in_flight: Mutex<HashSet<String>>,
    pub(crate) vms: Mutex<HashMap<String, PersistedVm>>,
    pub(crate) volumes: Mutex<HashMap<String, VolumeRecord>>,
    pub(crate) children: Mutex<HashMap<String, Child>>,
    pub(crate) active_builds: Mutex<HashMap<String, tokio_util::sync::CancellationToken>>,
    pub(crate) events: Arc<EventBus>,
    pub(crate) tasks: Arc<TaskManager>,
    pub(crate) metrics: Arc<MetricsStore>,
    pub(crate) shutdown: Arc<tokio::sync::Notify>,
}

impl ManagerState {
    #[allow(dead_code)]
    pub(crate) fn set_tools_source(&self, source: crate::tools::ToolsSource) {
        *self.tools_source.lock() = source;
    }

    pub(crate) fn resolve_tools(&self) -> Option<crate::tools::ResolvedTools> {
        let source = self.tools_source.lock().clone();
        match crate::tools::materialize_tools_dir(&self.data_dir, &source) {
            Ok(res) => res,
            Err(e) => {
                tracing::warn!(error = %e, "failed to materialize nai-tools dir");
                None
            }
        }
    }

    pub(crate) fn new(
        data_dir: PathBuf,
        proxy_bind: SocketAddr,
        storaged_sock: Option<PathBuf>,
        api_token: Option<String>,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(data_dir.join("images"))?;
        std::fs::create_dir_all(data_dir.join("run"))?;
        std::fs::create_dir_all(data_dir.join("volumes"))?;
        let snapshots = SnapshotStore::new(data_dir.join("snapshots"))?;
        let access_tokens = AccessTokenManager::load_or_create(&data_dir, None)?;
        let images = load_json_map(&data_dir.join("images.json"))?;
        let vms = load_json_map(&data_dir.join("vms.json"))?;
        let volumes = load_json_map(&data_dir.join("volumes.json"))?;
        let events = Arc::new(EventBus::new());
        let tasks = Arc::new(TaskManager::new(Arc::clone(&events)));
        let metrics = Arc::new(MetricsStore::new());
        Ok(Arc::new(Self {
            data_dir,
            vmm_bin: crate::default_vmm_bin(),
            vmm_vphone_bin: crate::default_vmm_vphone_bin(),
            vm_operations: Default::default(),
            tools_source: Mutex::new(crate::tools::ToolsSource::default()),
            proxy_bind,
            storaged_sock,
            api_token: api_token.filter(|t| !t.trim().is_empty()),
            vm_starting_count: Arc::new(AtomicUsize::new(0)),
            snapshots,
            dial_registry: VmDialRegistry::new(),
            node_network: NodeNetworkConfig::default(),
            access_tokens,
            network_update_lock: tokio::sync::Mutex::new(()),
            images: Mutex::new(images),
            pull_locks: Mutex::new(HashMap::new()),
            rewarm_in_flight: Mutex::new(HashSet::new()),
            vms: Mutex::new(vms),
            volumes: Mutex::new(volumes),
            children: Mutex::new(HashMap::new()),
            active_builds: Mutex::new(HashMap::new()),
            events,
            tasks,
            metrics,
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }))
    }

    pub(crate) fn with_network(
        mut self: Arc<Self>,
        node_network: NodeNetworkConfig,
        access_token_seed: Option<&str>,
    ) -> Result<Arc<Self>> {
        let access_tokens = AccessTokenManager::load_or_create(&self.data_dir, access_token_seed)?;
        let s = Arc::get_mut(&mut self).expect("ManagerState uniquely owned during construction");
        s.node_network = node_network;
        s.access_tokens = access_tokens;
        Ok(self)
    }

    pub(crate) fn with_vmm_bin(mut self: Arc<Self>, vmm_bin: PathBuf) -> Arc<Self> {
        let s = Arc::get_mut(&mut self).expect("ManagerState uniquely owned during construction");
        s.vmm_bin = vmm_bin;
        self
    }

    pub(crate) fn with_vmm_vphone_bin(mut self: Arc<Self>, vmm_vphone_bin: PathBuf) -> Arc<Self> {
        let s = Arc::get_mut(&mut self).expect("ManagerState uniquely owned during construction");
        s.vmm_vphone_bin = vmm_vphone_bin;
        self
    }

    fn vmm_bin_for(&self, profile: nai_protocol::MachineProfile) -> &std::path::Path {
        match profile {
            nai_protocol::MachineProfile::Vphone => &self.vmm_vphone_bin,
            _ => &self.vmm_bin,
        }
    }

    pub(crate) fn traffic_token_for(
        &self,
        vm_id: &str,
        policy: &VmNetworkPolicy,
    ) -> Option<String> {
        if policy.allow_public_traffic {
            None
        } else {
            Some(self.access_tokens.generate_traffic_token(vm_id))
        }
    }

    /// Enforce `allowPublicTraffic` for Mode A proxy & CONNECT ingress.
    pub(crate) fn verify_ingress_access(
        &self,
        vm_id: &str,
        candidate_token: Option<&str>,
    ) -> std::result::Result<(), String> {
        let allow_public = self
            .dial_registry
            .lookup_entry(vm_id)
            .map(|e| e.allow_public_traffic)
            .or_else(|| {
                self.vms
                    .lock()
                    .get(vm_id)
                    .map(|p| p.config.network_policy.allow_public_traffic)
            })
            .unwrap_or(true);
        if allow_public {
            return Ok(());
        }
        match candidate_token {
            Some(tok) if self.access_tokens.verify_traffic_token(vm_id, tok) => Ok(()),
            _ => Err(format!(
                "valid {} header required for private VM '{vm_id}'",
                nai_protocol::TRAFFIC_ACCESS_TOKEN_HEADER
            )),
        }
    }

    fn merge_node_always_denied(&self, target: &mut Vec<String>) {
        for cidr in &self.node_network.always_denied_cidrs {
            if !target.iter().any(|existing| existing == cidr) {
                target.push(cidr.clone());
            }
        }
    }

    pub(crate) async fn get_vm_network(&self, vm_id: &str) -> Result<VmNetworkInfo> {
        self.reap_exited_children();
        let persisted = self
            .vms
            .lock()
            .get(vm_id)
            .cloned()
            .with_context(|| format!("unknown vm '{vm_id}'"))?;
        let stats = if persisted.record.state == VmState::Running
            && persisted.record.control_sock.exists()
        {
            self.proxy_vmm_rpc(vm_id, "network_stats", json!({}))
                .await
                .ok()
                .and_then(|v| serde_json::from_value::<VmNetworkStats>(v).ok())
        } else {
            None
        };
        let applied_generation = stats.as_ref().map(|s| s.applied_generation).unwrap_or(0);
        let traffic_access_token = self.traffic_token_for(vm_id, &persisted.config.network_policy);
        let mut networks = persisted.config.networks;
        let mut airgapped = persisted.config.network_airgapped;
        let _ = normalize_and_validate_networks(&mut networks, &mut airgapped);
        Ok(VmNetworkInfo {
            vm_id: vm_id.to_string(),
            airgapped,
            applied_generation,
            networks,
            policy: persisted.config.network_policy,
            traffic_access_token,
            stats,
        })
    }

    pub(crate) async fn update_vm_network(
        &self,
        vm_id: &str,
        update: VmNetworkPolicyUpdate,
    ) -> Result<VmNetworkInfo> {
        let _guard = self.network_update_lock.lock().await;
        self.reap_exited_children();
        let (state, current_policy, current_airgapped, control_sock) = {
            let vms = self.vms.lock();
            let p = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm '{vm_id}'"))?;
            let mut tmp_nets = p.config.networks.clone();
            let mut ag = p.config.network_airgapped;
            let _ = normalize_and_validate_networks(&mut tmp_nets, &mut ag);
            (
                p.record.state,
                p.config.network_policy.clone(),
                ag,
                p.record.control_sock.clone(),
            )
        };
        let next_policy = update.apply_to(&current_policy);
        let next_airgapped = update.airgapped.unwrap_or(current_airgapped);
        CompiledNetworkPolicy::validate_policy(&next_policy).context("invalid network policy")?;

        let mut applied_generation = 0u64;
        if matches!(state, VmState::Running | VmState::Paused) {
            if !control_sock.exists() {
                bail!(
                    "cannot update live network policy for running VM '{vm_id}': control_sock '{}' is missing",
                    control_sock.display()
                );
            }
            let rpc_res = self
                .proxy_vmm_rpc(
                    vm_id,
                    "network_update_policy",
                    json!({
                        "policy": next_policy,
                        "airgapped": next_airgapped,
                        "terminate_existing": update.terminate_existing,
                    }),
                )
                .await
                .context("apply live network policy to running nai-vmm")?;
            applied_generation = rpc_res
                .get("generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
        }

        let token = self.traffic_token_for(vm_id, &next_policy);
        let (networks, traffic_access_token) = {
            let mut vms = self.vms.lock();
            let p = vms
                .get_mut(vm_id)
                .with_context(|| format!("unknown vm '{vm_id}'"))?;
            // Strip any legacy `"none"` entry so `network_airgapped` remains the single source of truth.
            p.config
                .networks
                .retain(|n| !n.network.eq_ignore_ascii_case(NONE_NETWORK_NAME));
            p.config.network_policy = next_policy.clone();
            p.config.network_airgapped = next_airgapped;
            p.record.network_policy = next_policy.clone();
            p.record.network_airgapped = next_airgapped;
            p.record.traffic_access_token = token.clone();
            (p.config.networks.clone(), token)
        };
        self.dial_registry
            .set_allow_public_traffic(vm_id, next_policy.allow_public_traffic);
        self.persist_vms()?;

        let info = VmNetworkInfo {
            vm_id: vm_id.to_string(),
            airgapped: next_airgapped,
            applied_generation,
            networks,
            policy: next_policy,
            traffic_access_token,
            stats: None,
        };
        if let Ok(val) = serde_json::to_value(&info) {
            self.events.emit("vm.network_updated", "vm", vm_id, val);
        }
        Ok(info)
    }

    pub(crate) fn persist_images(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("images.json"), &self.images.lock())
    }

    pub(crate) fn persist_vms(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("vms.json"), &self.vms.lock())
    }

    pub(crate) fn persist_volumes(&self) -> Result<()> {
        save_json_map(&self.data_dir.join("volumes.json"), &self.volumes.lock())
    }

    pub(crate) fn reap_exited_children(&self) {
        // try_wait caches the status. Leave ownership with the map until we
        // can reserve the VM, then recheck in case the VM has restarted.
        let exited: Vec<_> = self
            .children
            .lock()
            .iter_mut()
            .filter_map(|(id, child)| child.try_wait().ok().flatten().map(|_| id.clone()))
            .collect();
        for id in exited {
            let Ok(_operation) = self.reserve_vm(&id) else {
                continue;
            };
            if let Err(err) = self.collect_exit(&id, false) {
                tracing::warn!(%id, %err, "failed to collect VMM exit");
            }
        }
    }

    // Caller owns the VM reservation through persistence and notification.
    fn collect_exit(&self, vm_id: &str, forced: bool) -> Result<Option<VmRecord>> {
        let status = {
            let mut children = self.children.lock();
            let Some(child) = children.get_mut(vm_id) else {
                return Ok(None);
            };
            let Some(status) = child.try_wait()? else {
                return Ok(None);
            };
            children.remove(vm_id);
            status
        };
        let clean = status.success()
            || (forced
                && std::os::unix::process::ExitStatusExt::signal(&status) == Some(libc::SIGKILL));
        if let Some(run_dir) = safe_child_path(&self.data_dir.join("run"), vm_id) {
            cleanup_short_socket_dirs(&run_dir);
        }
        self.dial_registry.unregister(vm_id);
        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = if !clean {
            VmState::Failed
        } else {
            VmState::Stopped
        };
        entry.record.pid = None;
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        self.persist_vms()?;
        self.events.emit(
            "vm.state_changed",
            "vm",
            vm_id,
            json!({ "vm_id": vm_id, "state": out.state }),
        );
        Ok(Some(out))
    }

    /// Anchor node-owned per-VM runtime paths under this node's `run_dir` and resolve an omitted
    /// Ambrosia firmware path to this node's own `default_firmware_path()`, preventing remote
    /// (e.g. Linux) client paths from leaking into `nai-vmm` on a macOS cluster node.
    pub(crate) fn normalize_vm_runtime_paths(
        &self,
        config: &mut VmConfig,
        run_dir: &std::path::Path,
    ) {
        config.dial_sock = default_dial_sock_path(run_dir, &config.vm_id);
        config.control_sock = run_dir.join(format!("vm-{}.ctrl.sock", config.vm_id));
        config.serial_log = Some(run_dir.join("serial.log"));
        config.overlaybd_upper_dir = Some(run_dir.join("root-upper"));
        if config.root_disk.as_os_str().is_empty()
            || (config.image_id.is_some() && !config.root_disk.is_file())
        {
            config.root_disk = run_dir.join("root.raw");
        }
        if let BootMode::Ambrosia {
            ref mut firmware_path,
            ..
        } = config.boot_mode
        {
            if firmware_path.as_os_str().is_empty() {
                *firmware_path = nai_protocol::default_firmware_path();
            }
        }
    }

    pub(crate) fn normalized_vm_record(p: &PersistedVm) -> VmRecord {
        let mut rec = p.record.clone();
        if rec.image_id.is_none() {
            rec.image_id = p.config.image_id.clone();
        }
        if rec.ports.is_empty() && !p.config.ports.is_empty() {
            rec.ports = p.config.ports.clone();
        }
        if rec.labels.is_empty() && !p.config.labels.is_empty() {
            rec.labels = p.config.labels.clone();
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

    pub(crate) fn reserve_vm<'a>(&'a self, id: &'a str) -> Result<VmOperation<'a>> {
        anyhow::ensure!(
            self.vm_operations.lock().insert(id.to_owned()),
            "VM {id} is busy"
        );
        Ok(VmOperation(&self.vm_operations, id))
    }

    pub(crate) async fn dispatch_rpc(&self, method: &str, params: Value) -> Result<Value> {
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

                let removed = self.images.lock().remove(image_id);
                let still_shared = removed.as_ref().is_some_and(|rem| {
                    let images = self.images.lock();
                    let dir = safe_child_path(&self.data_dir.join("images"), image_id);
                    images.values().any(|other| {
                        other.root_path == rem.root_path
                            || dir.as_ref().is_some_and(|d| other.root_path.starts_with(d))
                    })
                });
                self.persist_images()?;
                if !still_shared {
                    if let Some(dir) = safe_child_path(&self.data_dir.join("images"), image_id) {
                        if dir.exists() {
                            let _ = std::fs::remove_dir_all(&dir);
                        }
                    }
                }
                let out = json!({
                    "image_id": image_id,
                    "deleted": true,
                });
                self.events
                    .emit("image.deleted", "image", image_id, out.clone());
                Ok(out)
            }
            "tag_image" => {
                let source = req_str(&params, "source")?;
                let target = req_str(&params, "target")?;
                if target.trim().is_empty()
                    || target.contains("..")
                    || target.starts_with('/')
                    || target.starts_with('\\')
                {
                    bail!("invalid target image name '{target}'");
                }
                let mut cloned = self
                    .images
                    .lock()
                    .get(source)
                    .cloned()
                    .with_context(|| format!("unknown source image '{source}'"))?;
                cloned.name = target.to_string();
                if target.contains('/') || target.contains(':') {
                    cloned.oci_reference = Some(target.to_string());
                }
                cloned.created_at_unix_ms = now_unix_ms();
                self.images
                    .lock()
                    .insert(target.to_string(), cloned.clone());
                self.persist_images()?;
                let val = serde_json::to_value(&cloned)?;
                self.events
                    .emit("image.updated", "image", target, val.clone());
                Ok(val)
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
                    layers: vec![layer_path.clone()],
                    layer_refs: vec![nai_protocol::LayerRef::Local {
                        path: layer_path,
                        digest: None,
                        size_bytes: None,
                    }],
                    aux_path: None,
                    aux_digest: None,
                    storage_block_size: None,
                    storage_prefetch: None,
                    startup_manifest_path: None,
                    startup_manifest_digest: None,
                    ecid: None,
                    kernel_path: None,
                    lineage: Default::default(),
                    boot_args: None,
                    oci_reference: None,
                    oci_digest: None,
                    profile: Default::default(),
                    kind: Default::default(),
                    rootfs_fs: Default::default(),
                    boot_contract: Default::default(),
                    runtime_config: Default::default(),
                    recommend: None,
                    warm_snapshot_id: None,
                    build_provenance: None,
                    virtual_size,
                    created_at_unix_ms: now_unix_ms(),
                };
                self.images.lock().insert(image_id.to_string(), rec.clone());
                self.persist_images()?;
                let val = serde_json::to_value(&rec)?;
                self.events
                    .emit("image.updated", "image", image_id, val.clone());
                Ok(val)
            }
            "register_image" => {
                let rec: ImageRecord = serde_json::from_value(
                    params.get("record").cloned().context("missing record")?,
                )?;
                let name = rec.name.clone();
                self.images.lock().insert(name.clone(), rec.clone());
                self.persist_images()?;
                let val = serde_json::to_value(&rec)?;
                self.events
                    .emit("image.updated", "image", &name, val.clone());
                Ok(val)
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
                let live_status = if matches!(record.state, VmState::Running | VmState::Paused)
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
                let _operation = self.reserve_vm(vm_id)?;
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let remove_volumes = params
                    .get("volumes")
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
                    self.stop_vm(vm_id, 5, true).await?;
                }
                let removed_vm = self.vms.lock().remove(vm_id);
                self.metrics.remove(vm_id);
                self.persist_vms()?;
                if let Some(run_dir) = safe_child_path(&self.data_dir.join("run"), vm_id) {
                    cleanup_short_socket_dirs(&run_dir);
                    if run_dir.exists() {
                        let _ = std::fs::remove_dir_all(&run_dir);
                    }
                }

                // `nai rm -v`: delete unreferenced anonymous volumes that were attached to this VM
                // (named volumes are always preserved, matching `docker rm -v`).
                let mut removed_anon_volumes: Vec<String> = Vec::new();
                if remove_volumes {
                    if let Some(vm) = removed_vm {
                        let mut attached_vol_names = Vec::new();
                        for m in &vm.config.mounts {
                            match m {
                                MountSpec::Bind(b) => {
                                    if let Some(ref vn) = b.volume_name {
                                        attached_vol_names.push(vn.clone());
                                    }
                                }
                                MountSpec::Disk(d) => {
                                    if let Some(ref vn) = d.volume_name {
                                        attached_vol_names.push(vn.clone());
                                    }
                                }
                            }
                        }
                        if !attached_vol_names.is_empty() {
                            let still_referenced = self.referenced_volume_names_and_paths();
                            let mut to_delete = Vec::new();
                            {
                                let mut vols = self.volumes.lock();
                                for vn in attached_vol_names {
                                    if let Some(rec) = vols.get(&vn) {
                                        let in_use = still_referenced.0.contains(&rec.name)
                                            || still_referenced.1.contains(&rec.path);
                                        if rec.anonymous && !in_use {
                                            if let Some(r) = vols.remove(&vn) {
                                                to_delete.push(r);
                                            }
                                        }
                                    }
                                }
                            }
                            if !to_delete.is_empty() {
                                let _ = self.persist_volumes();
                                for rec in to_delete {
                                    remove_volume_backing_path(&rec.path);
                                    removed_anon_volumes.push(rec.name.clone());
                                    self.events.emit(
                                        "volume.deleted",
                                        "volume",
                                        &rec.name,
                                        json!({ "name": rec.name, "deleted": true }),
                                    );
                                }
                            }
                        }
                    }
                }

                let out = json!({
                    "vm_id": vm_id,
                    "deleted": true,
                    "removed_volumes": removed_anon_volumes,
                });
                self.events.emit("vm.deleted", "vm", vm_id, out.clone());
                Ok(out)
            }
            "create_vm" => {
                let mut config: VmConfig = serde_json::from_value(
                    params.get("config").cloned().context("missing config")?,
                )?;
                if safe_child_path(&self.data_dir.join("run"), &config.vm_id).is_none() {
                    bail!("invalid vm_id '{}'", config.vm_id);
                }
                let id = config.vm_id.clone();
                let _operation = self.reserve_vm(&id)?;
                if self.vms.lock().contains_key(&config.vm_id) {
                    bail!("VM '{}' already exists", config.vm_id);
                }
                CompiledNetworkPolicy::validate_policy(&config.network_policy)
                    .context("invalid vm network_policy")?;
                normalize_and_validate_networks(
                    &mut config.networks,
                    &mut config.network_airgapped,
                )
                .map_err(|e| anyhow::anyhow!(e))?;
                self.merge_node_always_denied(&mut config.always_denied_cidrs);
                self.resolve_and_attach_volumes(&mut config.mounts, config.image_id.as_deref())?;
                nai_protocol::validate_mount_specs(
                    config.profile,
                    config.aux_disk.is_some(),
                    &config.mounts,
                    config.reserved_fs_slots,
                )
                .map_err(|e| anyhow::anyhow!(e))?;
                let run_dir = self.data_dir.join("run").join(&config.vm_id);
                std::fs::create_dir_all(&run_dir)?;
                self.normalize_vm_runtime_paths(&mut config, &run_dir);
                let dial_sock = config.dial_sock.clone();
                let control_sock = config.control_sock.clone();

                let traffic_access_token =
                    self.traffic_token_for(&config.vm_id, &config.network_policy);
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
                    network_policy: config.network_policy.clone(),
                    network_airgapped: config.network_airgapped,
                    traffic_access_token,
                    image_id: config.image_id.clone(),
                    parent_snapshot: config.snapshot_parent_id.clone(),
                    ports: config.ports.clone(),
                    labels: config.labels.clone(),
                    created_at_unix_ms: now_unix_ms(),
                };
                let vm_id = rec.vm_id.clone();
                self.vms.lock().insert(
                    config.vm_id.clone(),
                    PersistedVm {
                        record: rec.clone(),
                        config,
                    },
                );
                self.persist_vms()?;
                let val = serde_json::to_value(&rec)?;
                self.events.emit("vm.created", "vm", &vm_id, val.clone());
                Ok(val)
            }
            "start_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let rec = self.start_vm(vm_id, None)?;
                Ok(serde_json::to_value(rec)?)
            }
            "stop_vm" => {
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let timeout_secs = params
                    .get("timeout_secs")
                    .or_else(|| params.get("timeout"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15);
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rec = self.stop_vm(vm_id, timeout_secs, force).await?;
                Ok(serde_json::to_value(rec)?)
            }
            "pause_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let rec = self.pause_vm(vm_id).await?;
                Ok(serde_json::to_value(rec)?)
            }
            "resume_vm" => {
                self.reap_exited_children();
                let vm_id = req_str(&params, "vm_id")?;
                let _operation = self.reserve_vm(vm_id)?;
                let rec = self.resume_vm(vm_id).await?;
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
                    .unwrap_or_else(|| format!("fork-{}", &uuid::Uuid::new_v4().to_string()[..8]));
                if safe_child_path(&self.data_dir.join("run"), &new_vm_id).is_none() {
                    bail!("invalid vm_id '{new_vm_id}'");
                }
                let _operation = self.reserve_vm(&new_vm_id)?;
                if self.vms.lock().contains_key(&new_vm_id) {
                    bail!("VM '{new_vm_id}' already exists");
                }
                let manifest = self.snapshots.load_manifest(snapshot_id)?;
                let ignore_host_abi = params
                    .get("ignore_host_abi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !ignore_host_abi {
                    let local_abi = nai_protocol::current_host_abi();
                    if let Some(ref snap_abi) = manifest.host_abi {
                        if snap_abi != &local_abi {
                            bail!(
                                "snapshot '{snapshot_id}' host_abi '{snap_abi}' is incompatible with local host '{local_abi}' (pass ignore_host_abi=true to override)"
                            );
                        }
                    }
                }
                let image_id = params
                    .get("image_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let cpus = params
                    .get("cpus")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32)
                    .unwrap_or(manifest.cpus);
                let memory_mib = params
                    .get("memory_mib")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(manifest.memory_bytes / (1024 * 1024));
                let mut requested_mounts: Vec<MountSpec> = params
                    .get("mounts")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `mounts`")?
                    .unwrap_or_default();
                self.resolve_and_attach_volumes(&mut requested_mounts, image_id.as_deref())?;
                let requested_ports: Vec<PortMapping> = params
                    .get("ports")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `ports`")?
                    .unwrap_or_default();
                let mut resume_env: BTreeMap<String, String> = image_id
                    .as_deref()
                    .and_then(|img_id| {
                        let imgs = self.images.lock();
                        imgs.get(img_id)
                            .or_else(|| {
                                imgs.values()
                                    .find(|r| r.oci_reference.as_deref() == Some(img_id))
                            })
                            .map(|r| r.runtime_config.env.clone())
                    })
                    .unwrap_or_default();
                if let Some(extra_env_val) = params.get("env") {
                    let extra_env: BTreeMap<String, String> =
                        serde_json::from_value(extra_env_val.clone())
                            .context("parse fork `env`")?;
                    resume_env.extend(extra_env);
                }

                let (effective_mounts, unmount_paths) =
                    reconcile_fork_mounts(&manifest.mount_slots, &requested_mounts)?;
                let reserved_fs_slots = manifest
                    .mount_slots
                    .iter()
                    .filter(|s| s.kind == MountSlotKind::VirtioFs && s.reserved)
                    .count() as u8;

                let mut requested_networks: Vec<NetworkAttachmentSpec> = params
                    .get("networks")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `networks`")?
                    .unwrap_or_default();
                let mut requested_network_policy: VmNetworkPolicy = params
                    .get("network_policy")
                    .or_else(|| params.get("network"))
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse fork `network_policy`")?
                    .unwrap_or_default();
                if let Some(allow_inet) = params
                    .get("allow_internet_access")
                    .or_else(|| params.get("allowInternetAccess"))
                    .and_then(|v| v.as_bool())
                {
                    requested_network_policy.allow_internet_access = allow_inet;
                }
                CompiledNetworkPolicy::validate_policy(&requested_network_policy)
                    .context("invalid fork network_policy")?;
                let mut requested_airgapped = params
                    .get("network_airgapped")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                normalize_and_validate_networks(&mut requested_networks, &mut requested_airgapped)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let mut fork_always_denied = Vec::new();
                self.merge_node_always_denied(&mut fork_always_denied);

                anyhow::ensure!(
                    profile_supports_snapshot(manifest.profile),
                    "{} snapshot fork is not supported yet",
                    manifest.profile.as_str()
                );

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
                    image_id: image_id.clone(),
                    snapshot_parent_id: Some(snapshot_id.to_string()),
                    restore_from: Some(self.snapshots.snapshot_dir(snapshot_id)),
                    network_mode: NetworkMode::DynamicProxy,
                    networks: requested_networks,
                    network_policy: requested_network_policy.clone(),
                    network_airgapped: requested_airgapped,
                    always_denied_cidrs: fork_always_denied,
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
                    vcpu_scheduling: params
                        .get("vcpu_scheduling")
                        .map(|v| serde_json::from_value(v.clone()))
                        .transpose()
                        .context("parse fork vcpu_scheduling")?
                        .unwrap_or_default(),
                    memory_reclaim: params
                        .get("memory_reclaim")
                        .map(|v| serde_json::from_value(v.clone()))
                        .transpose()
                        .context("parse fork `memory_reclaim`")?
                        .unwrap_or_default(),
                    kernel_override: None,
                    kernel_digest: manifest.kernel_digest.clone(),
                    local_policy_override: None,
                    sfr_apticket_override: None,
                    tools_dir: None,
                    tools_digest: manifest.tools_digest.clone(),
                    dax_mode: nai_protocol::DaxMode::Auto,
                    dax_file: manifest.dax.as_ref().map(|d| d.path.clone()),
                    labels: params
                        .get("labels")
                        .map(|v| serde_json::from_value(v.clone()))
                        .transpose()
                        .context("parse fork `labels`")?
                        .unwrap_or_default(),
                    api_sock: None,
                };
                let fork_traffic_token = self.traffic_token_for(&new_vm_id, &cfg.network_policy);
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
                    network_policy: cfg.network_policy.clone(),
                    network_airgapped: cfg.network_airgapped,
                    traffic_access_token: fork_traffic_token,
                    image_id,
                    parent_snapshot: Some(snapshot_id.to_string()),
                    ports: requested_ports,
                    labels: cfg.labels.clone(),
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
                    env: resume_env,
                    mounts: build_agent_directives(&effective_mounts),
                    unmount_paths,
                };
                match self.start_vm(&new_vm_id, Some(resume_ctx)) {
                    Ok(started) => Ok(serde_json::to_value(started)?),
                    Err(err) => {
                        self.vms.lock().remove(&new_vm_id);
                        let _ = self.persist_vms();
                        let _ = std::fs::remove_dir_all(&run_dir);
                        Err(err)
                    }
                }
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
                let out = json!({
                    "snapshot_id": snapshot_id,
                    "deleted": true,
                    "bytes_reclaimed": bytes,
                });
                self.events
                    .emit("snapshot.deleted", "snapshot", snapshot_id, out.clone());
                Ok(out)
            }
            "gc_snapshots" => {
                let dry_run = params
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let protected = self.protected_snapshot_ids();
                let report = self.snapshots.run_gc_with_options(&protected, dry_run)?;
                let val = serde_json::to_value(&report)?;
                if !dry_run && !report.reclaimed.is_empty() {
                    self.events
                        .emit("snapshot.pruned", "snapshot", "*", val.clone());
                }
                Ok(val)
            }
            "list_volumes" => {
                let mut list: Vec<VolumeRecord> = self
                    .volumes
                    .lock()
                    .values()
                    .cloned()
                    .map(refresh_volume_display_size)
                    .collect();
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
                    .map(refresh_volume_display_size)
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
                let explicit_size = params.get("size_bytes").and_then(|v| v.as_u64());
                let remote_layers: Vec<String> = params
                    .get("remote_layers")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse volume `remote_layers`")?
                    .unwrap_or_default();
                let from_dir: Option<PathBuf> = params
                    .get("from_dir")
                    .and_then(|v| v.as_str())
                    .map(PathBuf::from);
                if !remote_layers.is_empty() && from_dir.is_some() {
                    bail!("cannot combine `--from` remote URI with `--from-dir`");
                }
                for uri in &remote_layers {
                    if !nai_protocol::is_remote_uri(uri) {
                        bail!("invalid remote volume URI '{uri}' (expected oci://, s3://, oss://, http://, or https://)");
                    }
                }

                // Plan A default:
                // - `--from <uri>` -> `obd` (lazy remote OverlayBD, zero download)
                // - `--from-dir <dir>` without `--format` -> `obd` (offline APFS -> zstd.obd)
                // - `--size` without `--format` -> `raw`
                // - otherwise -> `dir` (shared virtio-fs directory)
                let format_raw = params
                    .get("format")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| {
                        if !remote_layers.is_empty() || from_dir.is_some() {
                            "obd".to_string()
                        } else if explicit_size.is_some() {
                            "raw".to_string()
                        } else {
                            "dir".to_string()
                        }
                    });
                let labels: BTreeMap<String, String> = params
                    .get("labels")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .context("parse volume `labels`")?
                    .unwrap_or_default();
                let anonymous = params
                    .get("anonymous")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let (canonical_format, mode, size_bytes, path) = if !remote_layers.is_empty() {
                    if !matches!(format_raw.as_str(), "obd" | "overlaybd") {
                        bail!("remote `--from` volumes require `--format obd`");
                    }
                    let mode = params
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("cow")
                        .to_string();
                    if !matches!(mode.as_str(), "cow" | "ro") {
                        bail!("invalid remote volume mode '{mode}' (expected cow or ro)");
                    }
                    (
                        "obd".to_string(),
                        mode,
                        0u64,
                        PathBuf::from(&remote_layers[0]),
                    )
                } else if let Some(ref src_dir) = from_dir {
                    if !src_dir.is_dir() {
                        bail!(
                            "--from-dir '{}' is not an existing directory",
                            src_dir.display()
                        );
                    }
                    let ext = match format_raw.as_str() {
                        "obd" | "overlaybd" => "obd",
                        "raw" | "img" => "raw",
                        other => {
                            bail!("--from-dir requires block format 'obd' or 'raw' (got '{other}')")
                        }
                    };
                    let mode = params
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or(if ext == "obd" { "cow" } else { "exclusive" })
                        .to_string();
                    let dst_path = params
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            self.data_dir.join("volumes").join(format!("{name}.{ext}"))
                        });
                    let virtual_size =
                        package_dir_to_apfs_volume(src_dir, &dst_path, ext, name, explicit_size)?;
                    (ext.to_string(), mode, virtual_size, dst_path)
                } else {
                    match format_raw.as_str() {
                        "dir" | "directory" | "virtiofs" | "virtio-fs" => {
                            if let Some(sz) = explicit_size.filter(|&s| s > 0) {
                                bail!(
                                    "directory volume ('--format dir') does not accept --size ({sz}); omit --size or pass --format raw|obd"
                                );
                            }
                            let mode = params
                                .get("mode")
                                .and_then(|v| v.as_str())
                                .unwrap_or("shared")
                                .to_string();
                            if !matches!(mode.as_str(), "shared" | "ro") {
                                bail!("invalid dir volume mode '{mode}' (expected shared or ro)");
                            }
                            let path = params
                                .get("path")
                                .and_then(|v| v.as_str())
                                .map(PathBuf::from)
                                .unwrap_or_else(|| self.data_dir.join("volumes").join(name));
                            std::fs::create_dir_all(&path)?;
                            ("dir".to_string(), mode, 0u64, path)
                        }
                        "obd" | "overlaybd" | "raw" | "img" => {
                            let ext = if matches!(format_raw.as_str(), "obd" | "overlaybd") {
                                "obd"
                            } else {
                                "raw"
                            };
                            let size_bytes = explicit_size.unwrap_or(DEFAULT_VOLUME_SIZE_BYTES);
                            if size_bytes == 0 || !size_bytes.is_multiple_of(512) {
                                bail!("volume size ({size_bytes} bytes) must be a non-zero multiple of 512 bytes");
                            }
                            let mode = params
                                .get("mode")
                                .and_then(|v| v.as_str())
                                .unwrap_or("exclusive")
                                .to_string();
                            if !matches!(mode.as_str(), "exclusive" | "ro") {
                                bail!(
                                    "invalid block volume mode '{mode}' (expected exclusive or ro)"
                                );
                            }
                            let path = params
                                .get("path")
                                .and_then(|v| v.as_str())
                                .map(PathBuf::from)
                                .unwrap_or_else(|| {
                                    self.data_dir.join("volumes").join(format!("{name}.{ext}"))
                                });
                            create_host_data_disk(&path, size_bytes, ext)?;
                            (ext.to_string(), mode, size_bytes, path)
                        }
                        other => {
                            bail!("unsupported volume format '{other}' (expected dir, raw, or obd)")
                        }
                    }
                };

                let rec = VolumeRecord {
                    name: name.to_string(),
                    path,
                    format: canonical_format,
                    mode,
                    size_bytes,
                    created_at_unix_ms: now_unix_ms(),
                    labels,
                    anonymous,
                    remote_layers,
                };
                self.volumes.lock().insert(name.to_string(), rec.clone());
                self.persist_volumes()?;
                let val = serde_json::to_value(&rec)?;
                self.events
                    .emit("volume.created", "volume", name, val.clone());
                Ok(val)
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
                        MountSpec::Disk(d) => {
                            d.volume_name.as_deref() == Some(rec.name.as_str())
                                || d.source_path == rec.path
                                || d.id == rec.name
                        }
                        MountSpec::Bind(b) => {
                            b.volume_name.as_deref() == Some(rec.name.as_str())
                                || b.host_path == rec.path
                        }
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
                remove_volume_backing_path(&rec.path);
                let out = json!({
                    "name": name,
                    "deleted": true,
                });
                self.events
                    .emit("volume.deleted", "volume", name, out.clone());
                Ok(out)
            }
            "prune_volumes" => {
                self.reap_exited_children();
                let all = params.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
                let dry_run = params
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let report = self.prune_volumes_inner(all, dry_run)?;
                let val = serde_json::to_value(&report)?;
                if !dry_run && !report.volumes_removed.is_empty() {
                    self.events
                        .emit("volume.pruned", "volume", "*", val.clone());
                }
                Ok(val)
            }
            "system_df" => {
                self.reap_exited_children();
                let images_count = self.images.lock().len();
                let vms_count = self.vms.lock().len();
                let volumes_count = self.volumes.lock().len();
                let snapshots_count = self
                    .snapshots
                    .list_published()
                    .map(|s| s.len())
                    .unwrap_or(0);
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
                let reclaimable_volumes = self
                    .prune_volumes_inner(true, true)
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
                            "reclaimable_bytes": reclaimable_volumes,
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

        // On snapshot restore / COW fork (`snapshot_parent_id` or `restore_from` set), the
        // snapshot manifest's frozen `base_lower_layers`, `disk.obd`, and `aux.img` are
        // authoritative — NEVER override them with `ImageRecord` layers (which may include a
        // post-poweroff offline layer sealed after a live warm snapshot was captured).
        let is_snapshot_restore = persisted.config.snapshot_parent_id.is_some()
            || persisted.config.restore_from.is_some();
        let resolved_img = if is_snapshot_restore {
            None
        } else {
            persisted
                .config
                .image_id
                .as_deref()
                .and_then(|img_id| self.find_image_record(img_id))
        };
        if let Some(ref img) = resolved_img {
            if persisted.config.overlaybd_lower_layers.is_empty() {
                let mut eff_layers: Vec<PathBuf> = Vec::new();
                for lref in img.effective_layer_refs() {
                    let spec = PathBuf::from(lref.direct_storage_spec());
                    // Multiple `LayerRef::External` entries without per-layer digest/size share one
                    // manifest `oci://` / `oci+http://` URI (which opens all layers once).
                    if lref.is_external() && eff_layers.last() == Some(&spec) {
                        continue;
                    }
                    eff_layers.push(spec);
                }
                if !eff_layers.is_empty() {
                    persisted.config.overlaybd_lower_layers = eff_layers;
                }
            }
            apply_image_vphone_boot_defaults(&mut persisted.config, &img);
            match persisted.config.boot_mode {
                nai_protocol::BootMode::Ambrosia {
                    ref mut ecid,
                    ref mut boot_args,
                    ..
                }
                | nai_protocol::BootMode::Vphone {
                    ref mut ecid,
                    ref mut boot_args,
                    ..
                } => {
                    if ecid.is_none() {
                        *ecid = img.ecid;
                    }
                    if boot_args.is_none() {
                        *boot_args = img.boot_args.clone();
                    }
                }
                nai_protocol::BootMode::DirectKernel { .. } => {}
            }
            if persisted.config.aux_disk.is_none() {
                persisted.config.aux_disk = img.aux_path.clone();
            }
            if persisted.config.kernel_override.is_none() && img.kernel_path.is_some() {
                persisted.config.kernel_override = img.kernel_path.clone();
                if persisted.config.kernel_digest.is_none() {
                    persisted.config.kernel_digest = img.lineage.kernel_digest.clone();
                }
            }
            if profile_supports_dax(persisted.config.profile)
                && persisted.config.dax_mode == nai_protocol::DaxMode::Auto
                && persisted.config.dax_file.is_none()
            {
                if let Some(dax_path) = nai_protocol::resolve_cached_dax_file(
                    &self.data_dir,
                    img.lineage.dyld_uuid.as_deref(),
                    img.lineage.os_build.as_deref(),
                ) {
                    persisted.config.dax_file = Some(dax_path);
                }
            }
        }

        if profile_supports_guest_agent(persisted.config.profile)
            && persisted.config.tools_dir.is_none()
        {
            if let Some(resolved) = self.resolve_tools() {
                persisted.config.tools_dir = Some(resolved.dir);
                persisted.config.tools_digest = Some(resolved.digest);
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

        let vmm_exe = self.vmm_bin_for(persisted.config.profile);
        let mut cmd = Command::new(vmm_exe);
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
            if let Some(bs) = img.storage_block_size {
                cmd.arg("--storage-block-size").arg(bs.to_string());
            }
            if let Some(ref sm) = img.startup_manifest_path {
                if sm.is_file() {
                    cmd.arg("--startup-manifest").arg(sm);
                }
            }
        }

        // Propagate node-level `nai-storaged` socket path into `nai-vmm` when present so
        // remote OverlayBD / chunked layers share the host-wide cache pool & QoS gate.
        let effective_storaged_sock = self.effective_storaged_sock();
        if let Some(ref sock) = effective_storaged_sock {
            cmd.env("NAI_STORAGED_SOCK", sock);
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("spawn VMM ({})", vmm_exe.display()))?;
        let pid = child.id();

        self.children.lock().insert(vm_id.to_string(), child);
        self.dial_registry.register_with_access(
            vm_id.to_string(),
            persisted.record.dial_sock.clone(),
            persisted.config.network_policy.allow_public_traffic,
        );

        let mut vms = self.vms.lock();
        let entry = vms.get_mut(vm_id).unwrap();
        entry.record.state = VmState::Running;
        entry.record.pid = Some(pid);
        let out = entry.record.clone();
        drop(vms);
        self.persist_vms()?;

        // Asynchronously push mounts / ResumeContext to in-guest `nai-agent` once reachable,
        // track `vm_starting_count` for cluster boot-storm throttling, and notify `nai-storaged`
        // when the guest agent comes up (or after the boot-settle timeout fallback for images
        // without `nai-agent`) so QoS background prefetch resumes cleanly.
        if let Some(ctx) = resume_ctx {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let storaged = effective_storaged_sock.clone();
            let starting_guard = StartingVmGuard::enter(&self.vm_starting_count);
            tokio::spawn(async move {
                let _guard = starting_guard;
                let payload = json!({ "op": "apply_resume", "ctx": ctx });
                if let Err(e) =
                    push_agent_with_retry(&dial_sock, payload, Duration::from_secs(20)).await
                {
                    tracing::warn!(
                        vm_id = %vm_id_owned,
                        error = %e,
                        "post-fork nai-agent resume push did not complete (releasing storaged boot gate via timeout fallback)"
                    );
                } else {
                    tracing::info!(
                        vm_id = %vm_id_owned,
                        "post-fork ResumeContext & mounts applied via nai-agent"
                    );
                }
                if let Some(sock) = storaged {
                    crate::cluster::notify_storaged_vm_ready(&sock, &vm_id_owned).await;
                }
            });
        } else if !persisted.config.mounts.is_empty() {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let directives = build_agent_directives(&persisted.config.mounts);
            let storaged = effective_storaged_sock.clone();
            let starting_guard = StartingVmGuard::enter(&self.vm_starting_count);
            tokio::spawn(async move {
                let _guard = starting_guard;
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
                        "auto-mount via nai-agent timed out (run `nai mount sync {vm_id_owned}` once guest boots; releasing storaged boot gate via fallback)"
                    );
                } else {
                    tracing::info!(
                        vm_id = %vm_id_owned,
                        "auto-mounted configured volumes via nai-agent"
                    );
                }
                if let Some(sock) = storaged {
                    crate::cluster::notify_storaged_vm_ready(&sock, &vm_id_owned).await;
                }
            });
        } else {
            let dial_sock = out.dial_sock.clone();
            let vm_id_owned = vm_id.to_string();
            let storaged = effective_storaged_sock.clone();
            let starting_guard = StartingVmGuard::enter(&self.vm_starting_count);
            tokio::spawn(async move {
                let _guard = starting_guard;
                let payload = json!({ "op": "ping" });
                let timeout = if storaged.is_some() {
                    Duration::from_secs(90)
                } else {
                    Duration::from_secs(30)
                };
                if let Err(e) = push_agent_with_retry(&dial_sock, payload, timeout).await {
                    tracing::debug!(
                        vm_id = %vm_id_owned,
                        error = %e,
                        "nai-agent ping timed out (releasing storaged boot gate via timeout fallback)"
                    );
                }
                if let Some(sock) = storaged {
                    crate::cluster::notify_storaged_vm_ready(&sock, &vm_id_owned).await;
                }
            });
        }

        self.events.emit(
            "vm.state_changed",
            "vm",
            &out.vm_id,
            json!({ "vm_id": out.vm_id, "state": out.state, "pid": out.pid }),
        );
        Ok(out)
    }

    pub(crate) fn effective_storaged_sock(&self) -> Option<PathBuf> {
        self.storaged_sock.clone().or_else(|| {
            let candidate = self.data_dir.join("storaged.sock");
            candidate.exists().then_some(candidate)
        })
    }

    pub(crate) fn is_child_alive(&self, vm_id: &str) -> bool {
        let mut children = self.children.lock();
        let Some(child) = children.get_mut(vm_id) else {
            return false;
        };
        // Child caches its exit status. The reaper or stop_vm consumes it.
        matches!(child.try_wait(), Ok(None))
    }

    pub(crate) async fn wait_child_exit(&self, vm_id: &str, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.wait_for_exit(vm_id))
            .await
            .is_ok()
    }

    async fn wait_for_exit(&self, vm_id: &str) {
        while self.is_child_alive(vm_id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Return all snapshot IDs protected from GC: active build leases, image warm snapshots,
    /// VM parent snapshots, cached builder checkpoints, and their transitive `parent_id` ancestors.
    pub(crate) fn protected_snapshot_ids(&self) -> std::collections::HashSet<String> {
        let mut protected = std::collections::HashSet::new();
        let mut dummy_blobs = std::collections::HashSet::new();
        if let Ok((_blobs, snaps)) = nai_build::scan_active_leases(&self.data_dir) {
            protected.extend(snaps);
        }
        if let Ok(cache) = nai_build::BuildCache::open(&self.data_dir) {
            if let Ok((_blobs, snaps)) = cache.referenced_artifacts() {
                protected.extend(snaps);
            }
        }
        for img in self.images.lock().values() {
            if let Some(ref sid) = img.warm_snapshot_id {
                protected.insert(sid.clone());
            }
        }
        for vm in self.vms.lock().values() {
            if let Some(ref sid) = vm.record.parent_snapshot {
                protected.insert(sid.clone());
            }
        }
        nai_build::expand_protected_snapshot_closure(
            &self.data_dir,
            &mut protected,
            &mut dummy_blobs,
        );
        protected
    }

    /// Register or replace an `ImageRecord` atomically (used by `nai build`).
    ///
    /// Automatically invalidates `rec.warm_snapshot_id` if the snapshot's recorded `kernel_digest`
    /// disagrees with `rec.lineage.kernel_digest` (preventing a kernel-swapped image from forking
    /// a stale memory snapshot captured under an older kernel).
    pub(crate) fn upsert_image(&self, mut rec: ImageRecord) -> Result<()> {
        if let Some(ref snap_id) = rec.warm_snapshot_id {
            if let Ok(m) = self.snapshots.load_manifest(snap_id) {
                if m.kernel_digest != rec.lineage.kernel_digest {
                    tracing::info!(
                        image = %rec.name,
                        snapshot_id = %snap_id,
                        snapshot_kernel = ?m.kernel_digest,
                        image_kernel = ?rec.lineage.kernel_digest,
                        "invalidating stale warm_snapshot_id after kernel_digest change"
                    );
                    rec.warm_snapshot_id = None;
                }
            }
        }
        let name = rec.name.clone();
        self.images.lock().insert(name.clone(), rec.clone());
        self.persist_images()?;
        if let Ok(val) = serde_json::to_value(&rec) {
            self.events.emit("image.registered", "image", &name, val);
        }
        Ok(())
    }

    /// Look up the inherited `ImageRuntimeConfig` for a VM (if backed by a registered image).
    pub(crate) fn vm_image_runtime_config(
        &self,
        vm_id: &str,
    ) -> Option<nai_protocol::ImageRuntimeConfig> {
        let image_id = self.vms.lock().get(vm_id)?.config.image_id.clone()?;
        let images = self.images.lock();
        let rec = images.get(&image_id).or_else(|| {
            images
                .values()
                .find(|r| r.oci_reference.as_deref() == Some(image_id.as_str()))
        })?;
        if rec.runtime_config.is_empty() {
            None
        } else {
            Some(rec.runtime_config.clone())
        }
    }

    /// Look up a registered `ImageRecord` by exact image name, exact `oci_reference`, or
    /// scheme-normalized `oci_reference` (matching `oci+http://`, `oci://`, `http://`, `https://`,
    /// and bare `host/repo:tag` interchangeably).
    pub(crate) fn find_image_record(&self, image_id: &str) -> Option<ImageRecord> {
        let images = self.images.lock();
        if let Some(rec) = images.get(image_id) {
            return Some(rec.clone());
        }
        if let Some(rec) = images
            .values()
            .find(|r| r.oci_reference.as_deref() == Some(image_id))
        {
            return Some(rec.clone());
        }
        let norm_target = strip_oci_scheme_for_match(image_id);
        images
            .values()
            .find(|r| {
                r.oci_reference
                    .as_deref()
                    .is_some_and(|ref_str| strip_oci_scheme_for_match(ref_str) == norm_target)
            })
            .cloned()
    }

    /// Ensure an image referenced by `POST /v1/vms` is registered on this Mac node according to
    /// `policy` (`missing`, `always`, `never`), using per-reference single-flight locking so
    /// concurrent cold starts for the same OCI image never race on disk writes.
    pub(crate) async fn ensure_vm_image_ready(
        &self,
        image_id: &str,
        policy: PullPolicyMode,
        lazy: bool,
    ) -> Result<Option<ImageRecord>> {
        let trimmed = image_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        if policy == PullPolicyMode::Never {
            if let Some(existing) = self.find_image_record(trimmed) {
                return Ok(Some(existing));
            }
            if looks_like_oci_image_ref(trimmed) {
                bail!("image '{trimmed}' not found on this node (pull_policy=never)");
            }
            return Ok(None);
        }

        if policy == PullPolicyMode::Missing {
            if let Some(existing) = self.find_image_record(trimmed) {
                return Ok(Some(existing));
            }
        }

        // Determine the remote OCI reference to pull (either directly an OCI ref, or an already
        // registered image's `oci_reference` when `policy == Always`).
        let pull_ref = if looks_like_oci_image_ref(trimmed) {
            trimmed.to_string()
        } else if policy == PullPolicyMode::Always {
            if let Some(existing) = self.find_image_record(trimmed) {
                match existing.oci_reference {
                    Some(ref r) if looks_like_oci_image_ref(r) => r.clone(),
                    _ => return Ok(Some(existing)),
                }
            } else {
                return Ok(None);
            }
        } else {
            return Ok(None);
        };

        // Single-flight lock keyed by normalized OCI reference so N concurrent `POST /v1/vms`
        // requests on the same node pull once and share the resulting registered ImageRecord.
        let lock_key = strip_oci_scheme_for_match(&pull_ref).to_string();
        let ref_lock = {
            let mut locks = self.pull_locks.lock();
            Arc::clone(
                locks
                    .entry(lock_key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _guard = ref_lock.lock().await;

        if policy == PullPolicyMode::Missing {
            if let Some(existing) = self.find_image_record(trimmed) {
                return Ok(Some(existing));
            }
        }

        let prev = self.find_image_record(trimmed);
        tracing::info!(
            image = %pull_ref,
            policy = ?policy,
            lazy = lazy,
            "auto-pulling OCI image on demand for POST /v1/vms"
        );
        let mut pulled = nai_oci::pull_oci_image(
            &self.data_dir,
            nai_oci::PullArgs {
                reference: pull_ref.clone(),
                local_name: prev.as_ref().map(|p| p.name.clone()),
                username: None,
                password: None,
                lazy,
            },
        )
        .await
        .with_context(|| format!("auto-pull OCI image '{pull_ref}' (lazy={lazy})"))?;

        // Preserve existing local Warm Snapshot when `--pull always` resolves the exact same
        // manifest digest and kernel digest.
        if let Some(ref prev_rec) = prev {
            if prev_rec.oci_digest.is_some()
                && prev_rec.oci_digest == pulled.oci_digest
                && prev_rec.lineage.kernel_digest == pulled.lineage.kernel_digest
            {
                pulled.warm_snapshot_id = prev_rec.warm_snapshot_id.clone();
            }
        }

        self.upsert_image(pulled.clone())?;
        let detail = self.image_detail(&pulled);
        if let Ok(detail_val) = serde_json::to_value(&detail) {
            self.events
                .emit("image.updated", "image", &pulled.name, detail_val);
        }
        Ok(Some(pulled))
    }

    /// Trigger a single-flight background `warm_image` refresh when an image's warm snapshot is
    /// stale (e.g. `tools_digest`, `kernel_digest`, or `host_abi` drift, or missing files).
    /// Returns `true` if a new background task was scheduled, or `false` if one is already running.
    pub(crate) fn spawn_background_rewarm(
        self: &Arc<Self>,
        image_name: String,
        reason: &str,
    ) -> bool {
        if !self.rewarm_in_flight.lock().insert(image_name.clone()) {
            return false;
        }
        let state = Arc::clone(self);
        let reason_owned = reason.to_string();
        tracing::info!(
            image = %image_name,
            reason = %reason_owned,
            "scheduling background warm snapshot refresh"
        );
        tokio::spawn(async move {
            struct RewarmGuard {
                state: Arc<ManagerState>,
                image: String,
            }
            impl Drop for RewarmGuard {
                fn drop(&mut self) {
                    self.state.rewarm_in_flight.lock().remove(&self.image);
                }
            }
            let _guard = RewarmGuard {
                state: Arc::clone(&state),
                image: image_name.clone(),
            };
            match state
                .warm_image(&image_name, json!({ "force": false }))
                .await
            {
                Ok(res) => {
                    tracing::info!(
                        image = %image_name,
                        warm_snapshot_id = %res.get("warm_snapshot_id").and_then(|v| v.as_str()).unwrap_or(""),
                        reused = res.get("reused").and_then(|v| v.as_bool()).unwrap_or(false),
                        "background warm snapshot refresh finished"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        image = %image_name,
                        error = %e,
                        "background warm snapshot refresh failed"
                    );
                }
            }
        });
        true
    }

    /// Attempt to start a VM via its image's local APFS Warm Snapshot (`Template = Warm Snapshot
    /// COW Fork`). Returns `Some(VmRecord JSON)` on instant COW fork hit, or `None` (with a clear
    /// structured log message) whenever cold boot should be used instead.
    pub(crate) async fn try_start_from_image_warm_snapshot(
        self: &Arc<Self>,
        config: &VmConfig,
        opts: WarmForkOptions,
    ) -> Option<Value> {
        let image_id = config.image_id.as_deref()?;
        if config.snapshot_parent_id.is_some() || config.restore_from.is_some() {
            return None;
        }
        let img = self.find_image_record(image_id)?;
        let snap_id = img.warm_snapshot_id.as_deref()?;
        let manifest = match self.snapshots.load_manifest(snap_id) {
            Ok(m) => m,
            Err(e) => {
                tracing::info!(
                    image = %img.name,
                    snapshot_id = %snap_id,
                    error = %e,
                    "warm snapshot manifest unavailable; falling back to cold boot"
                );
                self.spawn_background_rewarm(img.name.clone(), "manifest unavailable");
                return None;
            }
        };
        let snap_dir = self.snapshots.snapshot_dir(snap_id);
        if !snap_dir.join(&manifest.vmstate_file).is_file()
            || !snap_dir.join(&manifest.ram_file).is_file()
        {
            tracing::info!(
                image = %img.name,
                snapshot_id = %snap_id,
                "warm snapshot files missing on disk; falling back to cold boot"
            );
            self.spawn_background_rewarm(img.name.clone(), "snapshot files missing");
            return None;
        }

        let local_abi = nai_protocol::current_host_abi();
        let mut cfg_for_check = config.clone();
        if cfg_for_check.tools_digest.is_none() {
            cfg_for_check.tools_digest = self.resolve_tools().map(|t| t.digest);
        }
        if let Err(reason) =
            evaluate_warm_snapshot_eligibility(&manifest, &img, &local_abi, &cfg_for_check, opts)
        {
            tracing::info!(
                image = %img.name,
                snapshot_id = %snap_id,
                reason = %reason,
                "skipping image warm snapshot; falling back to cold boot"
            );
            if should_auto_rewarm(&reason) {
                self.spawn_background_rewarm(img.name.clone(), &reason);
            }
            return None;
        }

        let fork_params = json!({
            "snapshot_id": snap_id,
            "vm_id": config.vm_id,
            "image_id": img.name,
            "cpus": manifest.cpus,
            "memory_mib": manifest.memory_bytes / (1024 * 1024),
            "mounts": config.mounts,
            "ports": config.ports,
            "display_width": config.display_width,
            "display_height": config.display_height,
            "display_hidpi": config.display_hidpi,
            "camera": config.camera,
            "camera_label": config.camera_label,
            "vcpu_scheduling": config.vcpu_scheduling,
            "memory_reclaim": config.memory_reclaim,
            "networks": config.networks,
            "network_policy": config.network_policy,
            "network_airgapped": config.network_airgapped,
            "labels": config.labels,
        });

        match self.dispatch_rpc("fork_vm", fork_params).await {
            Ok(val) => {
                tracing::info!(
                    vm_id = %config.vm_id,
                    image = %img.name,
                    snapshot_id = %snap_id,
                    "started VM via default image Warm Snapshot COW Fork"
                );
                Some(val)
            }
            Err(e) => {
                tracing::warn!(
                    vm_id = %config.vm_id,
                    image = %img.name,
                    snapshot_id = %snap_id,
                    error = %e,
                    "image Warm Snapshot COW Fork failed; falling back to cold boot"
                );
                None
            }
        }
    }

    /// Look up or auto-create a managed volume (named or anonymous) under `<data_dir>/volumes/`.
    /// Under Plan A, `default_format` is `"dir"` unless the caller requested block-only options
    /// (`cow` / `snapshot` / `backend` / `fs`).
    fn ensure_managed_volume(
        &self,
        requested_name: Option<&str>,
        anonymous: bool,
        default_format: &str,
    ) -> Result<VolumeRecord> {
        let name = match requested_name {
            Some(n) if !n.is_empty() => {
                if safe_child_path(&self.data_dir.join("volumes"), n).is_none() {
                    bail!("invalid volume name '{n}'");
                }
                if let Some(existing) = self.volumes.lock().get(n).cloned() {
                    return Ok(existing);
                }
                n.to_string()
            }
            _ => format!("anon-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        };

        let rec = if default_format == "dir" {
            let path = self.data_dir.join("volumes").join(&name);
            std::fs::create_dir_all(&path)?;
            VolumeRecord {
                name: name.clone(),
                path,
                format: "dir".to_string(),
                mode: "shared".to_string(),
                size_bytes: 0,
                created_at_unix_ms: now_unix_ms(),
                labels: BTreeMap::new(),
                anonymous,
                remote_layers: Vec::new(),
            }
        } else {
            let ext = if default_format == "obd" {
                "obd"
            } else {
                "raw"
            };
            let path = self.data_dir.join("volumes").join(format!("{name}.{ext}"));
            create_host_data_disk(&path, DEFAULT_VOLUME_SIZE_BYTES, ext)?;
            VolumeRecord {
                name: name.clone(),
                path,
                format: ext.to_string(),
                mode: "exclusive".to_string(),
                size_bytes: DEFAULT_VOLUME_SIZE_BYTES,
                created_at_unix_ms: now_unix_ms(),
                labels: BTreeMap::new(),
                anonymous,
                remote_layers: Vec::new(),
            }
        };
        self.volumes.lock().insert(name.clone(), rec.clone());
        self.persist_volumes()?;
        if let Ok(val) = serde_json::to_value(&rec) {
            self.events.emit("volume.created", "volume", &name, val);
        }
        Ok(rec)
    }

    fn referenced_volume_names_and_paths(
        &self,
    ) -> (
        std::collections::HashSet<String>,
        std::collections::HashSet<PathBuf>,
    ) {
        let mut names = std::collections::HashSet::new();
        let mut paths = std::collections::HashSet::new();
        for v in self.vms.lock().values() {
            for m in &v.config.mounts {
                match m {
                    MountSpec::Disk(d) => {
                        if let Some(ref vn) = d.volume_name {
                            names.insert(vn.clone());
                        }
                        names.insert(d.id.clone());
                        paths.insert(d.source_path.clone());
                    }
                    MountSpec::Bind(b) => {
                        if let Some(ref vn) = b.volume_name {
                            names.insert(vn.clone());
                        }
                        paths.insert(b.host_path.clone());
                    }
                }
            }
        }
        (names, paths)
    }

    /// Resolve named/anonymous `MountSpec::Disk` entries (`volume_name.is_some()`) against
    /// `self.volumes` (auto-creating missing volumes under Plan A: `dir` by default, or `raw`/`obd`
    /// when block options are requested), convert `dir` volumes into `MountSpec::Bind` (`virtio-fs`),
    /// default `fs_type = Some("apfs")` on writable block volumes so blank disks auto-format cleanly,
    /// and auto-attach anonymous `dir` volumes for image `Dockerfile VOLUME` mountpoints.
    pub(crate) fn resolve_and_attach_volumes(
        &self,
        mounts: &mut Vec<MountSpec>,
        image_id: Option<&str>,
    ) -> Result<()> {
        for m in mounts.iter_mut() {
            let replacement: Option<MountSpec> = match m {
                MountSpec::Disk(d) => {
                    let Some(raw_vol) = d.volume_name.clone() else {
                        // Support `--mount type=image` / `--image-mount` referencing either a
                        // locally registered image name in `images.json` or a bare OCI reference
                        // (e.g. `hub.example.com/org/repo:v1` -> `oci://hub.example.com/org/repo:v1`).
                        if d.backend == Some(DiskBackendKind::OverlayBd)
                            && d.overlaybd_lower_layers.is_empty()
                        {
                            let src_str = d.source_path.display().to_string();
                            if !src_str.is_empty()
                                && !nai_protocol::is_remote_uri(&src_str)
                                && !d.source_path.is_file()
                            {
                                let local_img = {
                                    let images = self.images.lock();
                                    images.get(&src_str).cloned().or_else(|| {
                                        images
                                            .values()
                                            .find(|r| {
                                                r.oci_reference.as_deref() == Some(src_str.as_str())
                                            })
                                            .cloned()
                                    })
                                };
                                if let Some(img) = local_img {
                                    let mut layers = Vec::new();
                                    for lref in img.effective_layer_refs() {
                                        let p = PathBuf::from(lref.storage_spec());
                                        if lref.is_external() && layers.last() == Some(&p) {
                                            continue;
                                        }
                                        layers.push(p);
                                    }
                                    if !layers.is_empty() {
                                        d.source_path = layers[0].clone();
                                        d.overlaybd_lower_layers = layers;
                                    }
                                } else if src_str.contains('/')
                                    && !src_str.starts_with('/')
                                    && !src_str.starts_with('.')
                                {
                                    let oci_uri = format!("oci://{src_str}");
                                    d.source_path = PathBuf::from(&oci_uri);
                                    d.overlaybd_lower_layers = vec![PathBuf::from(oci_uri)];
                                } else {
                                    bail!(
                                        "image mount source '{}' not found as a local image, local file, or remote URI (oci://, oci+http://, s3://, oss://, http://, https://)",
                                        src_str
                                    );
                                }
                            }
                        }
                        continue;
                    };
                    let is_anon = raw_vol.is_empty();
                    let block_opts_requested = d.mode == nai_protocol::DiskMountMode::Cow
                        || d.snapshot
                        || d.backend.is_some()
                        || d.fs_type.is_some();
                    let default_fmt = if !block_opts_requested {
                        "dir"
                    } else if d.backend == Some(DiskBackendKind::OverlayBd) {
                        "obd"
                    } else {
                        "raw"
                    };
                    let rec = self.ensure_managed_volume(
                        if is_anon {
                            None
                        } else {
                            Some(raw_vol.as_str())
                        },
                        is_anon,
                        default_fmt,
                    )?;

                    if rec.format == "dir" {
                        if block_opts_requested {
                            bail!(
                                "volume '{}' has format 'dir' (virtio-fs) and does not support block-only options (cow/snapshot/backend/fs)",
                                rec.name
                            );
                        }
                        let guest_path = d.guest_path.clone().ok_or_else(|| {
                            anyhow::anyhow!(
                                "directory volume '{}' requires a target guest mount path",
                                rec.name
                            )
                        })?;
                        let read_only =
                            d.mode == nai_protocol::DiskMountMode::ReadOnly || rec.mode == "ro";
                        let tag = nai_protocol::sanitize_virtiofs_tag(
                            &rec.name,
                            &format!("{}:{}", rec.name, guest_path.display()),
                        );
                        Some(MountSpec::Bind(nai_protocol::BindMountSpec {
                            tag,
                            volume_name: Some(rec.name),
                            host_path: rec.path,
                            guest_path,
                            read_only,
                            uid: None,
                            gid: None,
                            cache: None,
                            xattr: nai_protocol::FsXattrMode::On,
                            copy_up: !read_only,
                        }))
                    } else if !rec.remote_layers.is_empty() {
                        // Lazy remote OverlayBD volume (`oci://`, `s3://`, `oss://`, `http(s)://`):
                        // zero pre-download; routes through `nai-storaged` SplitDaemon on VMM boot!
                        d.volume_name = Some(rec.name.clone());
                        d.source_path = PathBuf::from(&rec.remote_layers[0]);
                        d.overlaybd_lower_layers =
                            rec.remote_layers.iter().map(PathBuf::from).collect();
                        d.backend = Some(DiskBackendKind::OverlayBd);
                        if rec.mode == "ro" {
                            d.mode = nai_protocol::DiskMountMode::ReadOnly;
                        } else if d.mode == nai_protocol::DiskMountMode::Direct {
                            d.mode = nai_protocol::DiskMountMode::Cow;
                        }
                        // Remote volumes already contain formatted filesystems; never erase/copy-up!
                        d.fs_type = None;
                        d.copy_up = false;
                        let seed = format!(
                            "{}:{}",
                            rec.name,
                            d.guest_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        );
                        d.id = nai_protocol::sanitize_disk_id(&rec.name, &seed);
                        None
                    } else {
                        d.volume_name = Some(rec.name.clone());
                        d.source_path = rec.path.clone();
                        if d.backend.is_none() {
                            d.backend = Some(if rec.format == "obd" {
                                DiskBackendKind::OverlayBd
                            } else {
                                DiskBackendKind::RawApfs
                            });
                        }
                        if rec.mode == "ro" && d.mode == nai_protocol::DiskMountMode::Direct {
                            d.mode = nai_protocol::DiskMountMode::ReadOnly;
                        } else if rec.format == "obd"
                            && d.mode == nai_protocol::DiskMountMode::Direct
                            && d.backend == Some(DiskBackendKind::OverlayBd)
                        {
                            d.mode = nai_protocol::DiskMountMode::Cow;
                        }
                        // Default blank writable block volumes to APFS so first mount auto-formats cleanly!
                        if d.fs_type.is_none() && d.mode != nai_protocol::DiskMountMode::ReadOnly {
                            d.fs_type = Some("apfs".to_string());
                        }
                        d.copy_up = d.mode != nai_protocol::DiskMountMode::ReadOnly;
                        let seed = format!(
                            "{}:{}",
                            rec.name,
                            d.guest_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        );
                        d.id = nai_protocol::sanitize_disk_id(&rec.name, &seed);
                        None
                    }
                }
                MountSpec::Bind(_) => None,
            };
            if let Some(new_spec) = replacement {
                *m = new_spec;
            }
        }

        // Auto-attach anonymous `dir` volumes for any Dockerfile `VOLUME` declarations on the image
        // not already covered by an explicit caller mount!
        if let Some(img_id) = image_id {
            let image_volumes: Vec<String> = {
                let images = self.images.lock();
                images
                    .get(img_id)
                    .or_else(|| {
                        images
                            .values()
                            .find(|r| r.oci_reference.as_deref() == Some(img_id))
                    })
                    .map(|r| r.runtime_config.volumes.clone())
                    .unwrap_or_default()
            };
            for vol_path in image_volumes {
                let target = PathBuf::from(&vol_path);
                let already_mounted = mounts.iter().any(|m| match m {
                    MountSpec::Bind(b) => b.guest_path == target,
                    MountSpec::Disk(d) => d.guest_path.as_ref() == Some(&target),
                });
                if already_mounted {
                    continue;
                }
                let rec = self.ensure_managed_volume(None, true, "dir")?;
                let tag = nai_protocol::sanitize_virtiofs_tag(&rec.name, &vol_path);
                mounts.push(MountSpec::Bind(nai_protocol::BindMountSpec {
                    tag,
                    volume_name: Some(rec.name),
                    host_path: rec.path,
                    guest_path: target,
                    read_only: false,
                    uid: None,
                    gid: None,
                    cache: None,
                    xattr: nai_protocol::FsXattrMode::On,
                    copy_up: true,
                }));
            }
        }

        Ok(())
    }

    /// Prune unreferenced managed volumes.
    /// - `all == false` (default, matching Docker Engine 23+): prune unreferenced anonymous volumes.
    /// - `all == true`: prune all unreferenced volumes (both anonymous and named).
    pub(crate) fn prune_volumes_inner(
        &self,
        all: bool,
        dry_run: bool,
    ) -> Result<nai_protocol::VolumePruneReport> {
        let (referenced_names, referenced_paths) = self.referenced_volume_names_and_paths();

        let candidates: Vec<VolumeRecord> = {
            let vols = self.volumes.lock();
            let mut list: Vec<VolumeRecord> = vols
                .values()
                .filter(|rec| {
                    let in_use = referenced_names.contains(&rec.name)
                        || referenced_paths.contains(&rec.path);
                    !in_use && (all || rec.anonymous)
                })
                .cloned()
                .collect();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            list
        };

        let mut removed = Vec::with_capacity(candidates.len());
        let mut bytes_reclaimed = 0u64;
        for rec in &candidates {
            let actual_bytes = if rec.path.is_dir() {
                dir_size_recursive(&rec.path)
            } else {
                std::fs::metadata(&rec.path)
                    .map(|m| {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            let blocks = m.blocks().saturating_mul(512);
                            if blocks > 0 {
                                blocks
                            } else {
                                m.len()
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            m.len()
                        }
                    })
                    .unwrap_or(0)
            };
            bytes_reclaimed = bytes_reclaimed.saturating_add(actual_bytes);
            removed.push(rec.name.clone());
        }

        if !dry_run && !candidates.is_empty() {
            {
                let mut vols = self.volumes.lock();
                for rec in &candidates {
                    vols.remove(&rec.name);
                }
            }
            self.persist_volumes()?;
            for rec in &candidates {
                remove_volume_backing_path(&rec.path);
            }
        }

        Ok(nai_protocol::VolumePruneReport {
            dry_run,
            volumes_removed: removed,
            bytes_reclaimed,
        })
    }

    async fn pause_vm(&self, vm_id: &str) -> Result<VmRecord> {
        let (state, control_sock) = {
            let vms = self.vms.lock();
            let entry = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm_id {vm_id}"))?;
            (entry.record.state, entry.record.control_sock.clone())
        };
        if state == VmState::Paused {
            let vms = self.vms.lock();
            return Ok(Self::normalized_vm_record(vms.get(vm_id).unwrap()));
        }
        if state != VmState::Running {
            bail!("VM '{vm_id}' is not running (current state: {state:?})");
        }
        if !control_sock.exists() {
            bail!(
                "VM '{vm_id}' control socket {} is not available",
                control_sock.display()
            );
        }
        send_uds_rpc(&control_sock, "pause", json!({}))
            .await
            .with_context(|| format!("pause VM '{vm_id}' via control socket"))?;

        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = VmState::Paused;
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        self.persist_vms()?;
        self.events.emit(
            "vm.state_changed",
            "vm",
            vm_id,
            json!({ "vm_id": vm_id, "state": VmState::Paused }),
        );
        Ok(out)
    }

    async fn resume_vm(&self, vm_id: &str) -> Result<VmRecord> {
        let (state, control_sock) = {
            let vms = self.vms.lock();
            let entry = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm_id {vm_id}"))?;
            (entry.record.state, entry.record.control_sock.clone())
        };
        if state == VmState::Running {
            let vms = self.vms.lock();
            return Ok(Self::normalized_vm_record(vms.get(vm_id).unwrap()));
        }
        if state != VmState::Paused {
            bail!("VM '{vm_id}' is not paused (current state: {state:?})");
        }
        if !control_sock.exists() {
            bail!(
                "VM '{vm_id}' control socket {} is not available",
                control_sock.display()
            );
        }
        send_uds_rpc(&control_sock, "resume", json!({}))
            .await
            .with_context(|| format!("resume VM '{vm_id}' via control socket"))?;

        let mut vms = self.vms.lock();
        let entry = vms
            .get_mut(vm_id)
            .with_context(|| format!("unknown vm_id {vm_id}"))?;
        entry.record.state = VmState::Running;
        let out = Self::normalized_vm_record(entry);
        drop(vms);
        self.persist_vms()?;
        self.events.emit(
            "vm.state_changed",
            "vm",
            vm_id,
            json!({ "vm_id": vm_id, "state": VmState::Running }),
        );
        Ok(out)
    }

    async fn stop_vm(&self, vm_id: &str, timeout_secs: u64, force: bool) -> Result<VmRecord> {
        let (state, machine, dial_sock, control_sock) = {
            let vms = self.vms.lock();
            let entry = vms
                .get(vm_id)
                .with_context(|| format!("unknown vm_id {vm_id}"))?;
            (
                entry.record.state,
                entry.record.profile,
                entry.record.dial_sock.clone(),
                entry.record.control_sock.clone(),
            )
        };

        if !force
            && timeout_secs > 0
            && matches!(state, VmState::Running | VmState::Paused)
            && self.is_child_alive(vm_id)
        {
            // One budget covers both the shutdown request and teardown. An ACK
            // only means shutdown was requested, not that disks are closed.
            let graceful = async {
                let mut requested = false;
                if profile_supports_guest_agent(machine)
                    && state == VmState::Running
                    && dial_sock.exists()
                {
                    // Bound the agent probe so an unavailable guest leaves time for the VMM.
                    let response = tokio::time::timeout(
                        Duration::from_millis(1500),
                        push_agent_request(
                            &dial_sock,
                            json!({"op":"poweroff","timeout_secs":timeout_secs}),
                        ),
                    )
                    .await;
                    requested = matches!(response, Ok(Ok(reply)) if reply["ok"] == true);
                }
                if !requested && self.is_child_alive(vm_id) {
                    if control_sock.exists() {
                        if let Err(err) = send_uds_rpc(&control_sock, "shutdown", json!({})).await {
                            tracing::warn!(vm_id, %err, "VMM shutdown request failed");
                        }
                    } else if let Some(child) = self.children.lock().get(vm_id) {
                        // VMMs without a control socket use SIGTERM for graceful shutdown.
                        unsafe {
                            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                        }
                    }
                }
                self.wait_for_exit(vm_id).await;
            };
            let _ = tokio::time::timeout(Duration::from_secs(timeout_secs), graceful).await;
        }

        // Never detach a live child, even on error or task cancellation.
        let killed = {
            let mut children = self.children.lock();
            let Some(child) = children.get_mut(vm_id) else {
                return match state {
                    VmState::Created | VmState::Stopped => {
                        Ok(Self::normalized_vm_record(&self.vms.lock()[vm_id]))
                    }
                    VmState::Failed => {
                        anyhow::bail!("VMM previously failed; disk writeback was not confirmed")
                    }
                    _ => {
                        anyhow::bail!("cannot confirm exit of VM {vm_id} without its child handle")
                    }
                };
            };
            let running = child.try_wait()?.is_none();
            if running {
                child.kill().context("failed to kill VMM")?;
            }
            running
        };
        // The graceful deadline has expired. Bound SIGKILL collection separately.
        let out = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(record) = self.collect_exit(vm_id, force && killed)? {
                    return Ok::<_, anyhow::Error>(record);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("could not confirm VMM exit after kill")??;
        if out.state == VmState::Failed {
            if killed {
                anyhow::bail!(
                    "VM shutdown timed out after {timeout_secs}s; disk writeback was not confirmed"
                );
            }
            anyhow::bail!("VMM exited uncleanly; disk writeback was not confirmed");
        }
        Ok(out)
    }
}

/// Image pull behavior for `POST /v1/vms` on-demand OCI pulls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PullPolicyMode {
    #[default]
    Missing,
    Always,
    Never,
}

impl PullPolicyMode {
    pub(crate) fn parse_opt(raw: Option<&str>) -> Result<Self> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("missing") => Ok(Self::Missing),
            Some("always") => Ok(Self::Always),
            Some("never") => Ok(Self::Never),
            Some(other) => {
                bail!("invalid pull_policy '{other}' (expected missing, always, or never)")
            }
        }
    }
}

pub(crate) fn looks_like_oci_image_ref(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && !t.contains(' ') && (t.contains('/') || t.contains('@'))
}

fn strip_oci_scheme_for_match(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix("oci+http://")
        .or_else(|| t.strip_prefix("oci://"))
        .or_else(|| t.strip_prefix("https://"))
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t)
}

/// Caller override flags passed alongside `POST /v1/vms` when deciding whether an image's
/// local APFS Warm Snapshot can satisfy a `nai run <image>` request via COW fork.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WarmForkOptions {
    pub explicit_cpus: bool,
    pub explicit_memory: bool,
    pub explicit_profile: bool,
}

/// Returns `true` when a warm snapshot eligibility rejection indicates the stored snapshot itself
/// is stale relative to the current host/runtime (as opposed to per-VM user overrides such as
/// `--cpus`, `--memory`, `--no-dax`, or custom `--boot-args`), so a background refresh is warranted.
pub(crate) fn should_auto_rewarm(reason: &str) -> bool {
    reason.starts_with("tools_digest mismatch")
        || reason.starts_with("kernel_digest mismatch")
        || reason.starts_with("host_abi mismatch")
}

/// Pure compatibility gate checking whether `manifest` can safely satisfy `config` via COW fork.
///
/// Enforces:
/// 1. Snapshot is published.
/// 2. `host_abi` matches `local_host_abi` when recorded on the manifest (guarding against
///    cross-Apple-Silicon-generation ISA differences and opaque `hv_gic_state` drift).
/// 3. Explicit `--profile` / `--cpus` / `--memory` overrides match the frozen snapshot geometry.
/// 4. Storage backend and boot mode do not conflict with the snapshot's booted kernel/disk.
/// 5. Direct (non-named-volume) mounts fit within the snapshot's frozen PCIe `mount_slots`.
pub(crate) fn evaluate_warm_snapshot_eligibility(
    manifest: &SnapshotManifest,
    img: &ImageRecord,
    local_host_abi: &str,
    config: &VmConfig,
    opts: WarmForkOptions,
) -> std::result::Result<(), String> {
    if !manifest.published {
        return Err("snapshot is not published".to_string());
    }
    if let Some(ref snap_abi) = manifest.host_abi {
        if snap_abi != local_host_abi {
            return Err(format!(
                "host_abi mismatch (snapshot={snap_abi}, local={local_host_abi})"
            ));
        }
    }
    // Enforce kernel_digest consistency: swapping an image's detached `kernel` OCI layer or
    // passing an explicit `--kernel-override` invalidates any warm snapshot from a different kernel.
    if config.kernel_override.is_some() && config.kernel_override != img.kernel_path {
        return Err("custom kernel_override requested".to_string());
    }
    let effective_kernel_digest = config
        .kernel_digest
        .as_deref()
        .or(img.lineage.kernel_digest.as_deref());
    if manifest.kernel_digest.as_deref() != effective_kernel_digest {
        return Err(format!(
            "kernel_digest mismatch (snapshot={:?}, effective={:?})",
            manifest.kernel_digest, effective_kernel_digest
        ));
    }
    if manifest.tools_digest.as_deref() != config.tools_digest.as_deref() {
        return Err(format!(
            "tools_digest mismatch (snapshot={:?}, current={:?})",
            manifest.tools_digest, config.tools_digest
        ));
    }
    if manifest.dax.is_some() && config.dax_mode == nai_protocol::DaxMode::Disabled {
        return Err(
            "warm snapshot requires Split-Mapping DAX, but --no-dax was requested".to_string(),
        );
    }
    if opts.explicit_profile && config.profile != manifest.profile {
        return Err(format!(
            "profile mismatch (requested={:?}, snapshot={:?})",
            config.profile, manifest.profile
        ));
    }
    if opts.explicit_cpus && config.cpus != manifest.cpus {
        return Err(format!(
            "cpus mismatch (requested={}, snapshot={})",
            config.cpus, manifest.cpus
        ));
    }
    let snap_mem_mib = manifest.memory_bytes / (1024 * 1024);
    if opts.explicit_memory && config.memory_mib != snap_mem_mib {
        return Err(format!(
            "memory mismatch (requested={} MiB, snapshot={} MiB)",
            config.memory_mib, snap_mem_mib
        ));
    }
    if config.disk_backend != manifest.disk_artifact.backend {
        return Err(format!(
            "disk_backend mismatch (requested={:?}, snapshot={:?})",
            config.disk_backend, manifest.disk_artifact.backend
        ));
    }
    match &config.boot_mode {
        BootMode::DirectKernel { .. } => {
            return Err("DirectKernel boot mode requested".to_string());
        }
        BootMode::Ambrosia {
            firmware_path,
            boot_args,
            ..
        } => {
            if !firmware_path.as_os_str().is_empty()
                && *firmware_path != nai_protocol::default_firmware_path()
            {
                return Err("custom firmware_path override requested".to_string());
            }
            if let Some(ref ba) = boot_args {
                if img.boot_args.as_deref() != Some(ba.as_str()) {
                    return Err("custom boot_args override requested".to_string());
                }
            }
        }
        BootMode::Vphone { boot_args, .. } => {
            if let Some(ref ba) = boot_args {
                if img.boot_args.as_deref() != Some(ba.as_str()) {
                    return Err("custom boot_args override requested".to_string());
                }
            }
        }
    }
    // Check direct mounts immediately; named/anonymous volume specs (`volume_name.is_some()`)
    // may resolve to `dir` virtio-fs mounts inside `fork_vm`, so only direct mounts are pre-checked here.
    let direct_mounts: Vec<MountSpec> = config
        .mounts
        .iter()
        .filter(|m| match m {
            MountSpec::Disk(d) => d.volume_name.is_none(),
            MountSpec::Bind(_) => true,
        })
        .cloned()
        .collect();
    if !direct_mounts.is_empty() {
        reconcile_fork_mounts(&manifest.mount_slots, &direct_mounts)
            .map_err(|e| format!("mounts incompatible with snapshot mount_slots: {e}"))?;
    }
    Ok(())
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

pub(crate) fn dir_size_recursive(dir: &std::path::Path) -> u64 {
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

fn refresh_volume_display_size(mut rec: VolumeRecord) -> VolumeRecord {
    if rec.format == "dir" {
        rec.size_bytes = dir_size_recursive(&rec.path);
    }
    rec
}

fn remove_volume_backing_path(path: &std::path::Path) {
    if path.to_str().is_some_and(nai_protocol::is_remote_uri) {
        return;
    }
    if path.is_dir() {
        let _ = std::fs::remove_dir_all(path);
    } else if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

/// Package a local host directory into a raw GPT+APFS disk image via macOS `hdiutil create -fs APFS
/// -srcfolder` (rootless, zero FSKit), then either keep it as `.raw` or import it into a compressed
/// `.zstd.obd` OverlayBD layer via `nai_storage::import_raw_to_layer`.
pub(crate) fn package_dir_to_apfs_volume(
    src_dir: &std::path::Path,
    dst_path: &std::path::Path,
    ext: &str,
    vol_name: &str,
    explicit_size_bytes: Option<u64>,
) -> Result<u64> {
    if let Some(parent) = dst_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let clean_volname: String = vol_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    let clean_volname = if clean_volname.is_empty() {
        "NAI_VOL".to_string()
    } else {
        clean_volname
    };

    let tmp_dir = tempfile::tempdir()?;
    let tmp_dmg = tmp_dir.path().join("vol.dmg");
    let mut cmd = std::process::Command::new("/usr/bin/hdiutil");
    cmd.args(["create", "-fs", "APFS", "-volname", &clean_volname])
        .arg("-srcfolder")
        .arg(src_dir)
        .args(["-format", "UDRW", "-ov"]);
    if let Some(sz) = explicit_size_bytes {
        // hdiutil accepts `<N>b` for exact byte size (rounded up to sector boundary)
        cmd.arg("-size").arg(format!("{sz}b"));
    }
    cmd.arg(&tmp_dmg);
    let out = cmd
        .output()
        .context("invoke /usr/bin/hdiutil create -fs APFS -srcfolder")?;
    if !out.status.success() {
        bail!(
            "hdiutil create from '{}' failed: {}{}",
            src_dir.display(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let raw_size = std::fs::metadata(&tmp_dmg)?.len();
    if ext == "obd" {
        let _ = std::fs::remove_file(dst_path);
        let vsize =
            nai_storage::import_raw_to_layer(&tmp_dmg, dst_path, "zstd").with_context(|| {
                format!("import APFS volume into OverlayBD '{}'", dst_path.display())
            })?;
        Ok(vsize)
    } else {
        let _ = std::fs::remove_file(dst_path);
        match std::fs::rename(&tmp_dmg, dst_path) {
            Ok(()) => {}
            Err(_) => {
                std::fs::copy(&tmp_dmg, dst_path)?;
            }
        }
        Ok(raw_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{
        DiskSnapshotArtifact, MachineProfile, SnapshotCommitMode, SnapshotManifest,
    };

    fn test_state(tmp: &tempfile::TempDir) -> Arc<ManagerState> {
        ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_bin(PathBuf::from("/usr/bin/true"))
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
            networks: vec![],
            network_policy: Default::default(),
            network_airgapped: false,
            always_denied_cidrs: vec![],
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
            vcpu_scheduling: Default::default(),
            memory_reclaim: Default::default(),
            kernel_override: None,
            kernel_digest: None,
            local_policy_override: None,
            sfr_apticket_override: None,
            tools_dir: None,
            tools_digest: None,
            dax_mode: nai_protocol::DaxMode::Auto,
            dax_file: None,
            labels: BTreeMap::new(),
            api_sock: None,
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
            layer_refs: Vec::new(),
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: Default::default(),
            kind: Default::default(),
            rootfs_fs: Default::default(),
            boot_contract: Default::default(),
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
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
            host_abi: Some(nai_protocol::current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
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
        assert_eq!(
            df.result.unwrap()["categories"].as_array().unwrap().len(),
            5
        );
        let dv = call(&st, "delete_volume", json!({ "name": "cache-vol" })).await;
        assert!(dv.error.is_none());
        assert!(!tmp.path().join("volumes").join("cache-vol.raw").exists());
    }

    #[tokio::test]
    async fn tag_image_preserves_shared_files_and_pause_resume_stop_work() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        // Register base image and tag an alias
        let img_dir = tmp.path().join("images").join("base-v1");
        std::fs::create_dir_all(&img_dir).unwrap();
        let root_file = img_dir.join("base.obd");
        std::fs::write(&root_file, b"image-bytes").unwrap();
        let img = ImageRecord {
            name: "base-v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: root_file.clone(),
            layers: vec![root_file.clone()],
            layer_refs: Vec::new(),
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: Default::default(),
            kind: Default::default(),
            rootfs_fs: Default::default(),
            boot_contract: Default::default(),
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        assert!(call(&st, "register_image", json!({ "record": img }))
            .await
            .error
            .is_none());

        let tagged = call(
            &st,
            "tag_image",
            json!({ "source": "base-v1", "target": "registry.example.com/nai/demo:v1" }),
        )
        .await;
        assert!(tagged.error.is_none(), "{:?}", tagged.error);
        assert_eq!(
            tagged.result.unwrap()["oci_reference"],
            "registry.example.com/nai/demo:v1"
        );

        // Deleting base-v1 must NOT delete shared files on disk while alias exists!
        assert!(call(&st, "delete_image", json!({ "image_id": "base-v1" }))
            .await
            .error
            .is_none());
        assert!(root_file.exists(), "shared image file must survive untag");

        // Create VM and spin up a mock VMM child + control socket to verify pause/resume/graceful stop
        let cfg = dummy_vm_config(tmp.path(), "vm-live", "registry.example.com/nai/demo:v1");
        assert!(call(&st, "create_vm", json!({ "config": cfg.clone() }))
            .await
            .error
            .is_none());

        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        st.children.lock().insert("vm-live".to_string(), child);
        {
            let mut vms = st.vms.lock();
            let v = vms.get_mut("vm-live").unwrap();
            v.record.state = VmState::Running;
            v.record.pid = Some(child_pid);
        }

        // Mock control socket serving pause / resume / status / shutdown
        let ctrl_path = cfg.control_sock.clone();
        let paused_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let paused_clone = Arc::clone(&paused_flag);
        let shutdown_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown_called);
        let manager = Arc::clone(&st);
        let listener = UnixListener::bind(&ctrl_path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let pf = Arc::clone(&paused_clone);
                let sf = Arc::clone(&shutdown_clone);
                let manager = Arc::clone(&manager);
                tokio::spawn(async move {
                    let mut br = BufReader::new(stream);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: RpcRequest = serde_json::from_str(line.trim()).unwrap();
                    let resp = match req.method.as_str() {
                        "pause" => {
                            pf.store(true, std::sync::atomic::Ordering::SeqCst);
                            RpcResponse::ok(req.id, json!({ "paused": true }))
                        }
                        "resume" => {
                            pf.store(false, std::sync::atomic::Ordering::SeqCst);
                            RpcResponse::ok(req.id, json!({ "paused": false }))
                        }
                        "status" => RpcResponse::ok(
                            req.id,
                            json!({ "running": true, "paused": pf.load(std::sync::atomic::Ordering::SeqCst) }),
                        ),
                        "shutdown" => {
                            sf.store(true, std::sync::atomic::Ordering::SeqCst);
                            manager
                                .children
                                .lock()
                                .get_mut("vm-live")
                                .unwrap()
                                .stdin
                                .take();
                            RpcResponse::ok(req.id, json!({ "ok": true }))
                        }
                        _ => RpcResponse::err(req.id, -32601, "unknown"),
                    };
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = br.into_inner().write_all(&out).await;
                });
            }
        });

        let p = call(&st, "pause_vm", json!({ "vm_id": "vm-live" })).await;
        assert!(p.error.is_none(), "{:?}", p.error);
        assert_eq!(p.result.unwrap()["state"], "paused");
        assert!(paused_flag.load(std::sync::atomic::Ordering::SeqCst));

        let r = call(&st, "resume_vm", json!({ "vm_id": "vm-live" })).await;
        assert!(r.error.is_none(), "{:?}", r.error);
        assert_eq!(r.result.unwrap()["state"], "running");
        assert!(!paused_flag.load(std::sync::atomic::Ordering::SeqCst));

        let stopped = call(
            &st,
            "stop_vm",
            json!({ "vm_id": "vm-live", "timeout_secs": 3, "force": false }),
        )
        .await;
        assert!(stopped.error.is_none(), "{:?}", stopped.error);
        assert_eq!(stopped.result.unwrap()["state"], "stopped");
        assert!(
            shutdown_called.load(std::sync::atomic::Ordering::SeqCst),
            "graceful stop should invoke VMM shutdown RPC before SIGKILL"
        );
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

    #[test]
    fn evaluate_warm_snapshot_eligibility_checks_abi_geometry_boot_and_mounts() {
        let local_abi = "macos-aarch64-cpu6f5129ac-25F71";
        let mut manifest = SnapshotManifest {
            schema_version: 1,
            snapshot_id: "warm-1".to_string(),
            name: "warm-1".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            profile: MachineProfile::MacosHeadless,
            cpus: 4,
            memory_bytes: 4096 * 1024 * 1024,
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
            mount_slots: vec![nai_protocol::SnapshotMountSlot {
                dev_index: 8,
                kind: MountSlotKind::VirtioFs,
                tag_or_id: "nai-slot-0".to_string(),
                host_path: None,
                guest_path: None,
                capacity_bytes: None,
                read_only: true,
                reserved: true,
                mode: None,
                snapshot_disk: false,
                backend: None,
                fs_type: None,
                uid: None,
                gid: None,
                no_owners: false,
                cache: None,
                xattr: nai_protocol::FsXattrMode::NoQuarantine,
            }],
            host_abi: Some(local_abi.to_string()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
        };
        let img = ImageRecord {
            name: "app:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: PathBuf::from("/tmp/base.obd"),
            layers: vec![],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: MachineProfile::MacosHeadless,
            kind: nai_protocol::ImageKind::Macos,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            boot_contract: nai_protocol::BootContractKind::VmappleDirect,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("warm-1".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let mut cfg = dummy_vm_config(std::path::Path::new("/tmp"), "vm-warm-check", "app:v1");
        cfg.boot_mode = BootMode::Ambrosia {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
        };
        cfg.cpus = 4;
        cfg.memory_mib = 4096;

        // 1. Clean default match -> Ok
        assert!(evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .is_ok());

        // 1b. Custom firmware_path override -> Err
        cfg.boot_mode = BootMode::Ambrosia {
            firmware_path: PathBuf::from("/tmp/custom-ambrosia.bin"),
            boot_args: None,
            ecid: None,
        };
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("firmware_path"), "got: {err}");
        cfg.boot_mode = BootMode::Ambrosia {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
        };

        // 2. Host ABI mismatch -> Err
        manifest.host_abi = Some("macos-aarch64-cpu1b588bb3-24A335".to_string());
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("host_abi mismatch"), "got: {err}");
        manifest.host_abi = Some(local_abi.to_string());

        // 3. Explicit --cpus mismatch -> Err; implicit -> Ok (inherits snapshot)
        cfg.cpus = 8;
        assert!(evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions {
                explicit_cpus: false,
                ..Default::default()
            },
        )
        .is_ok());
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions {
                explicit_cpus: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("cpus mismatch"), "got: {err}");
        cfg.cpus = 4;

        // 4. Explicit --memory mismatch -> Err
        cfg.memory_mib = 8192;
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions {
                explicit_memory: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("memory mismatch"), "got: {err}");
        cfg.memory_mib = 4096;

        // 5. Explicit --profile mismatch -> Err
        cfg.profile = MachineProfile::MacosGui;
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions {
                explicit_profile: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("profile mismatch"), "got: {err}");
        cfg.profile = MachineProfile::MacosHeadless;

        // 6. Bind mount fits in reserved slot -> Ok; 2 bind mounts exceed 1 reserved slot -> Err
        let mk_bind = |tag: &str, gp: &str| {
            MountSpec::Bind(nai_protocol::BindMountSpec {
                tag: tag.to_string(),
                volume_name: None,
                host_path: PathBuf::from("/tmp"),
                guest_path: PathBuf::from(gp),
                read_only: false,
                uid: None,
                gid: None,
                cache: None,
                xattr: nai_protocol::FsXattrMode::NoQuarantine,
                copy_up: false,
            })
        };
        cfg.mounts = vec![mk_bind("m0", "/Volumes/m0")];
        assert!(evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .is_ok());
        cfg.mounts.push(mk_bind("m1", "/Volumes/m1"));
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("mount_slots"), "got: {err}");
        cfg.mounts.clear();

        // 7. Kernel digest mismatch or custom `--kernel-override` invalidates warm snapshot!
        manifest.kernel_digest = Some("sha256:oldkernel".to_string());
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("kernel_digest mismatch"), "got: {err}");
        manifest.kernel_digest = None;

        // 7b. Tools digest mismatch (host upgraded nai-agent) invalidates warm snapshot!
        manifest.tools_digest = Some("sha256:oldtools".to_string());
        cfg.tools_digest = Some("sha256:newtools".to_string());
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("tools_digest mismatch"), "got: {err}");
        manifest.tools_digest = None;
        cfg.tools_digest = None;

        // 8. Warm snapshot with active Split-Mapping DAX rejects `--no-dax` (`DaxMode::Disabled`).
        manifest.dax = Some(nai_protocol::DaxSnapshotInfo {
            path: PathBuf::from("/tmp/dyld-cache-25F71.dax"),
            gpa: 0x0c_0000_0000,
            size: 16384,
            dyld_uuid: None,
            os_build: Some("25F71".to_string()),
        });
        assert!(evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .is_ok());
        cfg.dax_mode = nai_protocol::DaxMode::Disabled;
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("--no-dax"), "got: {err}");
        cfg.dax_mode = nai_protocol::DaxMode::Auto;
        manifest.dax = None;

        cfg.kernel_override = Some(PathBuf::from("/tmp/custom-xnu.im4p"));
        let err = evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            local_abi,
            &cfg,
            WarmForkOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("kernel_override"), "got: {err}");
    }

    #[tokio::test]
    async fn fork_vm_enforces_host_abi_and_image_warm_fork_falls_back_on_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        let disk_path = tmp.path().join("base.obd");
        std::fs::write(&disk_path, b"mock-obd").unwrap();

        let publish_snap = |snap_id: &str, host_abi: Option<String>| {
            let dir = st.snapshots.snapshot_dir(snap_id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("ram.base"), vec![0u8; 4096]).unwrap();
            std::fs::write(dir.join("disk.obd"), b"mock-disk").unwrap();
            std::fs::write(dir.join("vmstate.bin"), b"NAIVMS01mock").unwrap();
            let manifest = SnapshotManifest {
                schema_version: 1,
                snapshot_id: snap_id.to_string(),
                name: snap_id.to_string(),
                parent_id: None,
                layer_depth: 0,
                commit_state: SnapshotCommitMode::Sealed,
                published: true,
                durable: false,
                boot_session_uuid: "boot-1".to_string(),
                created_at_unix_ms: 1,
                profile: MachineProfile::MacosHeadless,
                cpus: 4,
                memory_bytes: 4096 * 1024 * 1024,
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
                host_abi,
                kernel_digest: None,
                tools_digest: None,
                dax: None,
            };
            st.snapshots
                .publish_snapshot(&manifest, SnapshotCommitMode::Sealed)
                .unwrap();
        };

        publish_snap("snap-ok", Some(nai_protocol::current_host_abi()));
        publish_snap(
            "snap-other-abi",
            Some("macos-aarch64-cpu00000000-00Z00".to_string()),
        );

        // 1. Direct `fork_vm` rejects mismatched host_abi!
        let bad = call(
            &st,
            "fork_vm",
            json!({ "snapshot_id": "snap-other-abi", "vm_id": "vm-bad-abi" }),
        )
        .await;
        assert!(bad.error.is_some(), "expected host_abi rejection");
        assert!(
            bad.error.unwrap().message.contains("host_abi"),
            "error should mention host_abi"
        );

        // 2. Register an image pointing at the compatible warm snapshot -> default warm fork succeeds & keeps image_id!
        st.upsert_image(ImageRecord {
            name: "warm-img:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: disk_path.clone(),
            layers: vec![disk_path.clone()],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: MachineProfile::MacosHeadless,
            kind: nai_protocol::ImageKind::Macos,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            boot_contract: nai_protocol::BootContractKind::VmappleDirect,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("snap-ok".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        })
        .unwrap();

        let mut cfg = dummy_vm_config(tmp.path(), "vm-from-warm", "warm-img:v1");
        cfg.boot_mode = BootMode::Ambrosia {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
        };
        cfg.cpus = 4;
        cfg.memory_mib = 4096;
        let forked = st
            .try_start_from_image_warm_snapshot(&cfg, WarmForkOptions::default())
            .await
            .expect("compatible warm snapshot should COW fork");
        assert_eq!(forked["parent_snapshot"], "snap-ok");
        assert_eq!(forked["image_id"], "warm-img:v1");
        assert_eq!(forked["state"], "running");

        // Regression check (Finding #2): snapshot restore MUST NOT overwrite `overlaybd_lower_layers`
        // from `ImageRecord` (must defer to the snapshot manifest's frozen `base_lower_layers`).
        let forked_cfg_bytes =
            std::fs::read(tmp.path().join("run/vm-from-warm/config.json")).unwrap();
        let forked_cfg: VmConfig = serde_json::from_slice(&forked_cfg_bytes).unwrap();
        assert!(
            forked_cfg.overlaybd_lower_layers.is_empty(),
            "forked VM config must not overwrite snapshot base_lower_layers with ImageRecord layers: {:?}",
            forked_cfg.overlaybd_lower_layers
        );

        // Regression check (Finding #1): `warm_image` fails fast when the VMM exits early
        // (test_state uses `/usr/bin/true`, which exits immediately; must not wait 30s).
        let t0 = std::time::Instant::now();
        let warm_err = st
            .warm_image("warm-img:v1", json!({ "force": true, "timeout_secs": 30 }))
            .await
            .unwrap_err();
        assert!(
            warm_err
                .to_string()
                .contains("exited before nai-agent became ready"),
            "unexpected warm_image error: {warm_err:#}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "warm_image should fail fast on dead VMM instead of waiting timeout_secs (took {:?})",
            t0.elapsed()
        );

        // 3. Register an image pointing at mismatched host_abi -> returns None (transparent cold-boot fallback!)
        st.upsert_image(ImageRecord {
            name: "stale-img:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: disk_path.clone(),
            layers: vec![disk_path],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: MachineProfile::MacosHeadless,
            kind: nai_protocol::ImageKind::Macos,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            boot_contract: nai_protocol::BootContractKind::VmappleDirect,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("snap-other-abi".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        })
        .unwrap();
        let cfg2 = dummy_vm_config(tmp.path(), "vm-from-stale", "stale-img:v1");
        assert!(
            st.try_start_from_image_warm_snapshot(&cfg2, WarmForkOptions::default())
                .await
                .is_none(),
            "mismatched host_abi warm snapshot must fall back to cold boot"
        );

        // 4. Updating an image with a new `kernel_digest` automatically invalidates its stale warm_snapshot_id!
        let mut swapped = st.find_image_record("warm-img:v1").unwrap();
        swapped.lineage.kernel_digest = Some("sha256:newkernel0000".to_string());
        st.upsert_image(swapped).unwrap();
        let after_swap = st.find_image_record("warm-img:v1").unwrap();
        assert!(
            after_swap.warm_snapshot_id.is_none(),
            "upsert_image must invalidate warm_snapshot_id when kernel_digest changes"
        );
    }

    #[tokio::test]
    async fn auto_rewarm_triggers_only_on_stale_snapshot_and_deduplicates() {
        assert!(should_auto_rewarm(
            "tools_digest mismatch (snapshot=a, current=b)"
        ));
        assert!(should_auto_rewarm(
            "kernel_digest mismatch (snapshot=a, effective=b)"
        ));
        assert!(should_auto_rewarm(
            "host_abi mismatch (snapshot=a, local=b)"
        ));
        assert!(!should_auto_rewarm(
            "cpus mismatch (requested=8, snapshot=4)"
        ));
        assert!(!should_auto_rewarm("custom kernel_override requested"));
        assert!(!should_auto_rewarm(
            "warm snapshot requires Split-Mapping DAX, but --no-dax was requested"
        ));

        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        // Simulate an already in-flight refresh for the image: second call must deduplicate.
        st.rewarm_in_flight
            .lock()
            .insert("macos:26.5-headless".to_string());
        assert!(
            !st.spawn_background_rewarm("macos:26.5-headless".to_string(), "tools_digest mismatch")
        );
        st.rewarm_in_flight.lock().remove("macos:26.5-headless");
        assert!(
            st.spawn_background_rewarm("macos:26.5-headless".to_string(), "tools_digest mismatch")
        );
        // Wait briefly for the spawned task (unknown image) to finish and release the guard.
        for _ in 0..50 {
            if !st.rewarm_in_flight.lock().contains("macos:26.5-headless") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!st.rewarm_in_flight.lock().contains("macos:26.5-headless"));
    }

    #[tokio::test]
    async fn create_vm_normalizes_remote_linux_paths_and_empty_firmware_preserves_warm_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);

        // Simulate a remote Linux client POST /v1/vms JSON payload with omitted firmware_path and
        // foreign `/home/linux-user/...` paths.
        let remote_cfg_json = json!({
            "vm_id": "vm-from-linux",
            "name": "vm-from-linux",
            "profile": "macos-headless",
            "boot_mode": { "kind": "ambrosia" },
            "cpus": 4,
            "memory_mib": 4096,
            "disk_backend": "overlay-bd",
            "root_disk": "/home/linux-user/.nai/run/vm-from-linux/root.raw",
            "overlaybd_upper_dir": "/home/linux-user/.nai/run/vm-from-linux/root-upper",
            "image_id": "macos:26.5-headless",
            "serial_log": "/home/linux-user/.nai/run/vm-from-linux/serial.log",
            "control_sock": "/home/linux-user/.nai/run/vm-from-linux/vm-vm-from-linux.ctrl.sock",
            "dial_sock": "/home/linux-user/.nai/run/vm-from-linux/vm-vm-from-linux.dial.sock"
        });
        st.dispatch_rpc("create_vm", json!({ "config": remote_cfg_json }))
            .await
            .unwrap();

        let stored = st.vms.lock().get("vm-from-linux").cloned().unwrap();
        let expected_run = tmp.path().join("run").join("vm-from-linux");
        assert_eq!(stored.config.root_disk, expected_run.join("root.raw"));
        assert_eq!(
            stored.config.overlaybd_upper_dir,
            Some(expected_run.join("root-upper"))
        );
        assert_eq!(
            stored.config.serial_log,
            Some(expected_run.join("serial.log"))
        );
        assert_eq!(
            stored.config.control_sock,
            expected_run.join("vm-vm-from-linux.ctrl.sock")
        );
        assert_eq!(
            stored.config.dial_sock,
            default_dial_sock_path(&expected_run, "vm-from-linux")
        );
        match stored.config.boot_mode {
            BootMode::Ambrosia { firmware_path, .. } => {
                assert_eq!(firmware_path, nai_protocol::default_firmware_path());
            }
            other => panic!("expected Ambrosia, got {other:?}"),
        }

        // Also verify empty firmware_path passes `evaluate_warm_snapshot_eligibility`.
        let mut cfg_empty_fw = dummy_vm_config(tmp.path(), "vm-empty-fw", "img:v1");
        cfg_empty_fw.boot_mode = BootMode::Ambrosia {
            firmware_path: PathBuf::new(),
            boot_args: None,
            ecid: None,
        };
        let img = ImageRecord {
            name: "img:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: tmp.path().join("base.obd"),
            layers: vec![tmp.path().join("base.obd")],
            layer_refs: vec![],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: MachineProfile::MacosHeadless,
            kind: nai_protocol::ImageKind::Macos,
            rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
            boot_contract: nai_protocol::BootContractKind::VmappleDirect,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: Some("warm-1".to_string()),
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        let manifest = SnapshotManifest {
            schema_version: 1,
            snapshot_id: "warm-1".to_string(),
            name: "warm-1".to_string(),
            parent_id: None,
            layer_depth: 0,
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1,
            profile: MachineProfile::MacosHeadless,
            cpus: 4,
            memory_bytes: 4096 * 1024 * 1024,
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
            host_abi: Some("test-abi".to_string()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
        };
        evaluate_warm_snapshot_eligibility(
            &manifest,
            &img,
            "test-abi",
            &cfg_empty_fw,
            WarmForkOptions::default(),
        )
        .unwrap();
    }

    #[test]
    fn image_detail_reports_external_oci_lazy_layers_and_zero_cache_ratio() {
        let tmp = tempfile::tempdir().unwrap();
        let st = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap();
        let rec = ImageRecord {
            name: "nai-macos-26.5-headless".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: PathBuf::from("oci://hub.example.com/org/nai-macos:26.5-headless"),
            layers: vec![],
            layer_refs: vec![
                nai_protocol::LayerRef::External {
                    oci_ref: "oci://hub.example.com/org/nai-macos:26.5-headless".to_string(),
                    digest: "sha256:aaaa".to_string(),
                    size_bytes: 2_000,
                    media_type: Some(nai_protocol::NAI_LAYER_MEDIA_TYPE.to_string()),
                    title: Some("00-aaaa.zstd.obd".to_string()),
                },
                nai_protocol::LayerRef::External {
                    oci_ref: "oci://hub.example.com/org/nai-macos:26.5-headless".to_string(),
                    digest: "sha256:bbbb".to_string(),
                    size_bytes: 1_000,
                    media_type: Some(nai_protocol::NAI_LAYER_MEDIA_TYPE.to_string()),
                    title: Some("01-bbbb.zstd.obd".to_string()),
                },
            ],
            aux_path: None,
            aux_digest: None,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: Some("hub.example.com/org/nai-macos:26.5-headless".to_string()),
            oci_digest: Some("sha256:manifest".to_string()),
            profile: MachineProfile::MacosHeadless,
            kind: Default::default(),
            rootfs_fs: Default::default(),
            boot_contract: Default::default(),
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 3_000,
            created_at_unix_ms: 1,
        };

        let detail = st.image_detail(&rec);
        assert!(detail.is_lazy);
        assert_eq!(detail.layers.len(), 2);
        assert_eq!(detail.layers[0].role, "base");
        assert_eq!(detail.layers[1].role, "top");
        assert!(detail.layers.iter().all(|l| l.is_lazy));
        assert_eq!(detail.remote_compressed_bytes, 3_000);
        assert_eq!(detail.local_cached_bytes, 0);
        assert_eq!(detail.cache_ratio, 0.0);
    }

    #[tokio::test]
    async fn reaper_respects_reservation_and_stop_preserves_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_vm_config(tmp.path(), "reaped", "demo");
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let mut child = Command::new("/usr/bin/false").spawn().unwrap();
        assert!(!child.wait().unwrap().success());
        st.children.lock().insert("reaped".into(), child);
        st.vms.lock().get_mut("reaped").unwrap().record.state = VmState::Running;
        let op = st.reserve_vm("reaped").unwrap();
        st.reap_exited_children();
        assert!(st.children.lock().contains_key("reaped"));
        drop(op);
        st.reap_exited_children();
        assert!(st
            .dispatch_rpc("stop_vm", json!({"vm_id":"reaped"}))
            .await
            .is_err());
        assert_eq!(st.vms.lock()["reaped"].record.state, VmState::Failed);
    }

    #[tokio::test]
    async fn restart_without_child_cannot_confirm_stop_or_delete_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_vm_config(tmp.path(), "lost", "demo");
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let dir = tmp.path().join("run/lost");
        std::fs::create_dir_all(&dir).unwrap();
        {
            let mut vms = st.vms.lock();
            let rec = &mut vms.get_mut("lost").unwrap().record;
            rec.state = VmState::Running;
            rec.pid = Some(child.id());
        }
        st.persist_vms().unwrap();
        drop(st);
        let st = test_state(&tmp);
        for op in ["stop_vm", "delete_vm"] {
            assert!(st
                .dispatch_rpc(op, json!({"vm_id":"lost","force":true}))
                .await
                .is_err());
            assert_eq!(st.vms.lock()["lost"].record.state, VmState::Running);
            assert!(dir.exists());
        }
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    async fn mock_shutdown(
        st: &ManagerState,
        cfg: VmConfig,
        ack_delay: Duration,
        exit_after: u64,
    ) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let id = cfg.vm_id.as_str();
        let sock = cfg.control_sock.clone();
        st.dispatch_rpc("create_vm", json!({"config":cfg}))
            .await
            .unwrap();
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let child = Command::new("/bin/sleep")
            .arg(exit_after.to_string())
            .spawn()
            .unwrap();
        {
            let mut vms = st.vms.lock();
            let record = &mut vms.get_mut(id).unwrap().record;
            record.control_sock = sock;
            record.state = VmState::Running;
            record.pid = Some(child.id());
        }
        st.children.lock().insert(id.into(), child);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_str::<RpcRequest>(&line).unwrap().method,
                "shutdown"
            );
            tokio::time::sleep(ack_delay).await;
            stream
                .write_all(b"{\"id\":1,\"result\":{}}\n")
                .await
                .unwrap();
        })
    }

    #[tokio::test]
    async fn stop_deadline_includes_rpc_and_exit_wait() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let cfg = dummy_vm_config(tmp.path(), "slow", "demo");
        let server = mock_shutdown(&st, cfg, Duration::from_millis(600), 30).await;
        let start = tokio::time::Instant::now();
        let err = st.stop_vm("slow", 1, false).await.unwrap_err();
        let elapsed = start.elapsed();
        server.await.unwrap();
        assert!(err.to_string().contains("timed out"));
        assert!(
            (Duration::from_secs(1)..Duration::from_millis(1450)).contains(&elapsed),
            "{elapsed:?}"
        );
        assert_eq!(st.vms.lock()["slow"].record.state, VmState::Failed);
        assert!(!st.children.lock().contains_key("slow"));
    }

    #[tokio::test]
    async fn vphone_stop_waits_for_writeback_after_shutdown_ack() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(&tmp);
        let mut cfg = dummy_vm_config(tmp.path(), "vp-stop", "demo");
        cfg.profile = MachineProfile::Vphone;
        cfg.boot_mode = BootMode::Vphone {
            template_dir: None,
            ecid: None,
            boot_args: None,
            screen_ppi: None,
            screen_scale: None,
            mac_address: None,
        };
        let server = mock_shutdown(&st, cfg, Duration::ZERO, 4).await;
        let record = st.stop_vm("vp-stop", 6, false).await.unwrap();
        server.await.unwrap();
        assert_eq!(record.state, VmState::Stopped);
    }

    #[tokio::test]
    async fn vphone_start_vm_forwards_storage_block_size_for_ios_image() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let args_out = tmp.path().join("vphone-argv.txt");
        let mock_vphone = tmp.path().join("mock-nai-vmm-vphone.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexec /bin/sleep 30\n",
            args_out.display()
        );
        std::fs::write(&mock_vphone, script).unwrap();
        std::fs::set_permissions(&mock_vphone, std::fs::Permissions::from_mode(0o755)).unwrap();

        let st = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap()
        .with_vmm_vphone_bin(mock_vphone);

        let root_file = tmp.path().join("ios-root.obd");
        let aux_file = tmp.path().join("ios-aux.img");
        std::fs::write(&root_file, b"root").unwrap();
        std::fs::write(&aux_file, b"aux").unwrap();

        let img = ImageRecord {
            name: "ios-blocksize:v1".to_string(),
            backend: DiskBackendKind::OverlayBd,
            root_path: root_file.clone(),
            layers: vec![root_file.clone()],
            layer_refs: vec![],
            aux_path: Some(aux_file.clone()),
            aux_digest: None,
            storage_block_size: Some(4096),
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid: None,
            kernel_path: None,
            lineage: Default::default(),
            boot_args: None,
            oci_reference: None,
            oci_digest: None,
            profile: MachineProfile::Vphone,
            kind: nai_protocol::ImageKind::Ios,
            rootfs_fs: Default::default(),
            boot_contract: nai_protocol::BootContractKind::VphoneImg4,
            runtime_config: Default::default(),
            recommend: None,
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size: 4096,
            created_at_unix_ms: 1,
        };
        assert!(call(&st, "register_image", json!({ "record": img }))
            .await
            .error
            .is_none());

        let mut cfg = dummy_vm_config(tmp.path(), "vp-bs-test", "ios-blocksize:v1");
        cfg.profile = MachineProfile::Vphone;
        cfg.boot_mode = BootMode::Vphone {
            template_dir: None,
            ecid: None,
            boot_args: None,
            screen_ppi: None,
            screen_scale: None,
            mac_address: None,
        };
        assert!(call(&st, "create_vm", json!({ "config": cfg }))
            .await
            .error
            .is_none());

        let started = call(&st, "start_vm", json!({ "vm_id": "vp-bs-test" })).await;
        assert!(started.error.is_none(), "{:?}", started.error);

        // Wait briefly for the mock script to write its argv file.
        for _ in 0..40 {
            if args_out.exists() && std::fs::metadata(&args_out).map(|m| m.len()).unwrap_or(0) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let argv_text = std::fs::read_to_string(&args_out).unwrap();
        let argv: Vec<&str> = argv_text.lines().collect();
        let bs_pos = argv
            .iter()
            .position(|a| *a == "--storage-block-size")
            .expect("expected --storage-block-size in nai-vmm-vphone argv");
        assert_eq!(argv.get(bs_pos + 1).copied(), Some("4096"));
        assert!(argv.contains(&"--root-disk"));
        assert!(argv.contains(&"--aux-disk"));

        let _ = call(
            &st,
            "stop_vm",
            json!({ "vm_id": "vp-bs-test", "timeout_secs": 1, "force": true }),
        )
        .await;
    }
}

pub(crate) fn infer_image_profile(rec: &ImageRecord) -> nai_protocol::MachineProfile {
    if rec.kind == nai_protocol::ImageKind::Ios
        || rec.boot_contract == nai_protocol::BootContractKind::VphoneImg4
    {
        nai_protocol::MachineProfile::Vphone
    } else {
        rec.profile
    }
}

pub(crate) fn apply_image_vphone_boot_defaults(cfg: &mut VmConfig, img: &ImageRecord) {
    if infer_image_profile(img) == nai_protocol::MachineProfile::Vphone {
        cfg.profile = nai_protocol::MachineProfile::Vphone;
        cfg.dax_mode = nai_protocol::DaxMode::Disabled;
        if !matches!(cfg.boot_mode, BootMode::Vphone { .. }) {
            cfg.boot_mode = BootMode::Vphone {
                template_dir: None,
                ecid: img.ecid,
                boot_args: img.boot_args.clone(),
                screen_ppi: None,
                screen_scale: None,
                mac_address: None,
            };
        }
    }
}

pub(crate) fn profile_default_display(profile: nai_protocol::MachineProfile) -> Option<(u32, u32)> {
    match profile {
        nai_protocol::MachineProfile::Vphone => None,
        _ => Some((1280, 800)),
    }
}

fn profile_supports_guest_agent(profile: nai_protocol::MachineProfile) -> bool {
    !matches!(profile, nai_protocol::MachineProfile::Vphone)
}

fn profile_supports_dax(profile: nai_protocol::MachineProfile) -> bool {
    !matches!(profile, nai_protocol::MachineProfile::Vphone)
}

fn profile_supports_snapshot(profile: nai_protocol::MachineProfile) -> bool {
    !matches!(profile, nai_protocol::MachineProfile::Vphone)
}

fn cleanup_short_socket_dirs(run_dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("sock") {
            continue;
        }
        if let Ok(target) = std::fs::read_link(&path) {
            if let Some(parent) = target.parent() {
                if parent.display().to_string().starts_with("/tmp/nai-") {
                    let _ = std::fs::remove_dir_all(parent);
                }
            }
        }
    }
}
