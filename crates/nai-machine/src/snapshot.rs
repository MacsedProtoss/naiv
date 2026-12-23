//! Live snapshot save and device state restore routines for `VmMachine`.

use crate::vcpu::host_cntpct;
use crate::VmMachine;
use anyhow::{Context, Result};
use nai_devices::DeviceStates;
use nai_hvf::VcpuState;
use nai_protocol::{
    DataDiskSnapshotArtifact, DiskBackendKind, DiskSnapshotArtifact, SnapshotCommitMode,
    SnapshotManifest, SNAPSHOT_SCHEMA_VERSION,
};
use nai_snapshot::{SnapshotStore, VmStateBlob, PAGE_SIZE};
use std::path::Path;

impl VmMachine {
    /// Save a complete snapshot (`ram.base` or `ram.delta`+`ram.ranges`, `vmstate.bin`, disk layer,
    /// optional `aux.img`, `manifest.json`, and atomic `state.json` publish) into `store`.
    /// Caller MUST have paused all vCPUs (via `control.pause_all()`) or stopped them first!
    pub fn save_snapshot(
        &self,
        store: &SnapshotStore,
        snapshot_id: &str,
        parent_id: Option<String>,
        mode: SnapshotCommitMode,
    ) -> Result<SnapshotManifest> {
        let saved_host_cntpct = host_cntpct();
        let dir = store.snapshot_dir(snapshot_id);
        std::fs::create_dir_all(&dir)?;

        // 0. If `macos-gui` GPU is active, suspend + capture PGDevice & PGIOSurfaceHostDevice
        // BEFORE exporting RAM so all final GPU DMA completions land inside the RAM snapshot,
        // and keep the freshly recreated live GPU paused while RAM is scanned/exported.
        let gpu_state = if let Some(ref gpu) = self.gpu {
            let st = gpu
                .suspend_and_save(true)
                .context("suspend and save ParavirtualizedGraphics state")?;
            gpu.pause();
            Some(st)
        } else {
            None
        };

        // 1. Export RAM (sparse base `ram.base`+`ram.ranges` if root snapshot, incremental `!EXTERNAL` delta if forked!)
        let is_delta = parent_id.is_some() && self.has_parent_snapshot;
        let free_bm = self.memory.guest_free_bitmap();
        let ram_res = if is_delta {
            self.memory
                .ram
                .export_dirty_delta_with_free_bitmap(
                    &dir.join("ram.delta"),
                    &dir.join("ram.ranges"),
                    free_bm.as_ref(),
                )
                .map(|_| ())
        } else {
            self.memory
                .ram
                .export_sparse_base_with_free_bitmap(
                    &dir.join("ram.base"),
                    &dir.join("ram.ranges"),
                    free_bm.as_ref(),
                )
                .map(|_| ())
        };
        if let Some(ref gpu) = self.gpu {
            gpu.unpause();
        }
        ram_res?;

        // 2. Export Disk layer (OverlayBD `commit_with_args` or RawAPFS `clonefile`)
        let disk_file = match self.root_disk.kind() {
            nai_protocol::DiskBackendKind::OverlayBd => "disk.obd",
            nai_protocol::DiskBackendKind::RawApfs => "disk.raw",
        };
        let disk_dest = dir.join(disk_file);
        self.root_disk.export_snapshot_layer(&disk_dest)?;

        // Also clone Auxiliary Storage if present (tiny 32 MiB APFS COW clone)
        let aux_file = if let Some(ref aux_src) = self.aux_disk_path {
            if aux_src.exists() {
                let aux_dst = dir.join("aux.img");
                let _ = std::fs::remove_file(&aux_dst);
                std::fs::copy(aux_src, &aux_dst)?;
                Some("aux.img".to_string())
            } else {
                None
            }
        } else {
            None
        };

        let runtime_root_lowers = self.root_disk.lower_layers();
        let base_lower_layers = if runtime_root_lowers.is_empty() {
            self.config.overlaybd_lower_layers.clone()
        } else {
            runtime_root_lowers
        };
        let disk_artifact = DiskSnapshotArtifact {
            backend: self.root_disk.kind(),
            relative_path: disk_file.to_string(),
            virtual_size: self.root_disk.capacity_bytes(),
            logical_block_size: self.root_disk.sector_size(),
            sha256: None,
            base_lower_layers,
        };

        // Export opt-in (`snapshot == true`) data disks into the snapshot directory.
        let mut data_disk_artifacts: Vec<DataDiskSnapshotArtifact> = Vec::new();
        for d in &self.data_disks {
            if d.spec.snapshot && !d.backend.is_read_only() {
                let ext = match d.backend.kind() {
                    DiskBackendKind::OverlayBd => "obd",
                    DiskBackendKind::RawApfs => "raw",
                };
                let fname = format!("data-disk-{}.{ext}", d.spec.id);
                let dst = dir.join(&fname);
                d.backend
                    .export_snapshot_layer(&dst)
                    .with_context(|| format!("export data disk snapshot '{}'", d.spec.id))?;
                let runtime_data_lowers = d.backend.lower_layers();
                let mut base_lowers = if runtime_data_lowers.is_empty() {
                    d.spec.overlaybd_lower_layers.clone()
                } else {
                    runtime_data_lowers
                };
                if d.backend.kind() == DiskBackendKind::OverlayBd
                    && !base_lowers.contains(&d.spec.source_path)
                {
                    base_lowers.insert(0, d.spec.source_path.clone());
                }
                data_disk_artifacts.push(DataDiskSnapshotArtifact {
                    id: d.spec.id.clone(),
                    disk_artifact: DiskSnapshotArtifact {
                        backend: d.backend.kind(),
                        relative_path: fname,
                        virtual_size: d.backend.capacity_bytes(),
                        logical_block_size: d.backend.sector_size(),
                        sha256: None,
                        base_lower_layers: base_lowers,
                    },
                });
            }
        }

        // 3. Export vCPU + GICv3 + Device state (`vmstate.bin`)
        let vcpus: Vec<VcpuState> = self
            .vcpu_states
            .lock()
            .iter()
            .filter_map(|s| s.clone())
            .collect();
        let gic_state = self.vm.save_gic_state().unwrap_or_default();
        let hvc_observed = self.reclaim.hvc_observed();
        let balloon_snap = self
            .balloon_backend
            .as_ref()
            .zip(self.balloon_dev.as_ref())
            .map(|(b, d)| b.save_snapshot(d.dev_index, hvc_observed));
        let devices = DeviceStates {
            pl011: Some(self.uart.save_state()),
            avp_rtc_offset_secs: self.avp_rtc.offset_secs(),
            virtio_queues: self.pci_devices.iter().map(|d| d.save_state()).collect(),
            aes: Some(self.aes0.save_state()),
            gpu: gpu_state,
            virtio_fs: self
                .virtio_fs
                .iter()
                .map(|fs| fs.backend.snapshot())
                .collect(),
            xhci: self.xhci.as_ref().map(|x| x.save_state()),
            balloon: balloon_snap,
            hvc_observed,
        };
        let vmstate = VmStateBlob {
            vcpus,
            gic_state,
            devices,
            virtual_timer_offset: 0,
            saved_host_cntpct,
            guest_free_bitmap: free_bm,
            nat_next_ephemeral_port: self.net_backend.channel().next_ephemeral_port(),
        };
        vmstate.write_to_file(&dir.join("vmstate.bin"))?;

        // 4. Publish `manifest.json` + atomic `state.json`
        let layer_depth = if let Some(ref pid) = parent_id {
            store
                .load_manifest(pid)
                .map(|m| m.layer_depth + 1)
                .unwrap_or(1)
        } else {
            0
        };
        let manifest = SnapshotManifest {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: snapshot_id.to_string(),
            name: snapshot_id.to_string(),
            parent_id,
            layer_depth,
            commit_state: mode,
            published: true,
            durable: mode == SnapshotCommitMode::Committed,
            boot_session_uuid: self.config.vm_id.clone(),
            created_at_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            profile: self.config.profile,
            cpus: self.config.cpus,
            memory_bytes: self.memory.ram.size(),
            page_size: PAGE_SIZE,
            ram_file: if is_delta { "ram.delta" } else { "ram.base" }.to_string(),
            ranges_file: Some("ram.ranges".to_string()),
            aux_file,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact,
            sha256_digests: Default::default(),
            data_disks: data_disk_artifacts,
            mount_slots: self.mount_slots_meta.clone(),
            host_abi: Some(nai_protocol::current_host_abi()),
            kernel_digest: self.config.kernel_digest.clone(),
            tools_digest: self.config.tools_digest.clone(),
            dax: self
                .memory
                .dax
                .as_ref()
                .map(|d| nai_protocol::DaxSnapshotInfo {
                    path: d.path().to_path_buf(),
                    gpa: d.gpa(),
                    size: d.size(),
                    dyld_uuid: None,
                    os_build: None,
                }),
        };
        store.publish_snapshot(&manifest, mode)?;
        Ok(manifest)
    }

    /// Restore device state from an already-loaded `VmStateBlob`
    /// (GICv3 state is restored inside `run_live` after all vCPUs are created;
    /// GPU state is restored during `VmMachine::build` when constructing `ParavirtualizedGraphics`).
    pub fn restore_devices_from_blob(&self, blob: &VmStateBlob) {
        if let Some(fb) = blob.guest_free_bitmap {
            self.memory.set_guest_free_bitmap(fb);
        }
        if let Some(port) = blob.nat_next_ephemeral_port {
            self.net_backend.channel().set_next_ephemeral_port(port);
        }
        if let Some(ref pl011) = blob.devices.pl011 {
            self.uart.restore_state(pl011);
        }
        self.avp_rtc
            .set_offset_secs(blob.devices.avp_rtc_offset_secs);
        if let Some(ref aes) = blob.devices.aes {
            self.aes0.restore_state(aes);
        }
        for snap in &blob.devices.virtio_queues {
            if let Some(dev) = self
                .pci_devices
                .iter()
                .find(|d| d.dev_index == snap.dev_index)
            {
                dev.restore_state(snap);
            }
        }
        for fs_snap in &blob.devices.virtio_fs {
            if let Some(fs) = self.virtio_fs.iter().find(|f| f.tag == fs_snap.tag) {
                fs.backend.restore_snapshot(fs_snap);
            }
        }
        if let (Some(ref xhci_dev), Some(ref xhci_snap)) = (&self.xhci, &blob.devices.xhci) {
            xhci_dev.restore_state(xhci_snap);
        }
        if let (Some(ref balloon), Some(ref balloon_snap)) =
            (&self.balloon_backend, &blob.devices.balloon)
        {
            balloon.restore_snapshot(balloon_snap);
        }
    }

    /// Restore device state from `vmstate.bin` and return the saved `VmStateBlob`
    /// (GICv3 state is restored inside `run_live` after all vCPUs are created).
    pub fn restore_vmstate(&self, vmstate_path: &Path) -> Result<VmStateBlob> {
        let blob = VmStateBlob::read_from_file(vmstate_path)?;
        self.restore_devices_from_blob(&blob);
        Ok(blob)
    }
}
