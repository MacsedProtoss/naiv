//! Live snapshot save and device state restore routines for `VmMachine`.

use crate::vcpu::host_cntpct;
use crate::VmMachine;
use anyhow::{ensure, Context, Result};
use nai_devices::DeviceStates;
use nai_hvf::VcpuState;
use nai_protocol::{
    DataDiskSnapshotArtifact, DiskBackendKind, DiskSnapshotArtifact, SnapshotCommitMode,
    SnapshotManifest, SNAPSHOT_SCHEMA_VERSION,
};
use nai_snapshot::{SnapshotStore, VmStateBlob, PAGE_SIZE};
use std::path::Path;

// v1 always serializes vCPUs in ascending index order.
pub(crate) fn validate_cpus(states: &[VcpuState], expected: usize) -> Result<()> {
    ensure!(states.len() == expected, "incomplete vCPU state");
    for (i, state) in states.iter().enumerate() {
        ensure!(
            state.index as usize == i && state.simd_q.len() == 32,
            "invalid state for vCPU {i}"
        );
    }
    Ok(())
}

impl<M: crate::Machine> VmMachine<M> {
    pub fn pause(&self) {
        let _lock = self.operation.lock();
        if !self.control.is_paused() {
            self.control.pause_all();
            self.board.pause();
        }
    }
    pub fn resume(&self) {
        let _lock = self.operation.lock();
        if self.control.is_paused() {
            self.board.resume();
            self.control.resume_all();
        }
    }
    pub fn lock_operation(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.operation.lock()
    }

    pub fn snapshot(
        &self,
        store: &SnapshotStore,
        id: &str,
        parent: Option<String>,
        mode: SnapshotCommitMode,
        reclaim: bool,
        stats: Option<&nai_protocol::AgentMemStats>,
        timeout: Option<std::time::Duration>,
    ) -> Result<SnapshotManifest> {
        let _lock = self.operation.lock();
        self.reclaim
            .prepare_for_snapshot(reclaim, self.control.is_paused(), stats, timeout);
        let saved = self.while_paused(|| {
            ensure!(
                self.control.is_paused()
                    && !self
                        .shutdown_flag
                        .load(std::sync::atomic::Ordering::Acquire),
                "shutdown interrupted snapshot"
            );
            self.save_snapshot(store, id, parent, mode)
        });
        self.reclaim.finish_snapshot();
        saved
    }

    pub fn with_paused<T>(&self, f: impl FnOnce() -> T) -> T {
        let _lock = self.operation.lock();
        self.while_paused(f)
    }

    fn while_paused<T>(&self, f: impl FnOnce() -> T) -> T {
        let resume = !self.control.is_paused();
        if resume {
            self.control.pause_all();
            self.board.pause();
        }
        let result = f();
        if resume
            && !self
                .shutdown_flag
                .load(std::sync::atomic::Ordering::Acquire)
        {
            self.board.resume();
            self.control.resume_all();
        }
        result
    }
    pub fn restore_regions(&self, dir: &Path) -> Result<()> {
        use nai_devices::GuestMemory;
        let bytes = std::fs::read(dir.join("regions.bin"))?;
        ensure!(
            bytes.len() as u64 == M::REGIONS.iter().map(|r| r.1).sum::<u64>(),
            "invalid snapshot regions"
        );
        let mut data = &bytes[..];
        for &(base, size, _) in M::REGIONS {
            let (region, rest) = data.split_at(size as usize);
            self.memory.write_bytes(base, region)?;
            data = rest;
        }
        Ok(())
    }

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
        if matches!(&self.display, Some(crate::DisplayBackend::DirectKernel(d)) if d.virtio_gpu.is_some())
        {
            anyhow::bail!("cannot snapshot virtio-gpu until its device state can be restored");
        }
        ensure!(
            parent_id == self.config.disk_parent,
            "snapshot parent differs from disk ancestry"
        );
        let vcpus = self
            .vcpu_states
            .lock()
            .iter()
            .cloned()
            .collect::<Option<Vec<_>>>()
            .context("incomplete vCPU state")?;
        validate_cpus(&vcpus, self.config.vm.cpus as usize)?;
        store.write_new(snapshot_id, || {
            self.write_snapshot(store, snapshot_id, parent_id, mode, vcpus)
        })
    }

    fn write_snapshot(
        &self,
        store: &SnapshotStore,
        snapshot_id: &str,
        parent_id: Option<String>,
        mode: SnapshotCommitMode,
        vcpus: Vec<VcpuState>,
    ) -> Result<SnapshotManifest> {
        let saved_host_cntpct = host_cntpct();
        let dir = store.snapshot_dir(snapshot_id);

        let machine = self
            .board
            .save_paused()
            .inspect_err(|_| self.control.request_shutdown())?;
        use nai_devices::GuestMemory;
        use std::io::Write;
        let mut regions = std::fs::File::create(dir.join("regions.bin"))?;
        for &(base, size, _) in M::REGIONS {
            let mut bytes = vec![0; size as usize];
            self.memory.read_bytes(base, &mut bytes)?;
            regions.write_all(&bytes)?;
        }
        // 1. Export RAM (sparse base `ram.base`+`ram.ranges` if root snapshot, incremental `!EXTERNAL` delta if forked!)
        let is_delta = self.config.restore;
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
            std::fs::copy(aux_src, dir.join("aux.img"))?;
            Some("aux.img".to_owned())
        } else {
            None
        };

        let runtime_root_lowers = self.root_disk.lower_layers();
        let base_lower_layers = if runtime_root_lowers.is_empty() {
            self.config.vm.storage.root.overlaybd_lower_layers.clone()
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
        let gic_state = self.vm.save_gic_state()?;
        ensure!(!gic_state.is_empty(), "empty GIC state");
        let hvc_observed = self.reclaim.hvc_observed();
        let balloon_snap = self
            .balloon_backend
            .as_ref()
            .zip(self.balloon_dev.as_ref())
            .map(|(b, d)| b.save_snapshot(d.dev_index, hvc_observed));
        let devices = DeviceStates {
            pci_slots: self.pci_slots.clone(),
            audio: self.snd_backend.as_ref().map(|snd| snd.save_state()),
            pl011: Some(self.uart.save_state()),
            machine,
            virtio_queues: self.pci_devices.iter().map(|d| d.save_state()).collect(),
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
            nat_next_ephemeral_port: self
                .net_backend
                .as_ref()
                .and_then(|net| net.channel().next_ephemeral_port()),
        };
        vmstate.write_to_file(&dir.join("vmstate.bin"))?;

        // 4. Publish `manifest.json` + atomic `state.json`
        let layer_depth = if let Some(ref pid) = parent_id {
            let depth = store.load_manifest(pid)?.layer_depth + 1;
            ensure!(
                (depth as usize) < nai_protocol::MAX_SNAPSHOT_LAYERS,
                "snapshot depth exceeded"
            );
            depth
        } else {
            0
        };
        let mut machine = self.config.vm.machine.clone();
        if let nai_protocol::MachineConfig::VmappleV1 { assets, .. } = &mut machine {
            // The private aux copy belongs to this instance. Children use aux_file.
            assets.aux_disk = None;
        }
        let manifest = SnapshotManifest {
            machine,
            image: self.config.image.clone(),
            balloon: self.balloon_dev.is_some(),
            warm_version: self.config.labels.get("nai.warm.version").cloned(),
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: self.config.vm.network_interfaces.clone(),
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
            devices: self.config.vm.devices.clone(),
            cpus: self.config.vm.cpus,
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
            kernel_digest: self.config.vm.kernel_digest.clone(),
            tools_digest: self.config.runtime.tools_digest.clone(),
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
            machine_type: self.config.vm.machine.machine_type(),
        };
        store.publish_snapshot(&manifest, mode)?;
        Ok(manifest)
    }

    /// Restore device state from an already-loaded `VmStateBlob`
    /// (GICv3 state is restored inside `run_live` after all vCPUs are created;
    /// GPU state is restored during `VmMachine::build` when constructing `ParavirtualizedGraphics`).
    pub fn restore_devices_from_blob(&self, blob: &VmStateBlob) -> Result<()> {
        let saved = &blob.devices;
        ensure!(
            self.pci_slots == saved.pci_slots,
            "snapshot PCI topology mismatch: expected {:?}, got {:?}",
            saved.pci_slots,
            self.pci_slots
        );
        ensure!(
            self.pci_devices
                .iter()
                .map(|d| d.dev_index)
                .eq(saved.virtio_queues.iter().map(|q| q.dev_index)),
            "snapshot VirtIO queue slots do not match PCI topology"
        );
        ensure!(
            self.virtio_fs
                .iter()
                .map(|f| &f.tag)
                .eq(saved.virtio_fs.iter().map(|f| &f.tag)),
            "snapshot virtio-fs tags do not match PCI topology"
        );
        ensure!(
            self.xhci.as_ref().map(|d| d.dev_index) == saved.xhci.as_ref().map(|d| d.dev_index),
            "snapshot xHCI slot does not match PCI topology"
        );
        ensure!(
            self.balloon_dev.as_ref().map(|d| d.dev_index)
                == saved.balloon.as_ref().map(|d| d.dev_index),
            "snapshot balloon slot does not match PCI topology"
        );
        ensure!(
            self.snd_backend.is_some() == saved.audio.is_some(),
            "snapshot audio state does not match PCI topology"
        );
        if let Some(fb) = blob.guest_free_bitmap {
            self.memory.set_guest_free_bitmap(fb);
        }
        if let Some(port) = blob.nat_next_ephemeral_port {
            if let Some(net) = &self.net_backend {
                // Advance past any TIME_WAIT/in-flight guest TCP 4-tuples captured at snapshot time
                // so the very first post-fork `nai exec` never collides on a stale ephemeral port.
                const EPHEMERAL_BASE: u16 = 49152;
                const EPHEMERAL_SPAN: u16 = 65535 - EPHEMERAL_BASE;
                let offset = port.saturating_sub(EPHEMERAL_BASE).wrapping_add(64) % EPHEMERAL_SPAN;
                net.channel().set_next_ephemeral_port(EPHEMERAL_BASE + offset);
            }
        }
        if let Some(ref pl011) = blob.devices.pl011 {
            self.uart.restore_state(pl011);
        }
        for (dev, snap) in self.pci_devices.iter().zip(&saved.virtio_queues) {
            dev.restore_state(snap);
        }
        if let (Some(snd), Some(state)) = (&self.snd_backend, &saved.audio) {
            snd.restore_state(state);
        }
        for (fs, snap) in self.virtio_fs.iter().zip(&saved.virtio_fs) {
            fs.backend.restore_snapshot(snap);
        }
        if let (Some(ref xhci_dev), Some(ref xhci_snap)) = (&self.xhci, &blob.devices.xhci) {
            xhci_dev.restore_state(xhci_snap);
        }
        if let (Some(ref balloon), Some(ref balloon_snap)) =
            (&self.balloon_backend, &blob.devices.balloon)
        {
            balloon.restore_snapshot(balloon_snap);
        }
        Ok(())
    }

    /// Restore device state from `vmstate.bin` and return the saved `VmStateBlob`
    /// (GICv3 state is restored inside `run_live` after all vCPUs are created).
    pub fn restore_vmstate(&self, vmstate_path: &Path) -> Result<VmStateBlob> {
        let blob = VmStateBlob::read_from_file(vmstate_path)?;
        self.restore_devices_from_blob(&blob)?;
        Ok(blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_missing_duplicate_and_out_of_range_cpu_states() {
        let mut cpu = VcpuState {
            index: 0,
            gprs: [0; 31],
            pc: 0,
            cpsr: 0,
            fpcr: 0,
            fpsr: 0,
            simd_q: vec![[0; 16]; 32],
            sys_regs: vec![],
            gic_icc_regs: vec![],
            vtimer_offset: 0,
            vtimer_masked: false,
            powered_on: true,
        };
        assert!(validate_cpus(&[], 1).is_err());
        assert!(validate_cpus(&[cpu.clone(), cpu.clone()], 2).is_err());
        let first = cpu.clone();
        cpu.index = 2;
        assert!(validate_cpus(&[first.clone(), cpu.clone()], 2).is_err());
        cpu.index = 1;
        validate_cpus(&[first, cpu], 2).unwrap();
    }
}
