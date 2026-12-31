use anyhow::{bail, Context, Result};
use nai_machine::{MachineAttachments, MountSlotAttach};
use nai_protocol::{
    DiskMountMode, DiskMountSpec, FsCacheMode, FsXattrMode, LaunchConfig, MountSlotKind, MountSpec,
    SnapshotManifest, NAI_TOOLS_GUEST_MOUNT_PATH, NAI_TOOLS_VIRTIOFS_TAG,
};
use nai_snapshot::SnapshotStore;
use nai_storage::{open_data_disk_with_remote, DataDiskRemoteCtx};
use std::path::{Path, PathBuf};

pub(crate) fn build_machine_attachments(
    config: &LaunchConfig,
    run_dir: &Path,
    store: &SnapshotStore,
    ancestor_chain: &[SnapshotManifest],
    storaged_sock: Option<&Path>,
    remote_cache_dir: &Path,
) -> Result<MachineAttachments> {
    let mut slots = Vec::new();

    if let Some(pm) = ancestor_chain.last().filter(|m| !m.mount_slots.is_empty()) {
        // Restore path: walk `parent_manifest.mount_slots` in EXACT slot order so every
        // restored PCIe device keeps its identical `dev_index`, BAR0 address, and MSI-X table.
        for slot in &pm.mount_slots {
            match slot.kind {
                MountSlotKind::VirtioFs => {
                    if slot.tag_or_id == NAI_TOOLS_VIRTIOFS_TAG {
                        // Prefer the snapshot's original immutable content-addressed tools dir
                        // whenever it still exists on disk so the running `/opt/nai/bin/nai-agent`
                        // binary keeps its exact FUSE backing across `naiv` upgrades (preserving
                        // demand-paged mmap and avoiding a stale-session fence on `/opt/nai`).
                        let host_path = resolve_restored_tools_host_path(
                            slot.host_path.as_deref(),
                            config.runtime.tools_dir.as_deref(),
                        );
                        slots.push(MountSlotAttach::VirtioFs {
                            tag: NAI_TOOLS_VIRTIOFS_TAG.to_string(),
                            guest_path: Some(PathBuf::from(NAI_TOOLS_GUEST_MOUNT_PATH)),
                            host_path,
                            read_only: true,
                            reserved: false,
                            uid: None,
                            gid: None,
                            cache: FsCacheMode::Always,
                            xattr: FsXattrMode::NoQuarantine,
                        });
                        continue;
                    }
                    let matched_bind = config
                        .vm
                        .storage
                        .shares
                        .iter()
                        .find(|b| b.tag == slot.tag_or_id);
                    if let Some(b) = matched_bind {
                        slots.push(MountSlotAttach::VirtioFs {
                            tag: slot.tag_or_id.clone(),
                            guest_path: Some(b.guest_path.clone()),
                            host_path: Some(b.host_path.clone()),
                            read_only: b.read_only,
                            reserved: slot.reserved,
                            uid: b.uid,
                            gid: b.gid,
                            cache: b.effective_cache_mode(),
                            xattr: b.xattr,
                        });
                    } else {
                        slots.push(MountSlotAttach::VirtioFs {
                            tag: slot.tag_or_id.clone(),
                            guest_path: None,
                            host_path: None,
                            read_only: true,
                            reserved: true,
                            uid: None,
                            gid: None,
                            cache: FsCacheMode::Auto,
                            xattr: FsXattrMode::NoQuarantine,
                        });
                    }
                }
                MountSlotKind::VirtioBlk => {
                    let matched_disk = config
                        .vm
                        .storage
                        .data
                        .iter()
                        .find(|d| d.id == slot.tag_or_id)
                        .cloned();
                    let spec = if let Some(d) = matched_disk {
                        d
                    } else if let Some(ref host_path) = slot.host_path {
                        DiskMountSpec {
                            id: slot.tag_or_id.clone(),
                            volume_name: None,
                            source_path: host_path.clone(),
                            guest_path: slot.guest_path.clone(),
                            backend: slot.backend,
                            mode: if slot.read_only {
                                DiskMountMode::ReadOnly
                            } else {
                                // Default to COW when inheriting a writable disk across fork
                                DiskMountMode::Cow
                            },
                            snapshot: slot.snapshot_disk,
                            fs_type: slot.fs_type.clone(),
                            overlaybd_lower_layers: Vec::new(),
                            copy_up: false,
                            uid: slot.uid,
                            gid: slot.gid,
                            no_owners: slot.no_owners,
                        }
                    } else {
                        bail!(
                            "snapshot mount slot dev={} ('{}') is a VirtioBlk with no matching disk spec",
                            slot.dev_index,
                            slot.tag_or_id
                        );
                    };

                    // Collect snapshotted layers for this disk across the ancestor chain
                    let mut snap_layers: Vec<PathBuf> = Vec::new();
                    for anc in ancestor_chain {
                        if let Some(art) = anc.data_disks.iter().find(|a| a.id == spec.id) {
                            let p = store
                                .snapshot_dir(&anc.snapshot_id)
                                .join(&art.disk_artifact.relative_path);
                            anyhow::ensure!(p.is_file(), "missing snapshot disk {}", p.display());
                            if !snap_layers.contains(&p) {
                                snap_layers.push(p);
                            }
                        }
                    }

                    let disk_run_dir = run_dir.join("data-disks").join(&spec.id);
                    let dev_key = format!("{}-disk-{}", config.vm_id, spec.id);
                    let backend = open_data_disk_with_remote(
                        &spec,
                        &disk_run_dir,
                        &snap_layers,
                        Some(DataDiskRemoteCtx {
                            storaged_sock,
                            cache_dir: remote_cache_dir,
                            device_key: Some(&dev_key),
                        }),
                    )
                    .with_context(|| format!("open restored data disk '{}'", spec.id))?;
                    slots.push(MountSlotAttach::DataDisk { spec, backend });
                }
            }
        }
    } else {
        // Fresh boot (or legacy snapshot with no mount_slots): validate and attach configured mounts
        let mounts = config.vm.storage.mounts();
        nai_protocol::validate_mount_specs(
            config.mount_budget(),
            &mounts,
            config.vm.reserved_fs_slots,
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        let mut used_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Attach host-injected read-only `nai-tools` (`bin/nai-agent`, `lib/...`) at a fixed
        // leading PCIe slot so guest bootstrap can mount `/opt/nai` immediately at boot.
        if let Some(ref tools_dir) = config.runtime.tools_dir {
            used_tags.insert(NAI_TOOLS_VIRTIOFS_TAG.to_string());
            slots.push(MountSlotAttach::VirtioFs {
                tag: NAI_TOOLS_VIRTIOFS_TAG.to_string(),
                guest_path: Some(PathBuf::from(NAI_TOOLS_GUEST_MOUNT_PATH)),
                host_path: Some(tools_dir.clone()),
                read_only: true,
                reserved: false,
                uid: None,
                gid: None,
                cache: FsCacheMode::Always,
                xattr: FsXattrMode::NoQuarantine,
            });
        }
        // Sort only on cold boot. Restore follows the exact slots frozen in the manifest.
        for mount in cold_mount_order(&mounts) {
            match mount {
                MountSpec::Disk(d) => {
                    let disk_run_dir = run_dir.join("data-disks").join(&d.id);
                    let dev_key = format!("{}-disk-{}", config.vm_id, d.id);
                    let backend = open_data_disk_with_remote(
                        d,
                        &disk_run_dir,
                        &[],
                        Some(DataDiskRemoteCtx {
                            storaged_sock,
                            cache_dir: remote_cache_dir,
                            device_key: Some(&dev_key),
                        }),
                    )
                    .with_context(|| format!("open data disk '{}'", d.id))?;
                    slots.push(MountSlotAttach::DataDisk {
                        spec: d.clone(),
                        backend,
                    });
                }
                MountSpec::Bind(b) => {
                    used_tags.insert(b.tag.clone());
                    slots.push(MountSlotAttach::VirtioFs {
                        tag: b.tag.clone(),
                        guest_path: Some(b.guest_path.clone()),
                        host_path: Some(b.host_path.clone()),
                        read_only: b.read_only,
                        reserved: false,
                        uid: b.uid,
                        gid: b.gid,
                        cache: b.effective_cache_mode(),
                        xattr: b.xattr,
                    });
                }
            }
        }

        // Pre-allocate `--mount-slots` unbound virtio-fs slots for future COW-fork rebinding
        let mut slot_num = 0usize;
        for _ in 0..config.vm.reserved_fs_slots {
            let tag = loop {
                let candidate = format!("nai-slot-{slot_num}");
                slot_num += 1;
                if used_tags.insert(candidate.clone()) {
                    break candidate;
                }
            };
            slots.push(MountSlotAttach::VirtioFs {
                tag,
                guest_path: None,
                host_path: None,
                read_only: true,
                reserved: true,
                uid: None,
                gid: None,
                cache: FsCacheMode::Auto,
                xattr: FsXattrMode::NoQuarantine,
            });
        }
    }

    Ok(MachineAttachments { slots })
}

fn resolve_restored_tools_host_path(
    slot_host_path: Option<&Path>,
    runtime_tools_dir: Option<&Path>,
) -> Option<PathBuf> {
    slot_host_path
        .filter(|p| p.is_dir())
        .map(Path::to_path_buf)
        .or_else(|| runtime_tools_dir.map(Path::to_path_buf))
}

fn cold_mount_order(mounts: &[MountSpec]) -> Vec<&MountSpec> {
    let mut slots: Vec<_> = mounts.iter().collect();
    slots.sort_by_key(|mount| match mount {
        MountSpec::Disk(d) => (0, d.id.as_str()),
        MountSpec::Bind(b) => (1, b.tag.as_str()),
    });
    slots
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_slots_are_independent_of_request_order() {
        let mounts: Vec<MountSpec> = serde_json::from_value(serde_json::json!([
            {"type":"bind", "tag":"z", "host_path":"/host", "guest_path":"/z"},
            {"type":"disk", "id":"data", "source_path":"/disk"},
            {"type":"bind", "tag":"a", "host_path":"/host", "guest_path":"/a"}
        ]))
        .unwrap();
        let mut reversed = mounts.clone();
        reversed.reverse();
        assert_eq!(cold_mount_order(&mounts), cold_mount_order(&reversed));
        assert_eq!(
            cold_mount_order(&mounts),
            [&mounts[1], &mounts[2], &mounts[0]]
        );
    }

    #[test]
    fn restored_tools_prefers_existing_snapshot_dir_over_upgraded_runtime_dir() {
        let base =
            std::env::temp_dir().join(format!("nai-vmm-tools-restore-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let old_tools = base.join("tools-old");
        let new_tools = base.join("tools-new");
        std::fs::create_dir_all(&old_tools).unwrap();
        std::fs::create_dir_all(&new_tools).unwrap();

        // Snapshot's immutable tools dir still exists on disk -> keep it to preserve mmap & avoid -ESTALE.
        assert_eq!(
            resolve_restored_tools_host_path(Some(&old_tools), Some(&new_tools)),
            Some(old_tools.clone())
        );

        // If snapshot's old tools dir was pruned/missing, fall back to current runtime tools dir.
        let missing = base.join("tools-pruned");
        assert_eq!(
            resolve_restored_tools_host_path(Some(&missing), Some(&new_tools)),
            Some(new_tools)
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
