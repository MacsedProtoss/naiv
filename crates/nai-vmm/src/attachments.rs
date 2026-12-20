use anyhow::{bail, Context, Result};
use nai_machine::{MachineAttachments, MountSlotAttach};
use nai_protocol::{
    DiskMountMode, DiskMountSpec, FsCacheMode, FsXattrMode, MountSlotKind, MountSpec,
    SnapshotManifest, VmConfig, NAI_TOOLS_GUEST_MOUNT_PATH, NAI_TOOLS_VIRTIOFS_TAG,
};
use nai_snapshot::SnapshotStore;
use nai_storage::{open_data_disk_with_remote, DataDiskRemoteCtx};
use std::path::{Path, PathBuf};

pub(crate) fn build_machine_attachments(
    config: &VmConfig,
    run_dir: &Path,
    store: &SnapshotStore,
    parent_manifest: Option<&SnapshotManifest>,
    storaged_sock: Option<&Path>,
    remote_cache_dir: &Path,
) -> Result<MachineAttachments> {
    let mut slots = Vec::new();

    if let Some(pm) = parent_manifest.filter(|m| !m.mount_slots.is_empty()) {
        // Restore path: walk `parent_manifest.mount_slots` in EXACT slot order so every
        // restored PCIe device keeps its identical `dev_index`, BAR0 address, and MSI-X table.
        let ancestor_chain = config
            .snapshot_parent_id
            .as_deref()
            .and_then(|sid| store.resolve_ancestor_chain(sid).ok())
            .unwrap_or_default();

        for slot in &pm.mount_slots {
            match slot.kind {
                MountSlotKind::VirtioFs => {
                    if slot.tag_or_id == NAI_TOOLS_VIRTIOFS_TAG {
                        let host_path = config
                            .tools_dir
                            .clone()
                            .or_else(|| slot.host_path.clone());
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
                    let matched_bind = config.mounts.iter().find_map(|m| match m {
                        MountSpec::Bind(b) if b.tag == slot.tag_or_id => Some(b),
                        _ => None,
                    });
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
                    let matched_disk = config.mounts.iter().find_map(|m| match m {
                        MountSpec::Disk(d) if d.id == slot.tag_or_id => Some(d.clone()),
                        _ => None,
                    });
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
                    for anc in &ancestor_chain {
                        if let Some(art) = anc.data_disks.iter().find(|a| a.id == spec.id) {
                            let p = store
                                .snapshot_dir(&anc.snapshot_id)
                                .join(&art.disk_artifact.relative_path);
                            if p.exists() && !snap_layers.contains(&p) {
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
        nai_protocol::validate_mount_specs(
            config.profile,
            config.aux_disk.is_some(),
            &config.mounts,
            config.reserved_fs_slots,
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        let mut used_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Attach host-injected read-only `nai-tools` (`bin/nai-agent`, `lib/...`) at a fixed
        // leading PCIe slot so guest bootstrap can mount `/opt/nai` immediately at boot.
        if let Some(ref tools_dir) = config.tools_dir {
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
        for mount in &config.mounts {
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
        for _ in 0..config.reserved_fs_slots {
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
