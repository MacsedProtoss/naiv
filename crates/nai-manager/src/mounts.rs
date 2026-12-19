use anyhow::{bail, Context, Result};
use nai_net::dial_guest_tcp;
use nai_protocol::{
    AgentMountDirective, AgentMountKind, BindMountSpec, DiskMountMode, DiskMountSpec,
    MountSlotKind, MountSpec, SnapshotMountSlot,
};
use nai_storage::create_empty_obd_disk;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const NAI_AGENT_GUEST_PORT: u16 = 9900;

pub(crate) fn build_agent_directives(mounts: &[MountSpec]) -> Vec<AgentMountDirective> {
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
                copy_up: b.copy_up,
            },
            MountSpec::Disk(d) => AgentMountDirective {
                kind: AgentMountKind::VirtioBlk {
                    serial: d.id.clone(),
                    fs_type: d.fs_type.clone(),
                },
                guest_path: d.guest_path.clone(),
                read_only: d.mode == DiskMountMode::ReadOnly,
                copy_up: d.copy_up,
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
pub(crate) fn reconcile_fork_mounts(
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
                            volume_name: None,
                            host_path: hp.clone(),
                            guest_path: gp.clone(),
                            read_only: slot.read_only,
                            uid: slot.uid,
                            gid: slot.gid,
                            cache: slot.cache,
                            xattr: slot.xattr,
                            copy_up: false,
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
                        volume_name: None,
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
                        copy_up: false,
                    }));
                }
            }
        }
    }

    Ok((effective, unmount_paths))
}

pub(crate) fn create_host_data_disk(path: &Path, size_bytes: u64, format: &str) -> Result<()> {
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

pub(crate) async fn push_agent_request(dial_sock: &Path, payload: Value) -> Result<Value> {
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

pub(crate) async fn push_agent_with_retry(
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
            volume_name: None,
            host_path: PathBuf::from("/tmp/repo-branch-a"),
            guest_path: PathBuf::from("/workspace"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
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
            volume_name: None,
            host_path: PathBuf::from("/tmp/work"),
            guest_path: PathBuf::from("/work"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        })];
        let err = reconcile_fork_mounts(&parent_slots, &requested).unwrap_err();
        assert!(err.to_string().contains("--mount-slots"));
    }
}
