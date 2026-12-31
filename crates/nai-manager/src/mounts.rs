use anyhow::{bail, Context, Result};
use nai_net::dial_guest_tcp;
use nai_protocol::{
    AgentMountDirective, BindMountSpec, DiskMountMode, DiskMountSpec, MountSlotKind, MountSpec,
    SnapshotMountSlot,
};
use nai_storage::create_empty_obd_disk;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const NAI_AGENT_GUEST_PORT: u16 = 9900;

/// Collect guest mount paths and specs for non-snapshotted (`snapshot == false`) block disks.
/// With `snapshot == false`, each fork resumes a warm VM with a clean workspace from the base
/// image while the parent retains its own COW writes (`snapshot == true` carries parent writes
/// into the child snapshot instead). Unmounting `snapshot == false` external volumes non-forcibly
/// before pausing vCPUs prevents APFS checkpoint XID drift between frozen guest RAM and the clean
/// base disk attached on `naiv fork`.
pub(crate) fn external_disks_to_unmount_for_snapshot(
    mounts: &[MountSpec],
) -> (Vec<PathBuf>, Vec<MountSpec>) {
    let mut unmount_paths = Vec::new();
    let mut remount_specs = Vec::new();
    for m in mounts {
        if let MountSpec::Disk(d) = m {
            if !d.snapshot {
                if let Some(ref gp) = d.guest_path {
                    unmount_paths.push(gp.clone());
                    // Restoring an existing volume must never seed it with image files again.
                    let mut remount = d.clone();
                    remount.copy_up = false;
                    remount_specs.push(MountSpec::Disk(remount));
                }
            }
        }
    }
    (unmount_paths, remount_specs)
}

/// Inspect an `apply_mounts` response from `nai-agent` after a pre-snapshot non-forced unmount.
/// Returns `(actually_removed_specs, overall_result)`:
/// - `actually_removed_specs` contains ONLY mounts that were genuinely unmounted (`kind == "unmount"`
///   and `ok == true`), so rollback / post-snapshot restoration never touches mounts that were
///   already unmounted or failed to unmount.
/// - `overall_result` is `Err` whenever `resp["ok"] != Some(true)` or any per-disk unmount item
///   failed, so snapshot creation aborts instead of persisting inconsistent APFS state.
pub(crate) fn parse_pre_snapshot_unmount_response(
    resp: &Value,
    candidate_specs: &[MountSpec],
) -> (Vec<MountSpec>, Result<()>) {
    let top_ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let top_err = resp
        .get("error")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut removed_targets = std::collections::HashSet::<String>::new();
    let mut failed_details = Vec::<String>::new();
    if let Some(items) = resp.get("mounts").and_then(|v| v.as_array()) {
        for item in items {
            let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            if kind != "unmount" {
                continue;
            }
            let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let ok = item.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if ok && !target.is_empty() {
                removed_targets.insert(target.to_string());
            } else {
                let detail = item
                    .get("detail")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unmount failed");
                failed_details.push(format!("{target}: {detail}"));
            }
        }
    }

    let actually_removed: Vec<MountSpec> = candidate_specs
        .iter()
        .filter(|spec| match spec {
            MountSpec::Disk(d) => d
                .guest_path
                .as_ref()
                .is_some_and(|gp| removed_targets.contains(&gp.display().to_string())),
            MountSpec::Bind(_) => false,
        })
        .cloned()
        .collect();

    if !top_ok || !failed_details.is_empty() {
        let reason = if !failed_details.is_empty() {
            failed_details.join("; ")
        } else if let Some(err) = top_err {
            err.to_string()
        } else {
            "nai-agent reported ok=false during pre-snapshot unmount".to_string()
        };
        return (
            actually_removed,
            Err(anyhow::anyhow!(
                "pre-snapshot unmount of external disk(s) failed: {reason}"
            )),
        );
    }

    (actually_removed, Ok(()))
}

/// Strictly validate an `apply_mounts` remount response (`push_agent_request` returns `Ok` even
/// when the guest agent answers `{"ok": false}`).
pub(crate) fn verify_agent_mounts_response(resp: &Value, context_label: &str) -> Result<()> {
    let top_ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut failed = Vec::<String>::new();
    if let Some(items) = resp.get("mounts").and_then(|v| v.as_array()) {
        for item in items {
            if item.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("?");
                let detail = item
                    .get("detail")
                    .and_then(|v| v.as_str())
                    .unwrap_or("failed");
                failed.push(format!("{target}: {detail}"));
            }
        }
    }
    if !top_ok || !failed.is_empty() {
        let msg = if !failed.is_empty() {
            failed.join("; ")
        } else {
            resp.get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("agent returned ok=false")
                .to_string()
        };
        bail!("{context_label}: {msg}");
    }
    Ok(())
}

/// Strictly validate an `apply_mounts` or `apply_resume` response, requiring positive
/// acknowledgement (`ok == true`) for every requested mount and verifying that rebound
/// mountpoints (present in both `expected_unmounts` and `expected_mounts`) were freshly
/// mounted rather than accepted as stale `"already mounted"` entries.
pub(crate) fn verify_agent_reconcile_response(
    resp: &Value,
    expected_mounts: &[AgentMountDirective],
    expected_unmounts: &[PathBuf],
    context_label: &str,
) -> Result<()> {
    verify_agent_mounts_response(resp, context_label)?;
    if expected_mounts.is_empty() && expected_unmounts.is_empty() {
        return Ok(());
    }
    let items = resp
        .get("mounts")
        .and_then(|v| v.as_array())
        .with_context(|| {
            format!("{context_label}: agent response missing `mounts` acknowledgement array")
        })?;

    for item in items {
        if item.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("?");
            let detail = item
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or("missing positive acknowledgement");
            bail!("{context_label}: {target}: {detail}");
        }
    }

    let rebound_targets: std::collections::HashSet<String> = expected_unmounts
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    for directive in expected_mounts {
        let (expected_target, expected_kind) = match &directive.kind {
            nai_protocol::AgentMountKind::VirtioFs { tag, .. } => (
                directive
                    .guest_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("/Volumes/{tag}")),
                format!("virtio-fs:{tag}"),
            ),
            nai_protocol::AgentMountKind::VirtioBlk { serial, .. } => (
                directive
                    .guest_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("serial:{serial}")),
                format!("virtio-blk:{serial}"),
            ),
        };
        let matched = items.iter().find(|item| {
            item.get("kind").and_then(|v| v.as_str()) == Some(expected_kind.as_str())
                && item.get("target").and_then(|v| v.as_str()) == Some(expected_target.as_str())
                && item.get("ok").and_then(|v| v.as_bool()) == Some(true)
        });
        let Some(item) = matched else {
            bail!(
                "{context_label}: missing positive acknowledgement for {expected_kind} -> {expected_target}"
            );
        };
        if rebound_targets.contains(&expected_target) {
            let detail = item.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            if detail.starts_with("already mounted") {
                bail!(
                    "{context_label}: rebound mount {expected_kind} -> {expected_target} was not freshly mounted (agent reported '{detail}')"
                );
            }
        }
    }

    Ok(())
}

fn paths_equal_canonical(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(crate) fn build_agent_directives(mounts: &[MountSpec]) -> Vec<AgentMountDirective> {
    nai_protocol::mounts_to_agent_directives(mounts)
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
///   mountpoints that changed guest path, host path, access mode, ownership, or FUSE options
///   on a rebound slot (including same-guest-path rebinds).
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
                if slot.tag_or_id == nai_protocol::NAI_TOOLS_VIRTIOFS_TAG {
                    continue;
                }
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
                        let guest_path_changed = old_gp != &b.guest_path;
                        let host_path_changed = slot
                            .host_path
                            .as_ref()
                            .is_none_or(|old_hp| !paths_equal_canonical(old_hp, &b.host_path));
                        let mode_changed = slot.read_only != b.read_only;
                        let owner_changed = slot.uid != b.uid || slot.gid != b.gid;
                        let old_cache = slot.cache.unwrap_or(if slot.read_only {
                            nai_protocol::FsCacheMode::Always
                        } else {
                            nai_protocol::FsCacheMode::Auto
                        });
                        let fs_opts_changed =
                            old_cache != b.effective_cache_mode() || slot.xattr != b.xattr;
                        if guest_path_changed
                            || host_path_changed
                            || mode_changed
                            || owner_changed
                            || fs_opts_changed
                        {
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
                        let guest_path_changed = d.guest_path.as_ref() != Some(old_gp);
                        let host_path_changed = slot
                            .host_path
                            .as_ref()
                            .is_none_or(|old_hp| !paths_equal_canonical(old_hp, &d.source_path));
                        let mode_changed = slot.read_only != (d.mode == DiskMountMode::ReadOnly);
                        let owner_changed =
                            slot.uid != d.uid || slot.gid != d.gid || slot.no_owners != d.no_owners;
                        if guest_path_changed || host_path_changed || mode_changed || owner_changed
                        {
                            unmount_paths.push(old_gp.clone());
                        }
                    }
                    d.id = slot.tag_or_id.clone();
                    slot_disks[idx] = Some(d);
                }
            }
        }
    }

    // Pass 2: assign remaining requested Bind mounts into free reserved VirtioFs slots.
    // Prefer truly unbound reserved slots first; only reuse a previously-bound reserved slot
    // (unmounting its prior guest_path) if no unbound reserved slots remain.
    for req_opt in &mut req_binds {
        let Some(mut b) = req_opt.take() else {
            continue;
        };
        let free_reserved = parent_slots
            .iter()
            .enumerate()
            .position(|(idx, slot)| {
                slot.kind == MountSlotKind::VirtioFs
                    && slot.reserved
                    && slot.guest_path.is_none()
                    && slot.host_path.is_none()
                    && slot_binds[idx].is_none()
            })
            .or_else(|| {
                parent_slots.iter().enumerate().position(|(idx, slot)| {
                    slot.kind == MountSlotKind::VirtioFs
                        && slot.reserved
                        && slot_binds[idx].is_none()
                })
            });
        if let Some(idx) = free_reserved {
            if let Some(ref old_gp) = parent_slots[idx].guest_path {
                unmount_paths.push(old_gp.clone());
            }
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
                if slot.tag_or_id == nai_protocol::NAI_TOOLS_VIRTIOFS_TAG {
                    continue;
                }
                if let Some(b) = slot_binds[idx].take() {
                    effective.push(MountSpec::Bind(b));
                } else if slot.reserved {
                    // Previously bound reserved slot is now unbound on this fork: schedule an
                    // unmount so the guest does not retain a dead `-ENODEV` mountpoint.
                    if let Some(ref old_gp) = slot.guest_path {
                        unmount_paths.push(old_gp.clone());
                    }
                } else if let (Some(hp), Some(gp)) = (&slot.host_path, &slot.guest_path) {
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
                        uid: slot.uid,
                        gid: slot.gid,
                        no_owners: slot.no_owners,
                    }));
                }
            }
        }
    }

    Ok((effective, unmount_paths))
}

pub(crate) fn create_host_data_disk(path: &Path, size_bytes: u64, format: &str) -> Result<()> {
    if size_bytes == 0 || !size_bytes.is_multiple_of(512) {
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

    fn make_fs_slot(
        dev: u8,
        tag: &str,
        host: Option<&str>,
        guest: Option<&str>,
        reserved: bool,
    ) -> SnapshotMountSlot {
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
            no_owners: false,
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

    #[test]
    fn external_disks_to_unmount_excludes_snapshotted_disks_and_binds() {
        let mounts = vec![
            MountSpec::Bind(BindMountSpec {
                tag: "shared".into(),
                volume_name: None,
                host_path: PathBuf::from("/tmp/shared"),
                guest_path: PathBuf::from("/mnt/shared"),
                read_only: false,
                uid: None,
                gid: None,
                cache: None,
                xattr: FsXattrMode::On,
                copy_up: false,
            }),
            MountSpec::Disk(DiskMountSpec {
                id: "ws-ext".into(),
                volume_name: Some("ws-ext".into()),
                source_path: PathBuf::from("/tmp/ws-ext.obd"),
                guest_path: Some(PathBuf::from("/private/var/workspace")),
                backend: Some(nai_protocol::DiskBackendKind::OverlayBd),
                mode: DiskMountMode::Cow,
                snapshot: false,
                fs_type: Some("apfs".into()),
                overlaybd_lower_layers: Vec::new(),
                copy_up: true,
                uid: Some(501),
                gid: Some(20),
                no_owners: true,
            }),
            MountSpec::Disk(DiskMountSpec {
                id: "ws-snap".into(),
                volume_name: Some("ws-snap".into()),
                source_path: PathBuf::from("/tmp/ws-snap.obd"),
                guest_path: Some(PathBuf::from("/private/var/snap-data")),
                backend: Some(nai_protocol::DiskBackendKind::OverlayBd),
                mode: DiskMountMode::Cow,
                snapshot: true,
                fs_type: Some("apfs".into()),
                overlaybd_lower_layers: Vec::new(),
                copy_up: false,
                uid: None,
                gid: None,
                no_owners: false,
            }),
        ];
        let (unmount_paths, remount_specs) = external_disks_to_unmount_for_snapshot(&mounts);
        assert_eq!(unmount_paths, vec![PathBuf::from("/private/var/workspace")]);
        assert_eq!(remount_specs.len(), 1);
        assert!(build_agent_directives(&mounts)[1].copy_up);
        assert!(!build_agent_directives(&remount_specs)[0].copy_up);
    }

    #[test]
    fn pre_snapshot_unmount_tracks_only_removed_mounts_and_fails_on_partial_busy() {
        let disk_a = MountSpec::Disk(DiskMountSpec {
            id: "ws-a".into(),
            volume_name: Some("ws-a".into()),
            source_path: PathBuf::from("/tmp/a.obd"),
            guest_path: Some(PathBuf::from("/private/var/ws-a")),
            backend: Some(nai_protocol::DiskBackendKind::OverlayBd),
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: Some("apfs".into()),
            overlaybd_lower_layers: Vec::new(),
            copy_up: false,
            uid: Some(501),
            gid: Some(20),
            no_owners: true,
        });
        let disk_b = MountSpec::Disk(DiskMountSpec {
            id: "ws-b".into(),
            volume_name: Some("ws-b".into()),
            source_path: PathBuf::from("/tmp/b.obd"),
            guest_path: Some(PathBuf::from("/private/var/ws-b")),
            backend: Some(nai_protocol::DiskBackendKind::OverlayBd),
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: Some("apfs".into()),
            overlaybd_lower_layers: Vec::new(),
            copy_up: false,
            uid: Some(501),
            gid: Some(20),
            no_owners: true,
        });
        let candidates = vec![disk_a, disk_b];

        // Partial failure: ws-a unmounted cleanly, ws-b is busy -> must abort AND only restore ws-a.
        let partial_resp = serde_json::json!({
            "ok": false,
            "error": "unmount /private/var/ws-b: non-forced umount failed (volume may be busy): Resource busy",
            "mounts": [
                {"target": "/private/var/ws-a", "kind": "unmount", "ok": true, "detail": "unmounted"},
                {"target": "/private/var/ws-b", "kind": "unmount", "ok": false, "detail": "non-forced umount failed: Resource busy"}
            ]
        });
        let (removed, res) = parse_pre_snapshot_unmount_response(&partial_resp, &candidates);
        assert!(res.is_err());
        assert_eq!(removed.len(), 1);
        match &removed[0] {
            MountSpec::Disk(d) => assert_eq!(d.id, "ws-a"),
            _ => panic!("expected disk"),
        }

        // Already-unmounted volumes emit no unmount items -> ok and empty restore list.
        let already_unmounted = serde_json::json!({"ok": true, "mounts": []});
        let (removed2, res2) = parse_pre_snapshot_unmount_response(&already_unmounted, &candidates);
        assert!(res2.is_ok());
        assert!(removed2.is_empty());

        // Remount verification must reject ok=false instead of silently succeeding.
        let bad_remount = serde_json::json!({
            "ok": false,
            "error": "mount_apfs failed",
            "mounts": [{"target": "/private/var/ws-a", "kind": "virtio-blk:ws-a", "ok": false, "detail": "mount failed"}]
        });
        assert!(verify_agent_mounts_response(&bad_remount, "remount").is_err());
        let good_remount = serde_json::json!({
            "ok": true,
            "mounts": [{"target": "/private/var/ws-a", "kind": "virtio-blk:ws-a", "ok": true, "detail": "mounted"}]
        });
        assert!(verify_agent_mounts_response(&good_remount, "remount").is_ok());
    }

    #[test]
    fn reconcile_fork_mounts_schedules_unmount_on_same_guest_path_host_or_mode_change() {
        let mut work_slot = make_fs_slot(
            6,
            "work",
            Some("/tmp/base/a"),
            Some("/private/tmp/work"),
            false,
        );
        work_slot.read_only = false;
        work_slot.cache = Some(nai_protocol::FsCacheMode::Auto);
        work_slot.xattr = FsXattrMode::On;

        let tools_slot = make_fs_slot(
            5,
            nai_protocol::NAI_TOOLS_VIRTIOFS_TAG,
            Some("/var/lib/nai/tools/sha256"),
            Some(nai_protocol::NAI_TOOLS_GUEST_MOUNT_PATH),
            false,
        );
        let parent_slots = vec![tools_slot, work_slot];

        // 1. Same guest_path, different host_path (a -> b): MUST schedule unmount!
        let req_host_change = vec![MountSpec::Bind(BindMountSpec {
            tag: "work-new".into(),
            volume_name: None,
            host_path: PathBuf::from("/tmp/base/b"),
            guest_path: PathBuf::from("/private/tmp/work"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        })];
        let (eff, unmounts) = reconcile_fork_mounts(&parent_slots, &req_host_change).unwrap();
        assert_eq!(unmounts, vec![PathBuf::from("/private/tmp/work")]);
        assert_eq!(eff.len(), 1); // immutable nai-tools stays untouched/excluded
        match &eff[0] {
            MountSpec::Bind(b) => {
                assert_eq!(b.tag, "work");
                assert_eq!(b.host_path, PathBuf::from("/tmp/base/b"));
            }
            _ => panic!("expected bind"),
        }

        // 2. Same guest_path, same host_path, access mode flips RW -> RO: MUST schedule unmount!
        let req_mode_change = vec![MountSpec::Bind(BindMountSpec {
            tag: "work".into(),
            volume_name: None,
            host_path: PathBuf::from("/tmp/base/a"),
            guest_path: PathBuf::from("/private/tmp/work"),
            read_only: true,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        })];
        let (_, unmounts_ro) = reconcile_fork_mounts(&parent_slots, &req_mode_change).unwrap();
        assert_eq!(unmounts_ro, vec![PathBuf::from("/private/tmp/work")]);

        // 3. Same guest_path, same host_path, same mode, uid changes: MUST schedule unmount!
        let req_uid_change = vec![MountSpec::Bind(BindMountSpec {
            tag: "work".into(),
            volume_name: None,
            host_path: PathBuf::from("/tmp/base/a"),
            guest_path: PathBuf::from("/private/tmp/work"),
            read_only: false,
            uid: Some(501),
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        })];
        let (_, unmounts_uid) = reconcile_fork_mounts(&parent_slots, &req_uid_change).unwrap();
        assert_eq!(unmounts_uid, vec![PathBuf::from("/private/tmp/work")]);

        // 4. Completely unchanged binding: no unmount scheduled.
        let req_same = vec![MountSpec::Bind(BindMountSpec {
            tag: "work".into(),
            volume_name: None,
            host_path: PathBuf::from("/tmp/base/a"),
            guest_path: PathBuf::from("/private/tmp/work"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        })];
        let (_, unmounts_same) = reconcile_fork_mounts(&parent_slots, &req_same).unwrap();
        assert!(unmounts_same.is_empty());
    }

    #[test]
    fn verify_agent_reconcile_response_requires_positive_ack_and_fresh_rebind_mount() {
        let mount_spec = MountSpec::Bind(BindMountSpec {
            tag: "work".into(),
            volume_name: None,
            host_path: PathBuf::from("/tmp/base/b"),
            guest_path: PathBuf::from("/private/tmp/work"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        });
        let directives = build_agent_directives(&[mount_spec]);
        let rebound_unmounts = vec![PathBuf::from("/private/tmp/work")];

        // Negative acknowledgement rejected.
        let neg = serde_json::json!({
            "ok": false,
            "error": "unmount /private/tmp/work: Operation not permitted",
            "mounts": [
                {"target": "/private/tmp/work", "kind": "unmount", "ok": false, "detail": "Operation not permitted"}
            ]
        });
        assert!(
            verify_agent_reconcile_response(&neg, &directives, &rebound_unmounts, "fork").is_err()
        );

        // Missing `mounts` array rejected.
        let missing = serde_json::json!({"ok": true});
        assert!(
            verify_agent_reconcile_response(&missing, &directives, &rebound_unmounts, "fork")
                .is_err()
        );

        // Rebound path reporting `already mounted` MUST be rejected.
        let stale_reuse = serde_json::json!({
            "ok": true,
            "mounts": [
                {"target": "/private/tmp/work", "kind": "virtio-fs:work", "ok": true, "detail": "already mounted (work)"}
            ]
        });
        assert!(verify_agent_reconcile_response(
            &stale_reuse,
            &directives,
            &rebound_unmounts,
            "fork"
        )
        .is_err());

        // Unchanged inherited mount (`unmounts` empty) MAY report `already mounted`.
        assert!(verify_agent_reconcile_response(&stale_reuse, &directives, &[], "fork").is_ok());

        // Freshly remounted rebound path with positive ACK succeeds.
        let fresh = serde_json::json!({
            "ok": true,
            "mounts": [
                {"target": "/private/tmp/work", "kind": "unmount", "ok": true, "detail": "unmounted"},
                {"target": "/private/tmp/work", "kind": "virtio-fs:work", "ok": true, "detail": "mounted (work)"}
            ]
        });
        assert!(
            verify_agent_reconcile_response(&fresh, &directives, &rebound_unmounts, "fork").is_ok()
        );

        // Unmount-only reconciliation with an empty `mounts` array (already unmounted) succeeds.
        let unmount_only_ok = serde_json::json!({"ok": true, "mounts": []});
        assert!(
            verify_agent_reconcile_response(&unmount_only_ok, &[], &rebound_unmounts, "fork")
                .is_ok()
        );
    }

    #[test]
    fn reconcile_fork_mounts_handles_previously_bound_reserved_slots_in_gen2_forks() {
        // Warm-forked VM snapshot where `nai-slot-0` was bound to `/private/tmp/work` (`reserved: true`)
        // and `nai-slot-1` is still truly unbound (`reserved: true, host_path: None, guest_path: None`).
        let mut bound_reserved = make_fs_slot(
            6,
            "nai-slot-0",
            Some("/tmp/base/a"),
            Some("/private/tmp/work"),
            true,
        );
        bound_reserved.read_only = false;
        let free_reserved = make_fs_slot(7, "nai-slot-1", None, None, true);
        let parent_slots = vec![bound_reserved.clone(), free_reserved];

        // Case A: Requesting a different guest path MUST prefer truly unbound `nai-slot-1` AND
        // schedule unmount of dropped bound reserved slot `nai-slot-0` (`/private/tmp/work`).
        let req_other = vec![MountSpec::Bind(BindMountSpec {
            tag: "other".into(),
            volume_name: None,
            host_path: PathBuf::from("/tmp/base/b"),
            guest_path: PathBuf::from("/private/tmp/other"),
            read_only: false,
            uid: None,
            gid: None,
            cache: None,
            xattr: FsXattrMode::On,
            copy_up: false,
        })];
        let (eff_a, unmounts_a) = reconcile_fork_mounts(&parent_slots, &req_other).unwrap();
        assert_eq!(eff_a.len(), 1);
        match &eff_a[0] {
            MountSpec::Bind(b) => {
                assert_eq!(b.tag, "nai-slot-1");
                assert_eq!(b.guest_path, PathBuf::from("/private/tmp/other"));
            }
            _ => panic!("expected bind"),
        }
        assert_eq!(unmounts_a, vec![PathBuf::from("/private/tmp/work")]);

        // Case B: When NO truly unbound reserved slot remains, reusing `nai-slot-0` MUST still
        // schedule unmount of its prior guest_path (`/private/tmp/work`).
        let single_slot = vec![bound_reserved.clone()];
        let (eff_b, unmounts_b) = reconcile_fork_mounts(&single_slot, &req_other).unwrap();
        assert_eq!(eff_b.len(), 1);
        match &eff_b[0] {
            MountSpec::Bind(b) => assert_eq!(b.tag, "nai-slot-0"),
            _ => panic!("expected bind"),
        }
        assert_eq!(unmounts_b, vec![PathBuf::from("/private/tmp/work")]);

        // Case C: Forking with NO `-v` drops the previously-bound reserved slot and schedules unmount.
        let (eff_c, unmounts_c) = reconcile_fork_mounts(&parent_slots, &[]).unwrap();
        assert!(eff_c.is_empty());
        assert_eq!(unmounts_c, vec![PathBuf::from("/private/tmp/work")]);
    }
}
