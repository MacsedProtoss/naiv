//! Guest-side mount reconciliation for `virtio-fs` bind mounts and `virtio-blk` data disks.

mod disk;
mod virtiofs;

use anyhow::{bail, Context, Result};
use nai_protocol::{AgentMountDirective, AgentMountKind};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Serialize, Deserialize)]
pub struct MountResultItem {
    pub target: String,
    pub kind: String,
    pub ok: bool,
    pub detail: String,
}

pub fn reconcile_mounts(
    mounts: &[AgentMountDirective],
    unmount_paths: &[PathBuf],
) -> (bool, Vec<MountResultItem>, Option<String>) {
    let mut items = Vec::new();
    let mut errors = Vec::new();

    // 1. Unmount stale paths from parent snapshot first (reverse depth order so nested paths unmount cleanly).
    let mut to_unmount = unmount_paths.to_vec();
    to_unmount.sort_by(|a, b| b.as_os_str().len().cmp(&a.as_os_str().len()));
    for path in &to_unmount {
        if is_path_mounted(path) || virtiofs::is_app_wrapper(path) {
            match run_umount(path) {
                Ok(detail) => items.push(MountResultItem {
                    target: path.display().to_string(),
                    kind: "unmount".into(),
                    ok: true,
                    detail,
                }),
                Err(e) => {
                    let msg = format!("{e:#}");
                    errors.push(format!("unmount {}: {msg}", path.display()));
                    items.push(MountResultItem {
                        target: path.display().to_string(),
                        kind: "unmount".into(),
                        ok: false,
                        detail: msg,
                    });
                }
            }
        }
    }

    // 2. Apply desired mounts in order.
    for directive in mounts {
        match &directive.kind {
            AgentMountKind::VirtioFs { tag, uid, gid } => {
                let target = directive
                    .guest_path
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(format!("/Volumes/{tag}")));
                match virtiofs::mount_virtiofs(tag, &target, directive.read_only, *uid, *gid) {
                    Ok(detail) => items.push(MountResultItem {
                        target: target.display().to_string(),
                        kind: format!("virtio-fs:{tag}"),
                        ok: true,
                        detail,
                    }),
                    Err(e) => {
                        let msg = format!("{e:#}");
                        errors.push(format!("virtio-fs {tag} -> {}: {msg}", target.display()));
                        items.push(MountResultItem {
                            target: target.display().to_string(),
                            kind: format!("virtio-fs:{tag}"),
                            ok: false,
                            detail: msg,
                        });
                    }
                }
            }
            AgentMountKind::VirtioBlk { serial, fs_type } => {
                let target_label = directive
                    .guest_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("serial:{serial}"));
                match disk::mount_virtioblk(
                    serial,
                    directive.guest_path.as_deref(),
                    directive.read_only,
                    fs_type.as_deref(),
                ) {
                    Ok(detail) => items.push(MountResultItem {
                        target: target_label,
                        kind: format!("virtio-blk:{serial}"),
                        ok: true,
                        detail,
                    }),
                    Err(e) => {
                        let msg = format!("{e:#}");
                        errors.push(format!("virtio-blk {serial}: {msg}"));
                        items.push(MountResultItem {
                            target: target_label,
                            kind: format!("virtio-blk:{serial}"),
                            ok: false,
                            detail: msg,
                        });
                    }
                }
            }
        }
    }

    let ok = errors.is_empty();
    let err = if ok { None } else { Some(errors.join("; ")) };
    (ok, items, err)
}

pub(super) fn current_mount_table() -> String {
    Command::new("/sbin/mount")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

/// Parse `/sbin/mount` output lines of the form `<source> on <mountpoint> (<opts>)`.
pub(super) fn find_mount_source(mount_table: &str, guest_path: &Path) -> Option<String> {
    let needle = format!(" on {} (", guest_path.display());
    for line in mount_table.lines() {
        if let Some(idx) = line.find(&needle) {
            return Some(line[..idx].trim().to_string());
        }
    }
    None
}

pub(super) fn is_path_mounted(guest_path: &Path) -> bool {
    let table = current_mount_table();
    find_mount_source(&table, guest_path).is_some()
}

pub(super) fn run_umount(path: &Path) -> Result<String> {
    if let Some(backing) = virtiofs::unwrap_app_backing(path) {
        let _ = std::fs::remove_dir_all(path);
        return run_umount(&backing);
    }

    let out = Command::new("/sbin/umount")
        .arg(path)
        .output()
        .with_context(|| format!("invoke /sbin/umount {}", path.display()))?;
    if out.status.success() {
        return Ok("unmounted".into());
    }
    let forced = Command::new("/sbin/umount")
        .arg("-f")
        .arg(path)
        .output()
        .with_context(|| format!("invoke /sbin/umount -f {}", path.display()))?;
    if forced.status.success() {
        return Ok("force-unmounted".into());
    }
    bail!(
        "umount failed: {}",
        String::from_utf8_lossy(&forced.stderr).trim()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_mount_source_handles_spaces_in_app_paths() {
        let table = "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n\
                     virtio-fs on /Applications/Visual Studio Code.app (AppleVirtIOFS, nodev, nosuid, read-only)\n\
                     workspace on /workspace (virtiofs, local)\n";
        assert_eq!(
            find_mount_source(table, Path::new("/Applications/Visual Studio Code.app")).as_deref(),
            Some("virtio-fs")
        );
        assert_eq!(
            find_mount_source(table, Path::new("/workspace")).as_deref(),
            Some("workspace")
        );
        assert_eq!(find_mount_source(table, Path::new("/missing")), None);
    }
}
