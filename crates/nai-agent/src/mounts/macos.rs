use super::{disk, virtiofs, MountResultItem};
use anyhow::{bail, Context, Result};
use nai_protocol::{AgentMountDirective, AgentMountKind};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn reconcile_mounts(
    mounts: &[AgentMountDirective],
    unmount_paths: &[PathBuf],
    force_unmount: bool,
) -> (bool, Vec<MountResultItem>, Option<String>) {
    let mut items = Vec::new();
    let mut errors = Vec::new();
    let unmount_set: HashSet<String> = unmount_paths
        .iter()
        .map(|p| normalize_guest_mount_key(p))
        .collect();
    let mut failed_unmounts: HashSet<String> = HashSet::new();

    // 1. Unmount stale paths from parent snapshot first (reverse depth order so nested paths unmount cleanly).
    let mut to_unmount = unmount_paths.to_vec();
    to_unmount.sort_by_key(|path| std::cmp::Reverse(path.as_os_str().len()));
    // Check the whole snapshot batch before detaching any disk.
    let snapshot_table = if !force_unmount && !to_unmount.is_empty() {
        match snapshot_mount_table("/sbin/mount") {
            Ok(table) => Some(table),
            Err(e) => return (false, items, Some(format!("{e:#}"))),
        }
    } else {
        None
    };
    for path in &to_unmount {
        let mounted = match &snapshot_table {
            Some(table) => find_mount_source(table, path).is_some(),
            None => is_path_mounted(path),
        };
        if mounted || virtiofs::is_app_wrapper(path) {
            match run_umount_with_mode(path, force_unmount) {
                Ok(detail) => items.push(MountResultItem {
                    target: path.display().to_string(),
                    kind: "unmount".into(),
                    ok: true,
                    detail,
                }),
                Err(e) => {
                    let msg = format!("{e:#}");
                    failed_unmounts.insert(normalize_guest_mount_key(path));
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
                let target_key = normalize_guest_mount_key(&target);
                if failed_unmounts.contains(&target_key) {
                    let msg =
                        "skipped mount: previous unmount of stale binding at this path failed"
                            .to_string();
                    errors.push(format!("virtio-fs {tag} -> {}: {msg}", target.display()));
                    items.push(MountResultItem {
                        target: target.display().to_string(),
                        kind: format!("virtio-fs:{tag}"),
                        ok: false,
                        detail: msg,
                    });
                    continue;
                }
                let force_remount = unmount_set.contains(&target_key);
                match virtiofs::mount_virtiofs(
                    tag,
                    &target,
                    directive.read_only,
                    *uid,
                    *gid,
                    directive.copy_up,
                    force_remount,
                ) {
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
            AgentMountKind::VirtioBlk {
                serial,
                fs_type,
                uid,
                gid,
                no_owners,
            } => {
                let target_label = directive
                    .guest_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("serial:{serial}"));
                let target_key = directive
                    .guest_path
                    .as_deref()
                    .map(normalize_guest_mount_key);
                if target_key
                    .as_ref()
                    .is_some_and(|k| failed_unmounts.contains(k))
                {
                    let msg =
                        "skipped mount: previous unmount of stale binding at this path failed"
                            .to_string();
                    errors.push(format!("virtio-blk {serial}: {msg}"));
                    items.push(MountResultItem {
                        target: target_label,
                        kind: format!("virtio-blk:{serial}"),
                        ok: false,
                        detail: msg,
                    });
                    continue;
                }
                let force_remount = target_key.as_ref().is_some_and(|k| unmount_set.contains(k));
                match disk::mount_virtioblk(
                    serial,
                    directive.guest_path.as_deref(),
                    directive.read_only,
                    fs_type.as_deref(),
                    directive.copy_up,
                    force_remount,
                    disk::DiskOwnerOptions {
                        uid: *uid,
                        gid: *gid,
                        no_owners: *no_owners,
                    },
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

fn snapshot_mount_table(program: &str) -> Result<String> {
    let output = Command::new(program).output().context("read mount table")?;
    if !output.status.success() {
        bail!(
            "read mount table failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let table = String::from_utf8(output.stdout).context("decode mount table")?;
    if table.trim().is_empty() {
        bail!("empty mount table");
    }
    Ok(table)
}

pub(super) fn current_mount_table() -> String {
    Command::new("/sbin/mount")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

/// Normalize a macOS guest mount path for lexical comparison (strip trailing slashes except `/`
/// and expand macOS root symlinks `/tmp`, `/var`, `/etc` -> `/private/{tmp,var,etc}`).
fn normalize_guest_mount_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw.as_ref()
    };
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    for prefix in ["/tmp", "/var", "/etc"] {
        if trimmed == prefix {
            return format!("/private{prefix}");
        }
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if rest.starts_with('/') {
                return format!("/private{prefix}{rest}");
            }
        }
    }
    trimmed.to_string()
}

fn candidate_mount_paths(guest_path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    let raw = guest_path.to_string_lossy();
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw.as_ref()
    };
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    push_unique(trimmed.to_string());
    push_unique(normalize_guest_mount_key(guest_path));
    if let Ok(canon) = std::fs::canonicalize(guest_path) {
        let canon_s = canon.to_string_lossy();
        let canon_trimmed = if canon_s.len() > 1 {
            canon_s.trim_end_matches('/')
        } else {
            canon_s.as_ref()
        };
        push_unique(canon_trimmed.to_string());
    }
    out
}

/// Parse `/sbin/mount` output lines of the form `<source> on <mountpoint> (<opts>)`.
/// Matches the given `guest_path` as well as trailing-slash-stripped, macOS `/private/...`
/// symlink-expanded, and canonicalized forms so `/tmp/work` matches `/private/tmp/work`.
pub(super) fn find_mount_entry(mount_table: &str, guest_path: &Path) -> Option<(String, String)> {
    let needles: Vec<String> = candidate_mount_paths(guest_path)
        .into_iter()
        .map(|p| format!(" on {p} ("))
        .collect();
    for line in mount_table.lines() {
        for needle in &needles {
            if let Some(idx) = line.find(needle.as_str()) {
                let src = line[..idx].trim().to_string();
                let rest = &line[idx + needle.len()..];
                let opts = rest.strip_suffix(')').unwrap_or(rest).trim().to_string();
                return Some((src, opts));
            }
        }
    }
    None
}

pub(super) fn find_mount_source(mount_table: &str, guest_path: &Path) -> Option<String> {
    find_mount_entry(mount_table, guest_path).map(|(src, _)| src)
}

pub(super) fn is_path_mounted(guest_path: &Path) -> bool {
    let table = current_mount_table();
    find_mount_source(&table, guest_path).is_some()
}

fn is_macos_volume_meta_entry(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(".fseventsd" | ".Spotlight-V100" | ".Trashes" | ".TemporaryItems")
    )
}

/// Return `true` when `dir` is an existing directory containing at least one non-metadata entry.
pub(super) fn dir_has_user_entries(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        if !is_macos_volume_meta_entry(&entry.file_name()) {
            return true;
        }
    }
    false
}

/// Docker-compatible empty-volume copy-up: if `mounted_volume` has no user entries and
/// `existing_target` has pre-existing image files, copy them into `mounted_volume` preserving
/// permissions, symlinks, ownership, and xattrs. Returns `Ok(true)` when files were copied.
pub(super) fn copy_up_if_volume_empty(
    existing_target: &Path,
    mounted_volume: &Path,
) -> Result<bool> {
    if !dir_has_user_entries(existing_target) || dir_has_user_entries(mounted_volume) {
        return Ok(false);
    }
    let src_dot = existing_target.join(".");
    let out = Command::new("/bin/cp")
        .arg("-pPR")
        .arg(&src_dot)
        .arg(mounted_volume)
        .output()
        .with_context(|| {
            format!(
                "copy-up {} -> {}",
                existing_target.display(),
                mounted_volume.display()
            )
        })?;
    if !out.status.success() {
        bail!(
            "copy-up failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(true)
}

pub(super) fn run_umount(path: &Path) -> Result<String> {
    run_umount_with_mode(path, true)
}

pub(super) fn run_umount_with_mode(path: &Path, force: bool) -> Result<String> {
    if let Some(backing) = virtiofs::unwrap_app_backing(path) {
        // Unmount the backing virtio-fs mount FIRST so a failed unmount never orphans
        // `/private/var/nai-mounts/<tag>/...` by deleting the wrapper symlink prematurely.
        let res = run_umount_with_mode(&backing, force)?;
        if force {
            let _ = std::fs::remove_dir_all(path);
        }
        return Ok(res);
    }

    let out = Command::new("/sbin/umount")
        .arg(path)
        .output()
        .with_context(|| format!("invoke /sbin/umount {}", path.display()))?;
    if out.status.success() {
        if is_path_mounted(path) {
            bail!(
                "umount {} exited 0 but path is still present in mount table",
                path.display()
            );
        }
        return Ok("unmounted".into());
    }
    if !force {
        bail!(
            "non-forced umount failed (volume may be busy): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let forced = Command::new("/sbin/umount")
        .arg("-f")
        .arg(path)
        .output()
        .with_context(|| format!("invoke /sbin/umount -f {}", path.display()))?;
    if forced.status.success() {
        if is_path_mounted(path) {
            bail!(
                "umount -f {} exited 0 but path is still present in mount table",
                path.display()
            );
        }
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
    fn mount_table_rejects_missing_command_failure_and_empty_output() {
        assert!(snapshot_mount_table("/nonexistent/nai-mount").is_err());
        assert!(snapshot_mount_table("/usr/bin/false").is_err());
        assert!(snapshot_mount_table("/usr/bin/true").is_err());
    }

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

    #[test]
    fn find_mount_source_matches_macos_symlink_prefixes_and_trailing_slashes() {
        let table = "virtio-fs on /private/tmp/work (AppleVirtIOFS, nodev, nosuid)\n\
                     virtio-fs on /private/var/data (AppleVirtIOFS, nodev, nosuid, read-only)\n\
                     virtio-fs on /private/etc/cfg (AppleVirtIOFS, nodev, nosuid, read-only)\n";
        assert_eq!(
            find_mount_source(table, Path::new("/tmp/work")).as_deref(),
            Some("virtio-fs")
        );
        assert_eq!(
            find_mount_source(table, Path::new("/tmp/work/")).as_deref(),
            Some("virtio-fs")
        );
        assert_eq!(
            find_mount_source(table, Path::new("/private/tmp/work/")).as_deref(),
            Some("virtio-fs")
        );
        assert_eq!(
            find_mount_source(table, Path::new("/var/data")).as_deref(),
            Some("virtio-fs")
        );
        assert_eq!(
            find_mount_source(table, Path::new("/etc/cfg")).as_deref(),
            Some("virtio-fs")
        );
        assert_eq!(
            normalize_guest_mount_key(Path::new("/tmp/work/")),
            "/private/tmp/work"
        );
        assert_eq!(
            normalize_guest_mount_key(Path::new("/private/tmp/work")),
            "/private/tmp/work"
        );
        // Must not corrupt non-prefix paths like `/tmpfs`.
        assert_eq!(normalize_guest_mount_key(Path::new("/tmpfs")), "/tmpfs");
    }

    #[test]
    fn copy_up_populates_empty_volume_ignoring_macos_meta_and_preserves_non_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let img_dir = tmp.path().join("image-data");
        let empty_vol = tmp.path().join("empty-vol");
        let populated_vol = tmp.path().join("populated-vol");
        std::fs::create_dir_all(img_dir.join("sub")).unwrap();
        std::fs::write(img_dir.join("sub/default.conf"), b"hello=1\n").unwrap();
        std::fs::create_dir_all(empty_vol.join(".fseventsd")).unwrap();
        std::fs::create_dir_all(&populated_vol).unwrap();
        std::fs::write(populated_vol.join("existing.txt"), b"keep-me").unwrap();

        assert!(copy_up_if_volume_empty(&img_dir, &empty_vol).unwrap());
        assert_eq!(
            std::fs::read(empty_vol.join("sub/default.conf")).unwrap(),
            b"hello=1\n"
        );

        assert!(!copy_up_if_volume_empty(&img_dir, &populated_vol).unwrap());
        assert!(!populated_vol.join("sub/default.conf").exists());
        assert_eq!(
            std::fs::read(populated_vol.join("existing.txt")).unwrap(),
            b"keep-me"
        );
    }
}
