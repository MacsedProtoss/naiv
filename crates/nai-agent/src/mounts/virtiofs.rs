//! `virtio-fs` mounting and macOS `.app` bundle wrapper + LaunchServices registration.

use super::{
    copy_up_if_volume_empty, current_mount_table, dir_has_user_entries, find_mount_source,
    is_path_mounted, run_umount,
};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

const APP_BACKING_ROOT: &str = "/private/var/nai-mounts";
const LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

fn is_app_bundle(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("app"))
        .unwrap_or(false)
}

fn app_backing_mountpoint(tag: &str, guest_path: &Path) -> PathBuf {
    let app_name = guest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("App.app");
    PathBuf::from(APP_BACKING_ROOT).join(tag).join(app_name)
}

fn is_virtiofs_source(src: &str, tag: &str) -> bool {
    src == "virtio-fs" || src == tag
}

/// Returns true if `path` is a local `.app` wrapper directory backed by `APP_BACKING_ROOT`.
pub(super) fn is_app_wrapper(path: &Path) -> bool {
    unwrap_app_backing(path).is_some()
}

/// If `path` is a local `.app` wrapper whose `Contents` symlink points into `APP_BACKING_ROOT`,
/// returns the backing virtio-fs mountpoint path.
pub(super) fn unwrap_app_backing(path: &Path) -> Option<PathBuf> {
    if !is_app_bundle(path) || is_path_mounted(path) {
        return None;
    }
    let target = std::fs::read_link(path.join("Contents")).ok()?;
    let backing = target.parent()?;
    if backing.starts_with(APP_BACKING_ROOT) {
        Some(backing.to_path_buf())
    } else {
        None
    }
}

fn invoke_mount_virtiofs(
    tag: &str,
    mountpoint: &Path,
    read_only: bool,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<bool> {
    let table = current_mount_table();
    if let Some(existing_src) = find_mount_source(&table, mountpoint) {
        if is_virtiofs_source(&existing_src, tag) {
            return Ok(false);
        }
        // Different source mounted on same path (e.g. rebound fork slot): unmount first.
        let _ = run_umount(mountpoint);
    }

    std::fs::create_dir_all(mountpoint)
        .with_context(|| format!("create mountpoint {}", mountpoint.display()))?;

    let mut cmd = Command::new("/sbin/mount_virtiofs");
    if read_only {
        cmd.arg("-r");
    }
    if let Some(u) = uid {
        cmd.arg("-u").arg(u.to_string());
    }
    if let Some(g) = gid {
        cmd.arg("-g").arg(g.to_string());
    }
    cmd.arg(tag).arg(mountpoint);

    let out = cmd
        .output()
        .with_context(|| format!("invoke /sbin/mount_virtiofs {tag} {}", mountpoint.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "mount_virtiofs exited {:?}: {}{}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(true)
}

pub(super) fn mount_virtiofs(
    tag: &str,
    guest_path: &Path,
    read_only: bool,
    uid: Option<u32>,
    gid: Option<u32>,
    copy_up: bool,
) -> Result<String> {
    // On macOS, mounting a filesystem directly on `/Applications/Foo.app` turns that path into a
    // volume root (`VV_ROOT` / `NSURLIsVolumeKey = true`), causing Finder to open it as a folder
    // and LaunchServices `lsregister` to fail with `-10811` (`kLSNotAnApplicationErr`).
    // Mounting at `/private/var/nai-mounts/<tag>/<AppName.app>` (preserving the `.app` suffix for
    // `NSBundle`/Chromium/Electron) and exposing a real local `.app` wrapper directory with
    // symlinked top-level entries (`Contents`, etc.) fixes Finder, Dock, `open`, and `lsregister`.
    if is_app_bundle(guest_path) {
        let backing = app_backing_mountpoint(tag, guest_path);
        let freshly_mounted = invoke_mount_virtiofs(tag, &backing, read_only, uid, gid)?;
        if is_path_mounted(guest_path) {
            let _ = run_umount(guest_path);
        }
        std::fs::create_dir_all(guest_path)
            .with_context(|| format!("create .app wrapper {}", guest_path.display()))?;
        for entry in std::fs::read_dir(&backing)
            .with_context(|| format!("read backing .app dir {}", backing.display()))?
        {
            let entry = entry?;
            let name = entry.file_name();
            let link_path = guest_path.join(&name);
            let target_path = backing.join(&name);
            if link_path.symlink_metadata().is_ok() {
                if std::fs::read_link(&link_path).ok().as_deref() == Some(target_path.as_path()) {
                    continue;
                }
                let _ = std::fs::remove_file(&link_path);
                let _ = std::fs::remove_dir_all(&link_path);
            }
            std::os::unix::fs::symlink(&target_path, &link_path).with_context(|| {
                format!(
                    "symlink {} -> {}",
                    link_path.display(),
                    target_path.display()
                )
            })?;
        }
        let registered = maybe_register_app_bundle(guest_path);
        let state = if freshly_mounted {
            "mounted"
        } else {
            "already mounted"
        };
        return Ok(if registered {
            format!("{state} ({tag} via {}, lsregister ok)", backing.display())
        } else {
            format!("{state} ({tag} via {})", backing.display())
        });
    }

    // Docker-compatible empty-volume copy-up: when mounting a writable managed `dir` volume over a
    // non-empty image directory that is not yet mounted, stage-mount first and copy pre-existing
    // image files into the volume if the volume is empty!
    let mut copied_up = false;
    if copy_up && !read_only && !is_path_mounted(guest_path) && dir_has_user_entries(guest_path) {
        let staging = PathBuf::from(format!(
            "/tmp/nai-copyup-fs-{}-{}",
            std::process::id(),
            tag.replace('/', "_")
        ));
        let _ = std::fs::remove_dir_all(&staging);
        if invoke_mount_virtiofs(tag, &staging, false, uid, gid).is_ok() {
            copied_up = copy_up_if_volume_empty(guest_path, &staging).unwrap_or(false);
            let _ = run_umount(&staging);
            let _ = std::fs::remove_dir_all(&staging);
        }
    }

    let freshly_mounted = invoke_mount_virtiofs(tag, guest_path, read_only, uid, gid)?;
    if !freshly_mounted {
        return Ok(format!("already mounted ({tag})"));
    }
    if copied_up {
        Ok(format!("mounted ({tag}, copy-up ok)"))
    } else {
        Ok(format!("mounted ({tag})"))
    }
}

/// If the mounted guest path is a macOS `.app` bundle, register it with LaunchServices so
/// Spotlight, `open -a`, and Finder discover it immediately.
fn maybe_register_app_bundle(guest_path: &Path) -> bool {
    if !is_app_bundle(guest_path) || !Path::new(LSREGISTER_PATH).exists() {
        return false;
    }
    Command::new(LSREGISTER_PATH)
        .arg("-f")
        .arg(guest_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
