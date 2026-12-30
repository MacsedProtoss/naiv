//! `virtio-fs` mounting and macOS `.app` bundle wrapper + LaunchServices registration.

use super::{
    copy_up_if_volume_empty, current_mount_table, dir_has_user_entries, find_mount_entry,
    is_path_mounted, run_umount,
};
use anyhow::{anyhow, bail, Context, Result};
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

/// Check whether an existing `/sbin/mount` option list matches the requested read-only mode.
fn virtiofs_mount_opts_match(existing_opts: &str, read_only: bool) -> bool {
    let mounted_ro = existing_opts.split(',').any(|o| o.trim() == "read-only");
    mounted_ro == read_only
}

/// Return true only when an existing mount entry at the target mountpoint can be safely reused
/// without unmounting first. Forced remounts (e.g. fork rebinds scheduled via `unmount_paths`),
/// non-virtio-fs sources, and RO/RW mode mismatches must always unmount and remount.
fn can_reuse_existing_virtiofs_mount(
    existing_src: &str,
    existing_opts: &str,
    tag: &str,
    read_only: bool,
    force_remount: bool,
) -> bool {
    !force_remount
        && is_virtiofs_source(existing_src, tag)
        && virtiofs_mount_opts_match(existing_opts, read_only)
}

fn classify_live_access_error(tag: &str, mountpoint: &Path, err: &std::io::Error) -> anyhow::Error {
    if err.raw_os_error() == Some(nix::libc::EPERM) {
        anyhow!(
            "virtio-fs share '{tag}' mounted at {} but live directory read was denied \
             (EPERM / Operation not permitted). On SIP-enabled macOS guests this typically \
             indicates macOS TCC kTCCServiceSystemPolicyNetworkVolumes denial for the \
             LaunchDaemon agent (auid=0); verify guest TCC authorization or run within an \
             authorized user session",
            mountpoint.display()
        )
    } else {
        anyhow!(
            "virtio-fs share '{tag}' mounted at {} but live directory read probe failed: {err}",
            mountpoint.display()
        )
    }
}

/// Non-mutating live readability probe executed after mounting a `virtio-fs` share.
/// Works identically for `:ro` and `:rw` mounts and immediately surfaces macOS TCC
/// `kTCCServiceSystemPolicyNetworkVolumes` `EPERM` denials instead of reporting a silent success.
fn probe_virtiofs_live_access(mountpoint: &Path, tag: &str) -> Result<()> {
    match std::fs::read_dir(mountpoint) {
        Ok(mut entries) => {
            if let Some(Err(e)) = entries.next() {
                return Err(classify_live_access_error(tag, mountpoint, &e));
            }
            Ok(())
        }
        Err(e) => Err(classify_live_access_error(tag, mountpoint, &e)),
    }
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
    force_remount: bool,
) -> Result<bool> {
    let table = current_mount_table();
    if let Some((existing_src, existing_opts)) = find_mount_entry(&table, mountpoint) {
        if can_reuse_existing_virtiofs_mount(
            &existing_src,
            &existing_opts,
            tag,
            read_only,
            force_remount,
        ) {
            return Ok(false);
        }
        // Stale binding, different source, or access-mode mismatch at the same path: unmount
        // first and fail loudly if the stale mount cannot be safely invalidated.
        run_umount(mountpoint).with_context(|| {
            format!(
                "unmount stale mount at {} before mounting virtio-fs '{tag}'",
                mountpoint.display()
            )
        })?;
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
    force_remount: bool,
) -> Result<String> {
    // On macOS, mounting a filesystem directly on `/Applications/Foo.app` turns that path into a
    // volume root (`VV_ROOT` / `NSURLIsVolumeKey = true`), causing Finder to open it as a folder
    // and LaunchServices `lsregister` to fail with `-10811` (`kLSNotAnApplicationErr`).
    // Mounting at `/private/var/nai-mounts/<tag>/<AppName.app>` (preserving the `.app` suffix for
    // `NSBundle`/Chromium/Electron) and exposing a real local `.app` wrapper directory with
    // symlinked top-level entries (`Contents`, etc.) fixes Finder, Dock, `open`, and `lsregister`.
    if is_app_bundle(guest_path) {
        let backing = app_backing_mountpoint(tag, guest_path);
        let freshly_mounted =
            invoke_mount_virtiofs(tag, &backing, read_only, uid, gid, force_remount)?;
        probe_virtiofs_live_access(&backing, tag)?;
        if is_path_mounted(guest_path) {
            run_umount(guest_path).with_context(|| {
                format!(
                    "unmount direct mount at {} before creating .app wrapper",
                    guest_path.display()
                )
            })?;
        }
        std::fs::create_dir_all(guest_path)
            .with_context(|| format!("create .app wrapper {}", guest_path.display()))?;
        for entry in std::fs::read_dir(&backing)
            .map_err(|e| classify_live_access_error(tag, &backing, &e))?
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
        if invoke_mount_virtiofs(tag, &staging, false, uid, gid, true).is_ok() {
            copied_up = copy_up_if_volume_empty(guest_path, &staging).unwrap_or(false);
            let _ = run_umount(&staging);
            let _ = std::fs::remove_dir_all(&staging);
        }
    }

    let freshly_mounted =
        invoke_mount_virtiofs(tag, guest_path, read_only, uid, gid, force_remount)?;
    probe_virtiofs_live_access(guest_path, tag)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_reuse_existing_virtiofs_mount_rejects_force_remount_and_mode_mismatch() {
        let rw_opts = "AppleVirtIOFS, nodev, nosuid";
        let ro_opts = "AppleVirtIOFS, nodev, nosuid, read-only";

        assert!(can_reuse_existing_virtiofs_mount(
            "virtio-fs",
            rw_opts,
            "work",
            false,
            false
        ));
        assert!(can_reuse_existing_virtiofs_mount(
            "work", ro_opts, "work", true, false
        ));

        // Rebound fork slot (`force_remount = true`) must NEVER accept an existing generic mount.
        assert!(!can_reuse_existing_virtiofs_mount(
            "virtio-fs",
            rw_opts,
            "work",
            false,
            true
        ));
        assert!(!can_reuse_existing_virtiofs_mount(
            "work", ro_opts, "work", true, true
        ));

        // Read-only / read-write mode mismatch must force remount.
        assert!(!can_reuse_existing_virtiofs_mount(
            "virtio-fs",
            rw_opts,
            "work",
            true,
            false
        ));
        assert!(!can_reuse_existing_virtiofs_mount(
            "virtio-fs",
            ro_opts,
            "work",
            false,
            false
        ));

        // Non-virtio-fs source must not be reused.
        assert!(!can_reuse_existing_virtiofs_mount(
            "/dev/disk3s1",
            rw_opts,
            "work",
            false,
            false
        ));
    }

    #[test]
    fn probe_virtiofs_live_access_and_eperm_tcc_diagnostic() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("hello"), b"ok").unwrap();
        probe_virtiofs_live_access(tmp.path(), "work").unwrap();

        let eperm = std::io::Error::from_raw_os_error(nix::libc::EPERM);
        let msg =
            classify_live_access_error("work", Path::new("/private/tmp/work"), &eperm).to_string();
        assert!(msg.contains("EPERM"), "{msg}");
        assert!(
            msg.contains("kTCCServiceSystemPolicyNetworkVolumes"),
            "{msg}"
        );
        assert!(msg.contains("/private/tmp/work"), "{msg}");

        let eio = std::io::Error::from_raw_os_error(nix::libc::EIO);
        let eio_msg =
            classify_live_access_error("work", Path::new("/private/tmp/work"), &eio).to_string();
        assert!(
            eio_msg.contains("live directory read probe failed"),
            "{eio_msg}"
        );
        assert!(
            !eio_msg.contains("kTCCServiceSystemPolicyNetworkVolumes"),
            "{eio_msg}"
        );
    }
}
