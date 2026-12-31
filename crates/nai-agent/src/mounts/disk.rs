//! `virtio-blk` device discovery (`ioreg` serial matching), formatting, and APFS/`diskutil` mounting
//! (works in both minimal headless macOS without `diskarbitrationd` and full GUI macOS).

use super::{
    copy_up_if_volume_empty, current_mount_table, dir_has_user_entries, find_mount_entry,
    is_path_mounted, run_umount,
};
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

#[derive(Debug, PartialEq, Eq)]
struct IoregDiskMatch {
    whole_bsd: String,
    apfs_volume_bsd: Option<String>,
    slice_bsd: Option<String>,
}

/// Locate the Darwin BSD disk (`diskN`) and any synthesized APFS volume (`diskMsK`) for a
/// VirtIO-BLK device with the given `serial` via runtime `ioreg` discovery — checking both
/// Apple's `AppleVirtIOBlockStorageDevice` and PureDarwin's open-source `IOVirtIOBlock`.
fn find_bsd_disk_for_serial(serial: &str) -> Result<IoregDiskMatch> {
    let mut combined = String::new();
    let mut last_err: Option<String> = None;
    for class_name in ["AppleVirtIOBlockStorageDevice", "IOVirtIOBlock"] {
        match Command::new("/usr/sbin/ioreg")
            .args(["-r", "-c", class_name, "-l"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout);
                if let Some(m) = parse_ioreg_disk_by_serial(&s, serial) {
                    return Ok(m);
                }
                combined.push_str(&s);
            }
            Ok(out) => {
                last_err = Some(format!(
                    "ioreg -c {class_name} exited {:?}: {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Err(e) => {
                last_err = Some(format!("invoke /usr/sbin/ioreg -c {class_name}: {e}"));
            }
        }
    }
    if let Some(m) = parse_ioreg_disk_by_serial(&combined, serial) {
        return Ok(m);
    }
    if combined.is_empty() {
        if let Some(err) = last_err {
            bail!("{err}");
        }
    }
    bail!("no VirtIO-BLK device found in ioreg with serial '{serial}'")
}

/// Parse `ioreg -r -c <AppleVirtIOBlockStorageDevice|IOVirtIOBlock> -l` output to match a
/// VirtIO-BLK serial (either via `"Serial Number"` / `"Device Serial Number"` property OR
/// `<serial> Media <class IOMedia>` node name) to its whole BSD disk, slice, and any nested
/// `<class AppleAPFSVolume>` synthesized BSD volume name.
fn parse_ioreg_disk_by_serial(ioreg_output: &str, serial: &str) -> Option<IoregDiskMatch> {
    let serial_quoted = format!("\"{serial}\"");
    let media_needle = format!(" {serial} Media");
    let mut in_matching_dev = false;
    let mut in_apfs_volume = false;
    let mut whole_bsd: Option<String> = None;
    let mut apfs_volume_bsd: Option<String> = None;
    let mut slice_bsd: Option<String> = None;

    for line in ioreg_output.lines() {
        if line.contains("<class AppleVirtIOBlockStorageDevice")
            || line.contains("<class IOVirtIOBlock")
        {
            if in_matching_dev {
                if let Some(whole) = whole_bsd {
                    return Some(IoregDiskMatch {
                        whole_bsd: whole,
                        apfs_volume_bsd,
                        slice_bsd,
                    });
                }
            }
            in_matching_dev = false;
            in_apfs_volume = false;
            whole_bsd = None;
            apfs_volume_bsd = None;
            slice_bsd = None;
        }
        if ((line.contains("\"Serial Number\"") || line.contains("\"Device Serial Number\""))
            && line.contains(&serial_quoted))
            || (line.contains("<class IOMedia,") && line.contains(&media_needle))
        {
            in_matching_dev = true;
        }
        if !in_matching_dev {
            continue;
        }
        if line.contains("<class AppleAPFSVolume,") {
            in_apfs_volume = true;
        } else if line.contains("+-o ") && !line.contains("<class AppleAPFSVolume,") {
            in_apfs_volume = false;
        }
        if line.contains("\"BSD Name\"") {
            if let Some(val) = extract_quoted_rhs(line) {
                if in_apfs_volume {
                    if apfs_volume_bsd.is_none() {
                        apfs_volume_bsd = Some(val);
                    }
                } else if val.starts_with("disk") && !val[4..].contains('s') {
                    if whole_bsd.is_none() {
                        whole_bsd = Some(val);
                    }
                } else if slice_bsd.is_none() {
                    slice_bsd = Some(val);
                }
            }
        }
    }
    if in_matching_dev {
        whole_bsd.map(|whole| IoregDiskMatch {
            whole_bsd: whole,
            apfs_volume_bsd,
            slice_bsd,
        })
    } else {
        None
    }
}

fn extract_quoted_rhs(line: &str) -> Option<String> {
    let eq = line.find('=')?;
    let rhs = line[eq + 1..].trim();
    let start = rhs.find('"')? + 1;
    let rest = &rhs[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct DiskOwnerOptions {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub no_owners: bool,
}

/// Build `/sbin/mount_apfs` CLI arguments.
///
/// On XNU/APFS (`vnode_attr_handle_uid_and_gid`), APFS reports on-disk `va_uid`/`va_gid` as
/// supported, so `mount_apfs -u/-g` (`mp->mnt_fsowner`/`mp->mnt_fsgroup`) only takes effect when
/// `MNT_IGNORE_OWNERSHIP` (`-o noowners`) is also set. Whenever `uid`, `gid`, or `no_owners` is
/// requested, we include `noowners` in `-o`; when none are requested, arguments stay identical to
/// the default mount.
fn build_mount_apfs_args(
    dev: &str,
    target: &Path,
    read_only: bool,
    owner: DiskOwnerOptions,
) -> Vec<String> {
    let mut args = Vec::new();
    let mut opts = Vec::new();
    if read_only {
        opts.push("rdonly");
    }
    if owner.no_owners || owner.uid.is_some() || owner.gid.is_some() {
        opts.push("noowners");
    }
    if !opts.is_empty() {
        args.push("-o".to_string());
        args.push(opts.join(","));
    }
    if let Some(u) = owner.uid {
        args.push("-u".to_string());
        args.push(u.to_string());
    }
    if let Some(g) = owner.gid {
        args.push("-g".to_string());
        args.push(g.to_string());
    }
    args.push(dev.to_string());
    args.push(target.to_string_lossy().into_owned());
    args
}

/// Build `/usr/sbin/diskutil` CLI arguments for non-APFS volumes.
///
/// `diskutil mount` supports `-mountOptions noowners` (forwarded to `-o`), but has no `-u`/`-g`
/// flags, so explicit `uid`/`gid` overrides are rejected clearly instead of silently ignored.
fn build_diskutil_mount_args(
    dev: &str,
    target: &Path,
    read_only: bool,
    owner: DiskOwnerOptions,
) -> Result<Vec<String>> {
    if owner.uid.is_some() || owner.gid.is_some() {
        bail!(
            "non-APFS diskutil mount for {dev} does not support uid/gid overrides (use noowners or an APFS volume)"
        );
    }
    let mut args = vec!["mount".to_string()];
    if read_only {
        args.push("readOnly".to_string());
    }
    if owner.no_owners {
        args.push("-mountOptions".to_string());
        args.push("noowners".to_string());
    }
    args.push("-mountPoint".to_string());
    args.push(target.to_string_lossy().into_owned());
    args.push(dev.to_string());
    Ok(args)
}

fn mount_apfs_direct(
    dev: &str,
    target: &Path,
    read_only: bool,
    owner: DiskOwnerOptions,
) -> Result<()> {
    let args = build_mount_apfs_args(dev, target, read_only, owner);
    let out = Command::new("/sbin/mount_apfs")
        .args(&args)
        .output()
        .with_context(|| format!("invoke /sbin/mount_apfs {dev} {}", target.display()))?;
    if !out.status.success() {
        bail!(
            "mount_apfs {dev} -> {} failed: {}{}",
            target.display(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn mount_opts_satisfy_owner(opts: &str, read_only: bool, owner: DiskOwnerOptions) -> bool {
    let has_opt = |needle: &str| opts.split(',').any(|o| o.trim() == needle);
    if read_only != has_opt("read-only") {
        return false;
    }
    // `/sbin/mount` does not expose `mnt_fsowner`/`mnt_fsgroup`, so if explicit uid/gid
    // overrides were requested, remount to guarantee `-u`/`-g` are applied.
    if owner.uid.is_some() || owner.gid.is_some() {
        return false;
    }
    if owner.no_owners && !has_opt("noowners") {
        return false;
    }
    true
}

fn mount_fs_direct(fs_name: &str, dev: &str, target: &Path, read_only: bool) -> Result<()> {
    let mut cmd = Command::new("/sbin/mount");
    cmd.args(["-t", fs_name]);
    if read_only {
        cmd.args(["-o", "rdonly"]);
    }
    cmd.arg(dev).arg(target);
    let out = cmd
        .output()
        .with_context(|| format!("invoke /sbin/mount -t {fs_name} {dev} {}", target.display()))?;
    if !out.status.success() {
        bail!(
            "mount -t {fs_name} {dev} -> {} failed: {}{}",
            target.display(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn format_ext4_direct(dev: &str, vol_name: &str) -> Result<()> {
    for bin in [
        "/sbin/mke2fs",
        "/usr/sbin/mke2fs",
        "/usr/local/sbin/mke2fs",
        "/sbin/mkfs.ext4",
        "/usr/sbin/mkfs.ext4",
    ] {
        if Path::new(bin).exists() {
            let out = Command::new(bin)
                .args(["-t", "ext4", "-F", "-L", vol_name, dev])
                .output()
                .with_context(|| format!("invoke {bin} on {dev}"))?;
            if !out.status.success() {
                bail!(
                    "{bin} failed on {dev}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            return Ok(());
        }
    }
    bail!("no mke2fs / mkfs.ext4 tool found in guest to format {dev} as ext4")
}

pub(super) fn mount_virtioblk(
    serial: &str,
    guest_path: Option<&Path>,
    read_only: bool,
    fs_type: Option<&str>,
    copy_up: bool,
    force_remount: bool,
    owner: DiskOwnerOptions,
) -> Result<String> {
    let matched = find_bsd_disk_for_serial(serial)?;
    let bsd = matched.whole_bsd;
    let whole_dev = format!("/dev/{bsd}");

    let Some(target) = guest_path else {
        return Ok(format!("attached at {whole_dev} (no guest mountpoint)"));
    };

    let mut apfs_vol_dev = matched.apfs_volume_bsd.map(|v| format!("/dev/{v}"));
    let mut slice = matched
        .slice_bsd
        .map(|s| format!("/dev/{s}"))
        .or_else(|| find_mountable_slice(&bsd));

    let table = current_mount_table();
    if !force_remount {
        if let Some((existing_src, existing_opts)) = find_mount_entry(&table, target) {
            if (existing_src.starts_with(&whole_dev)
                || apfs_vol_dev.as_deref().is_some_and(|v| existing_src == v))
                && mount_opts_satisfy_owner(&existing_opts, read_only, owner)
            {
                return Ok(format!("already mounted ({existing_src})"));
            }
        }
    }

    // If blank & writable & fs_type specified, format using runtime-available filesystem tool
    // (`mke2fs` for ext4 or on PureDarwin without Apple `diskutil`; `diskutil eraseDisk` on macOS).
    if apfs_vol_dev.is_none() && slice.is_none() && !read_only {
        if let Some(ft) = fs_type {
            let ft_lower = ft.to_ascii_lowercase();
            let vol_name = serial
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>();
            let vol_name = if vol_name.is_empty() {
                "NAI_DATA".to_string()
            } else {
                vol_name
            };
            if ft_lower == "ext4" {
                format_ext4_direct(&whole_dev, &vol_name)?;
            } else if Path::new("/usr/sbin/diskutil").exists() {
                let diskutil_fs = match ft_lower.as_str() {
                    "apfs" => "APFS",
                    "hfs" | "hfs+" | "jhfs+" => "JHFS+",
                    "exfat" => "ExFAT",
                    "msdos" | "fat32" | "fat" => "FAT32",
                    _ => ft,
                };
                let out = Command::new("/usr/sbin/diskutil")
                    .args(["eraseDisk", diskutil_fs, &vol_name, "GPT", &whole_dev])
                    .output()
                    .with_context(|| format!("format blank disk {whole_dev} as {diskutil_fs}"))?;
                if !out.status.success() {
                    bail!(
                        "diskutil eraseDisk failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            } else {
                bail!("cannot format blank disk {whole_dev} as '{ft}' without diskutil or mke2fs");
            }
            if let Ok(refreshed) = find_bsd_disk_for_serial(serial) {
                apfs_vol_dev = refreshed.apfs_volume_bsd.map(|v| format!("/dev/{v}"));
                slice = refreshed
                    .slice_bsd
                    .map(|s| format!("/dev/{s}"))
                    .or_else(|| find_mountable_slice(&bsd));
            }
        }
    }

    std::fs::create_dir_all(target)
        .with_context(|| format!("create mountpoint {}", target.display()))?;

    // Fast path for APFS volumes (works in BOTH minimal headless macOS without `diskarbitrationd`
    // and full GUI macOS!): mount synthesized APFS volume directly with `/sbin/mount_apfs`.
    if let Some(ref apfs_dev) = apfs_vol_dev {
        let mut copied_up = false;
        if copy_up && !read_only && !is_path_mounted(target) && dir_has_user_entries(target) {
            let staging = std::path::PathBuf::from(format!(
                "/tmp/nai-copyup-blk-{}-{}",
                std::process::id(),
                serial.replace('/', "_")
            ));
            let _ = std::fs::remove_dir_all(&staging);
            if std::fs::create_dir_all(&staging).is_ok() {
                if mount_apfs_direct(apfs_dev, &staging, false, DiskOwnerOptions::default()).is_ok()
                {
                    copied_up = copy_up_if_volume_empty(target, &staging).unwrap_or(false);
                    let _ = run_umount(&staging);
                }
                let _ = std::fs::remove_dir_all(&staging);
            }
        }
        // Best-effort unmount if DiskArbitration auto-mounted it elsewhere (or at `target` with
        // different options). On macOS, unmounting under `/Volumes/*` can remove the mountpoint
        // directory itself, so recreate `target` right before `mount_apfs`.
        let _ = Command::new("/sbin/umount").arg(apfs_dev).output();
        std::fs::create_dir_all(target)
            .with_context(|| format!("create mountpoint {}", target.display()))?;
        mount_apfs_direct(apfs_dev, target, read_only, owner)?;
        return Ok(if copied_up {
            format!("mounted {apfs_dev} via mount_apfs (copy-up ok)")
        } else {
            format!("mounted {apfs_dev} via mount_apfs")
        });
    }

    let mount_dev = slice.unwrap_or_else(|| whole_dev.clone());

    // Direct POSIX `/sbin/mount -t <fs>` path for ext4 (and PureDarwin guests without Apple `diskutil`).
    let direct_fs = fs_type
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s == "ext4" || !Path::new("/usr/sbin/diskutil").exists());
    if let Some(fs_name) = direct_fs {
        let mut copied_up = false;
        if copy_up && !read_only && !is_path_mounted(target) && dir_has_user_entries(target) {
            let staging = std::path::PathBuf::from(format!(
                "/tmp/nai-copyup-blk-{}-{}",
                std::process::id(),
                serial.replace('/', "_")
            ));
            let _ = std::fs::remove_dir_all(&staging);
            if std::fs::create_dir_all(&staging).is_ok() {
                if mount_fs_direct(&fs_name, &mount_dev, &staging, false).is_ok() {
                    copied_up = copy_up_if_volume_empty(target, &staging).unwrap_or(false);
                    let _ = run_umount(&staging);
                }
                let _ = std::fs::remove_dir_all(&staging);
            }
        }
        let _ = Command::new("/sbin/umount").arg(&mount_dev).output();
        mount_fs_direct(&fs_name, &mount_dev, target, read_only)?;
        return Ok(if copied_up {
            format!("mounted {mount_dev} via mount -t {fs_name} (copy-up ok)")
        } else {
            format!("mounted {mount_dev} via mount -t {fs_name}")
        });
    }

    // If macOS auto-mounted the volume under /Volumes/<Name>, unmount it first so we can mount at `target`.
    let _ = Command::new("/usr/sbin/diskutil")
        .args(["unmount", &mount_dev])
        .output();

    // Docker-compatible empty-volume copy-up for non-APFS block volumes.
    let mut copied_up = false;
    if copy_up && !read_only && !is_path_mounted(target) && dir_has_user_entries(target) {
        let staging = std::path::PathBuf::from(format!(
            "/tmp/nai-copyup-blk-{}-{}",
            std::process::id(),
            serial.replace('/', "_")
        ));
        let _ = std::fs::remove_dir_all(&staging);
        if std::fs::create_dir_all(&staging).is_ok() {
            let st_mount = Command::new("/usr/sbin/diskutil")
                .arg("mount")
                .arg("-mountPoint")
                .arg(&staging)
                .arg(&mount_dev)
                .output();
            if matches!(st_mount, Ok(o) if o.status.success()) {
                copied_up = copy_up_if_volume_empty(target, &staging).unwrap_or(false);
                let _ = Command::new("/usr/sbin/diskutil")
                    .args(["unmount", &mount_dev])
                    .output();
            }
            let _ = std::fs::remove_dir_all(&staging);
        }
    }

    std::fs::create_dir_all(target)
        .with_context(|| format!("create mountpoint {}", target.display()))?;
    let diskutil_args = build_diskutil_mount_args(&mount_dev, target, read_only, owner)?;
    let out = Command::new("/usr/sbin/diskutil")
        .args(&diskutil_args)
        .output()
        .with_context(|| format!("diskutil mount {mount_dev} -> {}", target.display()))?;
    if !out.status.success() {
        bail!(
            "diskutil mount failed: {}{}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if copied_up {
        Ok(format!("mounted {mount_dev} (copy-up ok)"))
    } else {
        Ok(format!("mounted {mount_dev}"))
    }
}

/// Inspect `diskutil list /dev/diskN` to find a data partition (or synthesized APFS volume).
fn find_mountable_slice(bsd: &str) -> Option<String> {
    let out = Command::new("/usr/sbin/diskutil")
        .args(["list", &format!("/dev/{bsd}")])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut best: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("GUID_partition_scheme")
            || trimmed.contains("EFI ")
            || trimmed.starts_with("/dev/")
            || trimmed.starts_with("#:")
        {
            continue;
        }
        if let Some(last) = trimmed.split_whitespace().last() {
            if last.starts_with("disk") && last != bsd {
                best = Some(format!("/dev/{last}"));
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ioreg_matches_virtio_blk_serial_to_whole_disk() {
        let sample = r#"
+-o AppleVirtIOBlockStorageDevice@4  <class AppleVirtIOBlockStorageDevice, id 0x100000300>
  | {
  |   "Serial Number" = "nai-disk-cache"
  | }
  +-o IOBlockStorageDriver  <class IOBlockStorageDriver>
    +-o VirtIO Block Media  <class IOMedia>
      | {
      |   "BSD Name" = "disk4"
      | }
      +-o IOMediaBSDClient  <class IOMediaBSDClient>
      +-o GUID_partition_scheme  <class IOGUIDPartitionScheme>
        +-o Data@2  <class IOMedia>
          | {
          |   "BSD Name" = "disk4s2"
          | }
+-o AppleVirtIOBlockStorageDevice@5  <class AppleVirtIOBlockStorageDevice, id 0x100000400>
  | {
  |   "Serial Number" = "data0"
  | }
  +-o IOBlockStorageDriver  <class IOBlockStorageDriver>
    +-o VirtIO Block Media  <class IOMedia>
      | {
      |   "BSD Name" = "disk5"
      | }
"#;
        assert_eq!(
            parse_ioreg_disk_by_serial(sample, "nai-disk-cache"),
            Some(IoregDiskMatch {
                whole_bsd: "disk4".into(),
                apfs_volume_bsd: None,
                slice_bsd: Some("disk4s2".into()),
            })
        );
        assert_eq!(
            parse_ioreg_disk_by_serial(sample, "data0"),
            Some(IoregDiskMatch {
                whole_bsd: "disk5".into(),
                apfs_volume_bsd: None,
                slice_bsd: None,
            })
        );
        assert_eq!(parse_ioreg_disk_by_serial(sample, "missing"), None);
    }

    #[test]
    fn parse_ioreg_matches_macos26_apple_virtio_media_and_apfs_volume() {
        let sample = r#"
+-o AppleVirtIOBlockStorageDevice  <class AppleVirtIOBlockStorageDevice, id 0x100000191>
  +-o IOBlockStorageDriver  <class IOBlockStorageDriver, id 0x1000001ad>
    +-o Apple Inc. some-repo-head Media  <class IOMedia, id 0x1000001b3>
      |   "Content" = "GUID_partition_scheme"
      |   "BSD Name" = "disk0"
        +-o Untitled 1@1  <class IOMedia, id 0x1000001c0>
          |   "BSD Name" = "disk0s1"
          +-o AppleAPFSContainerScheme  <class AppleAPFSContainerScheme, id 0x1000001c8>
            +-o AppleAPFSMedia  <class AppleAPFSMedia, id 0x1000001d1>
              |   "BSD Name" = "disk2"
              +-o AppleAPFSContainer  <class AppleAPFSContainer, id 0x1000001dc>
                +-o some-repo@1  <class AppleAPFSVolume, id 0x1000001e5>
                  |   "BSD Name" = "disk2s1"
"#;
        assert_eq!(
            parse_ioreg_disk_by_serial(sample, "some-repo-head"),
            Some(IoregDiskMatch {
                whole_bsd: "disk0".into(),
                apfs_volume_bsd: Some("disk2s1".into()),
                slice_bsd: Some("disk0s1".into()),
            })
        );
    }

    #[test]
    fn build_mount_apfs_args_covers_default_ro_noowners_and_uid_gid() {
        let target = Path::new("/Volumes/repo");

        // Default RW: unchanged
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, false, DiskOwnerOptions::default()),
            vec!["/dev/disk2s1", "/Volumes/repo"]
        );

        // Default RO: unchanged
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, true, DiskOwnerOptions::default()),
            vec!["-o", "rdonly", "/dev/disk2s1", "/Volumes/repo"]
        );

        // noowners only (RW & RO)
        let noowners = DiskOwnerOptions {
            uid: None,
            gid: None,
            no_owners: true,
        };
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, false, noowners),
            vec!["-o", "noowners", "/dev/disk2s1", "/Volumes/repo"]
        );
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, true, noowners),
            vec!["-o", "rdonly,noowners", "/dev/disk2s1", "/Volumes/repo"]
        );

        // uid + gid automatically enables -o noowners on APFS
        let uid_gid = DiskOwnerOptions {
            uid: Some(501),
            gid: Some(20),
            no_owners: false,
        };
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, false, uid_gid),
            vec![
                "-o",
                "noowners",
                "-u",
                "501",
                "-g",
                "20",
                "/dev/disk2s1",
                "/Volumes/repo"
            ]
        );
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, true, uid_gid),
            vec![
                "-o",
                "rdonly,noowners",
                "-u",
                "501",
                "-g",
                "20",
                "/dev/disk2s1",
                "/Volumes/repo"
            ]
        );

        // uid + noowners combined: no duplicate `noowners`
        let both = DiskOwnerOptions {
            uid: Some(501),
            gid: None,
            no_owners: true,
        };
        assert_eq!(
            build_mount_apfs_args("/dev/disk2s1", target, false, both),
            vec![
                "-o",
                "noowners",
                "-u",
                "501",
                "/dev/disk2s1",
                "/Volumes/repo"
            ]
        );
    }

    #[test]
    fn build_diskutil_mount_args_supports_noowners_and_rejects_uid_gid() {
        let target = Path::new("/Volumes/data");

        assert_eq!(
            build_diskutil_mount_args("/dev/disk4s2", target, false, DiskOwnerOptions::default())
                .unwrap(),
            vec!["mount", "-mountPoint", "/Volumes/data", "/dev/disk4s2"]
        );
        assert_eq!(
            build_diskutil_mount_args("/dev/disk4s2", target, true, DiskOwnerOptions::default())
                .unwrap(),
            vec![
                "mount",
                "readOnly",
                "-mountPoint",
                "/Volumes/data",
                "/dev/disk4s2"
            ]
        );
        assert_eq!(
            build_diskutil_mount_args(
                "/dev/disk4s2",
                target,
                true,
                DiskOwnerOptions {
                    uid: None,
                    gid: None,
                    no_owners: true,
                }
            )
            .unwrap(),
            vec![
                "mount",
                "readOnly",
                "-mountOptions",
                "noowners",
                "-mountPoint",
                "/Volumes/data",
                "/dev/disk4s2"
            ]
        );

        let err = build_diskutil_mount_args(
            "/dev/disk4s2",
            target,
            false,
            DiskOwnerOptions {
                uid: Some(501),
                gid: None,
                no_owners: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("uid/gid"));
    }

    #[test]
    fn mount_opts_satisfy_owner_forces_remount_when_diskarbitration_omits_noowners_or_uid() {
        let da_rw = "apfs, local, nodev, nosuid, journaled";
        let da_noowners = "apfs, local, nodev, nosuid, journaled, noowners";
        let da_ro_noowners = "apfs, local, nodev, nosuid, read-only, journaled, noowners";

        // Default RW matches DiskArbitration RW
        assert!(mount_opts_satisfy_owner(
            da_rw,
            false,
            DiskOwnerOptions::default()
        ));
        // RO mismatch forces remount
        assert!(!mount_opts_satisfy_owner(
            da_rw,
            true,
            DiskOwnerOptions::default()
        ));
        // noowners requested but missing on DiskArbitration mount -> must remount!
        assert!(!mount_opts_satisfy_owner(
            da_rw,
            false,
            DiskOwnerOptions {
                uid: None,
                gid: None,
                no_owners: true,
            }
        ));
        // noowners already present -> idempotent
        assert!(mount_opts_satisfy_owner(
            da_noowners,
            false,
            DiskOwnerOptions {
                uid: None,
                gid: None,
                no_owners: true,
            }
        ));
        assert!(mount_opts_satisfy_owner(
            da_ro_noowners,
            true,
            DiskOwnerOptions {
                uid: None,
                gid: None,
                no_owners: true,
            }
        ));
        // Explicit uid/gid always forces remount because `/sbin/mount` does not expose them
        assert!(!mount_opts_satisfy_owner(
            da_noowners,
            false,
            DiskOwnerOptions {
                uid: Some(501),
                gid: Some(20),
                no_owners: false,
            }
        ));
    }

    #[test]
    fn parse_ioreg_matches_puredarwin_iovirtioblock_ext4_slice() {
        let sample = r#"
+-o IOVirtIOBlock  <class IOVirtIOBlock, id 0x100000201>
  | {
  |   "Serial Number" = "nai-ext4-data"
  | }
  +-o IOBlockStorageDriver  <class IOBlockStorageDriver, id 0x100000202>
    +-o VirtIO Block Media  <class IOMedia, id 0x100000203>
      |   "BSD Name" = "disk1"
      +-o Linux Filesystem@1  <class IOMedia, id 0x100000204>
        |   "BSD Name" = "disk1s1"
"#;
        assert_eq!(
            parse_ioreg_disk_by_serial(sample, "nai-ext4-data"),
            Some(IoregDiskMatch {
                whole_bsd: "disk1".into(),
                apfs_volume_bsd: None,
                slice_bsd: Some("disk1s1".into()),
            })
        );
    }
}
