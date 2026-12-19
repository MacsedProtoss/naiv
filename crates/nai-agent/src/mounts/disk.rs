//! `virtio-blk` device discovery (`ioreg` serial matching), formatting, and `diskutil` mounting.

use super::{
    copy_up_if_volume_empty, current_mount_table, dir_has_user_entries, find_mount_source,
    is_path_mounted,
};
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

/// Locate the macOS BSD disk name (`diskN`) for a VirtIO-BLK device with the given `serial`
/// by inspecting `ioreg` output for `AppleVirtIOBlockStorageDevice`.
fn find_bsd_disk_for_serial(serial: &str) -> Result<String> {
    let out = Command::new("/usr/sbin/ioreg")
        .args(["-r", "-c", "AppleVirtIOBlockStorageDevice", "-l"])
        .output()
        .context("invoke /usr/sbin/ioreg")?;
    if !out.status.success() {
        bail!(
            "ioreg exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_ioreg_disk_by_serial(&stdout, serial)
        .with_context(|| format!("no VirtIO-BLK device found in ioreg with serial '{serial}'"))
}

/// Parse `ioreg -r -c AppleVirtIOBlockStorageDevice -l` text to match a `"Serial Number"`
/// property to its child whole-disk `"BSD Name"` (e.g. `disk4`).
fn parse_ioreg_disk_by_serial(ioreg_output: &str, serial: &str) -> Option<String> {
    let serial_needle = format!("\"{serial}\"");
    let mut in_matching_dev = false;
    let mut candidate_bsd: Option<String> = None;

    for line in ioreg_output.lines() {
        if line.contains("<class AppleVirtIOBlockStorageDevice") {
            if in_matching_dev && candidate_bsd.is_some() {
                return candidate_bsd;
            }
            in_matching_dev = false;
            candidate_bsd = None;
        }
        if (line.contains("\"Serial Number\"") || line.contains("\"Device Serial Number\""))
            && line.contains(&serial_needle)
        {
            in_matching_dev = true;
        }
        if in_matching_dev && line.contains("\"BSD Name\"") {
            if let Some(val) = extract_quoted_rhs(line) {
                // Prefer the whole-disk name (`diskN` without `sM` slice suffix)
                if val.starts_with("disk") && !val[4..].contains('s') {
                    return Some(val);
                }
                if candidate_bsd.is_none() {
                    candidate_bsd = Some(val);
                }
            }
        }
    }
    if in_matching_dev {
        candidate_bsd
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

pub(super) fn mount_virtioblk(
    serial: &str,
    guest_path: Option<&Path>,
    read_only: bool,
    fs_type: Option<&str>,
    copy_up: bool,
) -> Result<String> {
    let bsd = find_bsd_disk_for_serial(serial)?;
    let whole_dev = format!("/dev/{bsd}");

    let Some(target) = guest_path else {
        return Ok(format!("attached at {whole_dev} (no guest mountpoint)"));
    };

    let table = current_mount_table();
    if let Some(existing_src) = find_mount_source(&table, target) {
        if existing_src.starts_with(&whole_dev) {
            return Ok(format!("already mounted ({existing_src})"));
        }
    }

    let mut slice = find_mountable_slice(&bsd);

    // If blank & writable & fs_type specified, format with `diskutil eraseDisk`.
    if slice.is_none() && !read_only {
        if let Some(ft) = fs_type {
            let ft_lower = ft.to_ascii_lowercase();
            let diskutil_fs = match ft_lower.as_str() {
                "apfs" => "APFS",
                "hfs" | "hfs+" | "jhfs+" => "JHFS+",
                "exfat" => "ExFAT",
                "msdos" | "fat32" | "fat" => "FAT32",
                _ => ft,
            };
            let vol_name = serial
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>();
            let vol_name = if vol_name.is_empty() {
                "NAI_DATA".to_string()
            } else {
                vol_name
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
            slice = find_mountable_slice(&bsd);
        }
    }

    let mount_dev = slice.unwrap_or_else(|| whole_dev.clone());
    std::fs::create_dir_all(target)
        .with_context(|| format!("create mountpoint {}", target.display()))?;

    // If macOS auto-mounted the volume under /Volumes/<Name>, unmount it first so we can mount at `target`.
    let _ = Command::new("/usr/sbin/diskutil")
        .args(["unmount", &mount_dev])
        .output();

    // Docker-compatible empty-volume copy-up: if mounting a writable managed block volume over a
    // non-empty image directory, stage-mount first and copy pre-existing files into the empty volume.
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

    let mut cmd = Command::new("/usr/sbin/diskutil");
    cmd.arg("mount");
    if read_only {
        cmd.arg("readOnly");
    }
    cmd.arg("-mountPoint").arg(target).arg(&mount_dev);
    let out = cmd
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
            parse_ioreg_disk_by_serial(sample, "nai-disk-cache").as_deref(),
            Some("disk4")
        );
        assert_eq!(
            parse_ioreg_disk_by_serial(sample, "data0").as_deref(),
            Some("disk5")
        );
        assert_eq!(parse_ioreg_disk_by_serial(sample, "missing"), None);
    }
}
