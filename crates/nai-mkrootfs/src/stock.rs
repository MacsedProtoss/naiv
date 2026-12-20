//! Offline Stock macOS `Data` volume preparation (`nai image init --variant stock`).
//!
//! Never modifies the sealed SSV `System` volume: mounts only `Data` (RW) and `Preboot` (RO) to:
//! 1. Extract `org.naios.dyld.uuid` from Preboot Cryptex `os.dmg` (if present);
//! 2. Install arm64 `nai-agent` to `/Library/Application Support/nai/nai-agent`;
//! 3. Install `/Library/LaunchDaemons/io.nai.agent.plist` (`root:wheel`, `0644`);
//! 4. Write `/var/db/.AppleSetupDone` + one-shot `/Library/Application Support/nai/firstboot.sh`
//!    and `/Library/LaunchDaemons/io.nai.firstboot.plist` for unattended first-boot convergence.

use crate::apfs::{
    find_container_and_volumes, hdiutil_attach_dmg, hdiutil_attach_raw, hdiutil_detach,
    mount_apfs_ro, mount_apfs_rw, run_cmd, unmount_fsck_and_detach, CleanupGuard,
};
use crate::macho::extract_dyld_uuid;
use crate::templates::{render_stock_firstboot_sh, STOCK_FIRSTBOOT_PLIST, STOCK_NAI_AGENT_PLIST};
use anyhow::{anyhow, Context, Result};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct StockPrepareArgs {
    /// Path to `root.raw` (on host) OR raw block device `/dev/diskN` (inside Builder VM).
    pub root_disk: PathBuf,
    /// When `true`, `root_disk` is already a `/dev/diskN` block device attached by VMM (skip `hdiutil`).
    pub is_block_dev: bool,
    /// Path to arm64 `nai-agent` binary to inject (ignored when `inject_agent == false`).
    pub agent_bin: Option<PathBuf>,
    pub inject_agent: bool,
    pub user: String,
    pub password: String,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct StockPrepareResult {
    pub dyld_uuid: Option<String>,
    pub os_version: Option<String>,
    pub os_build: Option<String>,
}

fn chown_root(path: &Path) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            libc::lchown(c.as_ptr(), 0, 0);
        }
    }
}

/// Extract `org.naios.dyld.uuid` by locating `dyld_shared_cache_arm64e` inside a mounted Preboot
/// volume (checking unpacked `Cryptexes/OS` first, then read-only `os.dmg`).
pub fn extract_dyld_uuid_from_preboot(
    preboot_mp: &Path,
    work_mnt: &Path,
    guard: &CleanupGuard,
) -> Option<String> {
    let unpacked = preboot_mp.join("Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e");
    if unpacked.is_file() {
        if let Ok(u) = extract_dyld_uuid(&unpacked) {
            return Some(u);
        }
    }
    let os_dmg = find_os_dmg(preboot_mp)?;
    let (os_dev, os_vol) = hdiutil_attach_dmg(&os_dmg, guard).ok()?;
    let mp = work_mnt.join("dyld_probe_osdmg");
    let uuid = if mount_apfs_ro(&os_vol, &mp, guard).is_ok() {
        let res = extract_dyld_uuid(&mp.join("System/Library/dyld/dyld_shared_cache_arm64e")).ok();
        let _ = Command::new("umount").args(["-f"]).arg(&mp).output();
        guard.unregister_mount(&mp);
        res
    } else {
        None
    };
    let _ = hdiutil_detach(&os_dev, true, 3, guard);
    uuid
}

pub fn find_os_dmg(preboot_root: &Path) -> Option<PathBuf> {
    let mut stack = vec![preboot_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).ok()?;
        for ent in entries.flatten() {
            let p = ent.path();
            if p.file_name().and_then(|n| n.to_str()) == Some("os.dmg") && p.is_file() {
                return Some(p);
            }
            if let Ok(md) = ent.metadata() {
                if md.is_dir() && !p.to_string_lossy().contains("Cryptexes/OS") {
                    stack.push(p);
                }
            }
        }
    }
    None
}

/// Prepare a freshly installed Stock macOS `root.raw` (preserving SSV/SIP 100% intact).
pub fn prepare_stock_raw(args: &StockPrepareArgs) -> Result<StockPrepareResult> {
    let guard = CleanupGuard::new();
    let work_dir = tempfile::tempdir().context("create stock prepare tempdir")?;
    let work_mnt = work_dir.path();

    let (whole_dev, detach_dev) = if args.is_block_dev {
        let resolved = crate::apfs::resolve_block_dev_spec(&args.root_disk)?;
        (resolved, None)
    } else {
        let d = hdiutil_attach_raw(&args.root_disk, false, &guard)?;
        (d.clone(), Some(d))
    };

    let (container, roles, _) = find_container_and_volumes(&whole_dev, "Apple_APFS")?;
    let data_dev = roles
        .get("Data")
        .ok_or_else(|| anyhow!("APFS Data volume not found on {whole_dev}"))?
        .clone();
    let data_mp = work_mnt.join("data");
    mount_apfs_rw(&data_dev, &data_mp, &guard)?;

    let mut mounted_mps = vec![data_mp.clone()];
    let mut dyld_uuid: Option<String> = None;
    let mut os_version: Option<String> = None;
    let mut os_build: Option<String> = None;

    // Read OS version / build from System volume (RO) if available, and dyld UUID from Preboot (RO).
    if let Some(sys_dev) = roles.get("System") {
        let sys_mp = work_mnt.join("sys_ro");
        if mount_apfs_ro(sys_dev, &sys_mp, &guard).is_ok() {
            mounted_mps.push(sys_mp.clone());
            let sv_p = sys_mp.join("System/Library/CoreServices/SystemVersion.plist");
            if let Ok(plist::Value::Dictionary(d)) = plist::from_file::<_, plist::Value>(&sv_p) {
                os_version = d
                    .get("ProductVersion")
                    .and_then(|v| v.as_string())
                    .map(str::to_string);
                os_build = d
                    .get("ProductBuildVersion")
                    .and_then(|v| v.as_string())
                    .map(str::to_string);
            }
        }
    }
    if let Some(pb_dev) = roles.get("Preboot") {
        let pb_mp = work_mnt.join("preboot_ro");
        if mount_apfs_ro(pb_dev, &pb_mp, &guard).is_ok() {
            mounted_mps.push(pb_mp.clone());
            dyld_uuid = extract_dyld_uuid_from_preboot(&pb_mp, work_mnt, &guard);
        }
    }

    if args.inject_agent {
        let agent_src = args
            .agent_bin
            .as_ref()
            .ok_or_else(|| anyhow!("inject_agent=true requires agent_bin path"))?;
        let support_dir = data_mp.join("Library/Application Support/nai");
        let ld_dir = data_mp.join("Library/LaunchDaemons");
        let var_db = data_mp.join("private/var/db");
        fs::create_dir_all(&support_dir)?;
        fs::create_dir_all(&ld_dir)?;
        fs::create_dir_all(&var_db)?;
        chown_root(&support_dir);
        chown_root(&ld_dir);

        // 1. Copy arm64 `nai-agent` data-only (avoiding virtio-fs xattr EPERM) & fix any nix-store libiconv.
        let dst_agent = support_dir.join("nai-agent");
        {
            let mut r = fs::File::open(agent_src)
                .with_context(|| format!("open nai-agent '{}'", agent_src.display()))?;
            let mut w = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&dst_agent)
                .with_context(|| format!("create nai-agent '{}'", dst_agent.display()))?;
            std::io::copy(&mut r, &mut w)?;
        }
        fs::set_permissions(&dst_agent, fs::Permissions::from_mode(0o755))?;
        relink_nix_libiconv_if_needed(&dst_agent);
        chown_root(&dst_agent);

        // 2. Write io.nai.agent.plist (`root:wheel`, 0644)
        let agent_plist = ld_dir.join("io.nai.agent.plist");
        fs::write(&agent_plist, STOCK_NAI_AGENT_PLIST)?;
        fs::set_permissions(&agent_plist, fs::Permissions::from_mode(0o644))?;
        chown_root(&agent_plist);

        // 3. Write /var/db/.AppleSetupDone + unattended firstboot.sh + LaunchDaemon
        let setup_done = var_db.join(".AppleSetupDone");
        fs::write(&setup_done, b"")?;
        chown_root(&setup_done);

        let fb_sh = support_dir.join("firstboot.sh");
        fs::write(&fb_sh, render_stock_firstboot_sh(&args.user, &args.password))?;
        fs::set_permissions(&fb_sh, fs::Permissions::from_mode(0o755))?;
        chown_root(&fb_sh);

        let fb_plist = ld_dir.join("io.nai.firstboot.plist");
        fs::write(&fb_plist, STOCK_FIRSTBOOT_PLIST)?;
        fs::set_permissions(&fb_plist, fs::Permissions::from_mode(0o644))?;
        chown_root(&fb_plist);
    }

    unmount_fsck_and_detach(&mounted_mps, &container, detach_dev.as_deref(), &guard)?;
    Ok(StockPrepareResult {
        dyld_uuid,
        os_version,
        os_build,
    })
}

/// If `bin` links a host `/nix/store/.../libiconv.2.dylib`, rewrite it to `/usr/lib/libiconv.2.dylib`
/// and ad-hoc re-sign so it executes cleanly inside any macOS guest.
pub(crate) fn relink_nix_libiconv_if_needed(bin: &Path) {
    let bin_s = bin.to_string_lossy();
    let Ok(out) = Command::new("otool").args(["-L", &bin_s]).output() else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(tok) = line.trim().split_whitespace().next() {
            if tok.starts_with("/nix/store/") && tok.ends_with("libiconv.2.dylib") {
                if run_cmd(
                    "install_name_tool",
                    &["-change", tok, "/usr/lib/libiconv.2.dylib", &bin_s],
                )
                .is_ok()
                {
                    let _ = Command::new("codesign")
                        .args(["--force", "--sign", "-", &bin_s])
                        .output();
                }
                break;
            }
        }
    }
}
