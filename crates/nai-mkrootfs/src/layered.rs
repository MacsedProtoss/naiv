//! Minimal `layered` macOS rootfs builder (Layer 0 `preboot` + Layer 1 `core` + optional Layer 2 `gui`).
//!
//! Pure-Rust migration of `tools/naios_mkrootfs/builders.py::build_layered` + `staging.py`,
//! supporting both:
//! - Host direct execution (`raw_only: false`: writes APFS raw disks + imports OverlayBD via `nai-storage`)
//! - Rootless Builder VM execution (`raw_only: true`: writes APFS directly on `virtio-blk` / work `.raw`
//!   disks inside Guest root, leaving OverlayBD compression to the host with full CPU + `F_LOG2PHYS_EXT`).

use crate::apfs::{
    create_sparse_gpt_disk, find_container_and_volumes, format_fresh_apfs_volumes,
    hdiutil_attach_dmg, hdiutil_attach_raw, hdiutil_detach, mount_apfs_ro, mount_apfs_rw, run_cmd,
    set_gpt_p1_type_guid, sparse_copy_range, unmount_fsck_and_detach, CleanupGuard,
    GPT_TYPE_APPLE_APFS_ISC, GPT_TYPE_BASIC_DATA, ISC_P1_LEN, ISC_P1_OFF,
};
use crate::config::{
    launchd_allow_exact_set, CORE_FILESYSTEMS, CORE_SYSLIB_EXCLUDES, CORE_SYSLIB_SUBS,
    CRYPTEX_CURRENT_FILES, GUI_CORESERVICES_EXCLUDES, GUI_DRIVER_EXTENSIONS,
    GUI_EXTRA_LIBEXEC_BINS, GUI_FONT_PATTERNS, GUI_FRAMEWORKS_EXCLUDES, GUI_HID_PLUGINS,
    GUI_LIBEXEC_ALLOW, GUI_METAL_EXTENSIONS, GUI_PRIVATEFRAMEWORKS_EXCLUDES,
    GUI_REMOVE_LAUNCHD_PLISTS, GUI_RESTORE_PRIVATEFRAMEWORKS, GUI_SUPPORT_SUBS, LIBEXEC_ALLOW,
    USR_CORE_EXCLUDES, USR_CORE_ONLY_EXCLUDES,
};
use crate::fs::{copy_tree, cow_clone_file, symlink_force, CopyOpts};
use crate::gui_provision::provision_gui_data;
use crate::macho::extract_dyld_uuid;
use crate::stock::{find_os_dmg, relink_nix_libiconv_if_needed};
use crate::templates::{
    COM_NAIOS_AGENT_PLIST, NAI_INIT_SH, NAI_NETINIT_C, NAI_NETINIT_ENTITLEMENTS, RC_SERVER_CORE,
    RC_SERVER_GUI,
};
use anyhow::{anyhow, bail, Context, Result};
use globset::Glob;
use plist::{Dictionary, Value};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct LayeredBuildArgs {
    /// Source installed macOS disk image (`.raw`/`.img`) OR `/dev/diskN` when `source_is_block_dev == true`.
    /// Ignored when `source_live_root == true` (reads directly from Guest `/`, `/System/Volumes/Data`,
    /// `/System/Volumes/Preboot`, and root disk's `p1` ISC partition with zero 64 GiB raw export!).
    pub source_img: PathBuf,
    pub source_is_block_dev: bool,
    pub source_live_root: bool,
    pub out_dir: PathBuf,
    pub os_tag: String,
    pub virtual_size_gib: u64,
    /// When `true`, also produce Layer 2 (`gui`) on top of `preboot + core`.
    pub with_gui: bool,
    /// Strip x86_64/Rosetta from Cryptexes and Fat Mach-O binaries (default `true`).
    pub strip_rosetta: bool,
    /// Path to arm64 `nai-agent` binary to embed in Layer 1 (`core`).
    pub agent_bin: PathBuf,
    /// Optional pre-compiled & signed `nai-netinit` binary (avoids requiring `clang` inside Builder VM).
    pub netinit_bin: Option<PathBuf>,
    pub gui_user: String,
    pub gui_password: String,
    /// Compression algorithm for OverlayBD layers (`"zstd"`).
    pub compression: String,
    /// Stop after producing `fsck_apfs`-verified `.raw` disks (for Builder VM or sudo handoff).
    pub raw_only: bool,
    /// Keep `.raw` intermediate files after OverlayBD import.
    pub keep_raw: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LayeredBuildResult {
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub dyld_uuid: Option<String>,
    pub preboot_raw: Option<PathBuf>,
    pub core_raw: Option<PathBuf>,
    pub gui_raw: Option<PathBuf>,
    pub preboot_obd: Option<PathBuf>,
    pub core_obd: Option<PathBuf>,
    pub gui_obd: Option<PathBuf>,
    pub virtual_size_bytes: u64,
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

fn find_uuid_dir(preboot_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(preboot_root).ok()?;
    for ent in entries.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        if s.len() == 36 && s.chars().filter(|&c| c == '-').count() == 4 {
            let p = ent.path();
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

fn unpack_cryptexes_no_rosetta(
    src_cx: &Path,
    dst_preboot: &Path,
    work_mnt: &Path,
    is_root: bool,
    guard: &CleanupGuard,
) -> Result<Option<String>> {
    let os_dmg = src_cx.join("os.dmg");
    if !os_dmg.is_file() {
        bail!(
            "--strip-rosetta expected os.dmg at '{}', but it was not found",
            os_dmg.display()
        );
    }

    let copy_opts = CopyOpts {
        is_root,
        force_root_owner: true,
        ..Default::default()
    };

    // Unpack os.dmg (arm64e only)
    let src_osdmg_mp = work_mnt.join("src_osdmg");
    let (os_dev, os_vol) = hdiutil_attach_dmg(&os_dmg, guard)?;
    mount_apfs_ro(&os_vol, &src_osdmg_mp, guard)?;

    let os_dst = dst_preboot.join("Cryptexes/OS");
    fs::create_dir_all(os_dst.join("System/Library/dyld"))?;
    for d in [
        "usr",
        "System/Library/CoreServices",
        "System/Library/Frameworks",
        "System/Library/PrivateFrameworks",
        "System/iOSSupport",
    ] {
        let src_d = src_osdmg_mp.join(d);
        if src_d.is_dir() {
            copy_tree(&src_d, &os_dst.join(d), &copy_opts)?;
        }
    }

    for rel_dyld in ["System/Library/dyld", "System/DriverKit/System/Library/dyld"] {
        let sdir = src_osdmg_mp.join(rel_dyld);
        if sdir.is_dir() {
            let ddir = os_dst.join(rel_dyld);
            fs::create_dir_all(&ddir)?;
            for ent in fs::read_dir(&sdir)?.flatten() {
                let name = ent.file_name();
                if name
                    .to_string_lossy()
                    .starts_with("dyld_shared_cache_arm64e")
                {
                    copy_tree(&ent.path(), &ddir.join(&name), &copy_opts)?;
                }
            }
        }
    }

    let _ = Command::new("umount").args(["-f"]).arg(&src_osdmg_mp).output();
    guard.unregister_mount(&src_osdmg_mp);
    hdiutil_detach(&os_dev, true, 3, guard)?;

    // Unpack optional app.dmg
    let app_dmg = src_cx.join("app.dmg");
    if app_dmg.is_file() {
        let src_appdmg_mp = work_mnt.join("src_appdmg");
        let (app_dev, app_vol) = hdiutil_attach_dmg(&app_dmg, guard)?;
        mount_apfs_ro(&app_vol, &src_appdmg_mp, guard)?;
        copy_tree(&src_appdmg_mp, &dst_preboot.join("Cryptexes/App"), &copy_opts)?;
        let _ = Command::new("umount").args(["-f"]).arg(&src_appdmg_mp).output();
        guard.unregister_mount(&src_appdmg_mp);
        hdiutil_detach(&app_dev, true, 3, guard)?;
    }

    let dyld_cache = os_dst.join("System/Library/dyld/dyld_shared_cache_arm64e");
    if !dyld_cache.is_file() {
        bail!(
            "failed to populate '{}'",
            dyld_cache.display()
        );
    }
    let dyld_uuid = extract_dyld_uuid(&dyld_cache).ok();

    if is_root {
        for rel in [
            "Cryptexes",
            "Cryptexes/OS",
            "Cryptexes/App",
            "Cryptexes/OS/System",
            "Cryptexes/OS/System/Library",
            "Cryptexes/OS/System/Library/dyld",
        ] {
            let p = dst_preboot.join(rel);
            if p.exists() {
                chown_root(&p);
            }
        }
    }
    Ok(dyld_uuid)
}

fn stage_preboot_from_source(
    src_preboot: &Path,
    dst_preboot: &Path,
    work_mnt: &Path,
    dst_vg_uuid: &str,
    is_root: bool,
    strip_rosetta: bool,
    guard: &CleanupGuard,
) -> Result<(String, Option<String>)> {
    let uuid_dir =
        find_uuid_dir(src_preboot).ok_or_else(|| anyhow!("source Preboot UUID dir not found"))?;
    let src_uuid = uuid_dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    fs::create_dir_all(dst_preboot.join(dst_vg_uuid))?;
    for d in [
        "Cryptexes/OS",
        "Cryptexes/App",
        "Cryptexes/ExclaveOS",
        "Cryptexes/Rosetta",
        "Cryptexes/Incoming/OS",
        "Cryptexes/Incoming/App",
        "com.apple.security.cryptexd",
    ] {
        fs::create_dir_all(dst_preboot.join(d))?;
    }

    let copy_opts = CopyOpts {
        is_root,
        ..Default::default()
    };
    if uuid_dir.join("boot").is_dir() {
        copy_tree(
            &uuid_dir.join("boot"),
            &dst_preboot.join(dst_vg_uuid).join("boot"),
            &copy_opts,
        )?;
    }
    if uuid_dir.join("System").is_dir() {
        copy_tree(
            &uuid_dir.join("System"),
            &dst_preboot.join(dst_vg_uuid).join("System"),
            &copy_opts,
        )?;
    }

    let src_cx = uuid_dir.join("cryptex1/current");
    let dyld_uuid = if strip_rosetta {
        unpack_cryptexes_no_rosetta(&src_cx, dst_preboot, work_mnt, is_root, guard)?
    } else if src_cx.is_dir() {
        let dst_cx = dst_preboot.join(dst_vg_uuid).join("cryptex1/current");
        fs::create_dir_all(&dst_cx)?;
        for fn_name in CRYPTEX_CURRENT_FILES {
            let sp = src_cx.join(fn_name);
            if sp.exists() {
                cow_clone_file(&sp, &dst_cx.join(fn_name))?;
            }
        }
        let os_dmg_dst = dst_cx.join("os.dmg");
        let os_clone_dst = dst_cx.join("os.clone.dmg");
        if os_dmg_dst.is_file() && !os_clone_dst.exists() {
            cow_clone_file(&os_dmg_dst, &os_clone_dst)?;
        }
        for ent in fs::read_dir(&src_cx)?.flatten() {
            let name = ent.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("apticket") && s.ends_with(".im4m") {
                fs::copy(ent.path(), dst_cx.join(&name))?;
            }
        }
        crate::stock::extract_dyld_uuid_from_preboot(src_preboot, work_mnt, guard)
    } else {
        None
    };

    Ok((src_uuid, dyld_uuid))
}

fn finalize_isc_partition(
    preboot_raw: &Path,
    source_img: &Path,
    source_isc_offset: u64,
    src_uuid: &str,
    dst_vg_uuid: &str,
    work_mnt: &Path,
    is_root: bool,
    guard: &CleanupGuard,
) -> Result<()> {
    // Copy raw p1 ISC bytes (either offset `ISC_P1_OFF` of a whole disk, or offset 0 of `/dev/rdiskNs1`).
    if source_isc_offset == 0 {
        let mut src = fs::File::open(source_img)
            .with_context(|| format!("open ISC source '{}'", source_img.display()))?;
        let mut dst = fs::OpenOptions::new().read(true).write(true).open(preboot_raw)?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut rem = ISC_P1_LEN;
        let mut cur = ISC_P1_OFF;
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            let n = std::io::Read::read(&mut src, &mut buf[..want])?;
            if n == 0 {
                break;
            }
            if buf[..n].iter().any(|&b| b != 0) {
                std::io::Seek::seek(&mut dst, std::io::SeekFrom::Start(cur))?;
                std::io::Write::write_all(&mut dst, &buf[..n])?;
            }
            cur += n as u64;
            rem -= n as u64;
        }
    } else {
        sparse_copy_range(source_img, preboot_raw, source_isc_offset, ISC_P1_LEN)?;
    }
    set_gpt_p1_type_guid(preboot_raw, GPT_TYPE_APPLE_APFS_ISC)?;

    let attached = hdiutil_attach_raw(preboot_raw, false, guard)?;
    let (isc_cont, isc_roles, _) = find_container_and_volumes(&attached, "Apple_APFS_ISC")?;
    let isc_vol = isc_roles
        .get("Preboot")
        .or_else(|| isc_roles.values().next())
        .ok_or_else(|| anyhow!("no volume found inside Apple_APFS_ISC ({isc_cont})"))?
        .clone();
    let isc_mp = work_mnt.join("dst_isc_l0");
    mount_apfs_rw(&isc_vol, &isc_mp, guard)?;

    let old_dir = isc_mp.join(src_uuid);
    let new_dir = isc_mp.join(dst_vg_uuid);
    if old_dir.is_dir() && src_uuid != dst_vg_uuid {
        copy_tree(
            &old_dir,
            &new_dir,
            &CopyOpts {
                is_root,
                ..Default::default()
            },
        )?;
    }

    unmount_fsck_and_detach(&[isc_mp], &isc_cont, Some(&attached), guard)?;
    Ok(())
}

/// Find the live Guest root physical disk's `Apple_APFS_ISC` partition raw device (e.g. `/dev/rdisk0s1`).
fn find_live_root_isc_rdev() -> Result<PathBuf> {
    let out = run_cmd("ioreg", &["-a", "-r", "-c", "IOMedia", "-l"])?;
    let val: Value = plist::from_bytes(&out.stdout).context("parse ioreg IOMedia plist")?;
    let roots = val.as_array().cloned().unwrap_or_default();
    let mut stack: Vec<&Value> = roots.iter().collect();
    while let Some(cur) = stack.pop() {
        if let Some(d) = cur.as_dictionary() {
            let content = d.get("Content").and_then(|v| v.as_string()).unwrap_or("");
            if content == GPT_TYPE_APPLE_APFS_ISC {
                if let Some(bsd) = d.get("BSD Name").and_then(|v| v.as_string()) {
                    return Ok(PathBuf::from(format!("/dev/r{bsd}")));
                }
            }
            if let Some(ch) = d
                .get("IORegistryEntryChildren")
                .and_then(|v| v.as_array())
            {
                stack.extend(ch.iter());
            }
        }
    }
    bail!("could not locate live root Apple_APFS_ISC partition in IORegistry")
}

fn merge_os_cryptex_into_sys(
    src_preboot: &Path,
    dst_sys: &Path,
    cached_os_root: Option<&Path>,
    merge_dirs: &[&str],
    create_dyld_symlinks: bool,
    is_root: bool,
    work_mnt: &Path,
    guard: &CleanupGuard,
) -> Result<()> {
    let opts = CopyOpts {
        is_root,
        skip_existing: true,
        no_clobber_symlinks: true,
        ..Default::default()
    };
    if let Some(root) = cached_os_root.filter(|p| p.is_dir()) {
        for &d in merge_dirs {
            let sd = root.join(d);
            if sd.is_dir() {
                copy_tree(&sd, &dst_sys.join(d), &opts)?;
            }
        }
    } else if let Some(os_dmg) = find_os_dmg(src_preboot) {
        let mp = work_mnt.join("osdmg_merge");
        let (os_dev, os_vol) = hdiutil_attach_dmg(&os_dmg, guard)?;
        mount_apfs_ro(&os_vol, &mp, guard)?;
        for &d in merge_dirs {
            let sd = mp.join(d);
            if sd.is_dir() {
                copy_tree(&sd, &dst_sys.join(d), &opts)?;
            }
        }
        let _ = Command::new("umount").args(["-f"]).arg(&mp).output();
        guard.unregister_mount(&mp);
        hdiutil_detach(&os_dev, true, 3, guard)?;
    }

    if create_dyld_symlinks {
        symlink_force(
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
            &dst_sys.join("System/Library/dyld"),
        )?;
        symlink_force(
            "/System/Volumes/Preboot/Cryptexes/OS/System/DriverKit/System/Library/dyld",
            &dst_sys.join("System/DriverKit/System/Library/dyld"),
        )?;
    }
    Ok(())
}

fn copy_binary_data_only(src: &Path, dst: &Path) -> Result<()> {
    let mut reader = fs::File::open(src)
        .with_context(|| format!("open binary '{}'", src.display()))?;
    let mut writer = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst)
        .with_context(|| format!("create binary '{}'", dst.display()))?;
    std::io::copy(&mut reader, &mut writer).with_context(|| {
        format!(
            "copy binary data '{}' -> '{}'",
            src.display(),
            dst.display()
        )
    })?;
    Ok(())
}

fn install_agent_bootstrap(
    agent_bin: &Path,
    netinit_bin: Option<&Path>,
    work_mnt: &Path,
    dst_sys: &Path,
    dst_data: &Path,
    is_gui: bool,
    install_binaries: bool,
) -> Result<()> {
    if install_binaries {
        let usr_bin = dst_sys.join("usr/bin");
        fs::create_dir_all(&usr_bin)?;
        let dst_agent = usr_bin.join("nai-agent");
        copy_binary_data_only(agent_bin, &dst_agent)?;
        fs::set_permissions(&dst_agent, fs::Permissions::from_mode(0o755))?;
        relink_nix_libiconv_if_needed(&dst_agent);
        chown_root(&dst_agent);

        let dst_netinit = usr_bin.join("nai-netinit");
        if let Some(prebuilt) = netinit_bin.filter(|p| p.is_file()) {
            copy_binary_data_only(prebuilt, &dst_netinit)?;
            fs::set_permissions(&dst_netinit, fs::Permissions::from_mode(0o755))?;
            chown_root(&dst_netinit);
        } else {
            // Fallback: compile on the fly if clang is available on host.
            let c_path = work_mnt.join("nai-netinit.c");
            let ent_path = work_mnt.join("nai-netinit.entitlements");
            fs::write(&c_path, NAI_NETINIT_C)?;
            fs::write(&ent_path, NAI_NETINIT_ENTITLEMENTS)?;
            let c_s = c_path.to_string_lossy();
            let o_s = dst_netinit.to_string_lossy();
            let e_s = ent_path.to_string_lossy();
            run_cmd(
                "clang",
                &[
                    "-O2",
                    "-arch",
                    "arm64",
                    &c_s,
                    "-framework",
                    "IOKit",
                    "-framework",
                    "CoreFoundation",
                    "-o",
                    &o_s,
                ],
            )?;
            run_cmd("codesign", &["-f", "-s", "-", "--entitlements", &e_s, &o_s])?;
            fs::set_permissions(&dst_netinit, fs::Permissions::from_mode(0o755))?;
            chown_root(&dst_netinit);
        }

        let init_sh = usr_bin.join("nai-init.sh");
        fs::write(&init_sh, NAI_INIT_SH)?;
        fs::set_permissions(&init_sh, fs::Permissions::from_mode(0o755))?;
        chown_root(&init_sh);
    }

    fs::create_dir_all(dst_data.join("private/etc"))?;
    let rc_server = dst_data.join("private/etc/rc.server");
    if is_gui {
        fs::write(&rc_server, RC_SERVER_GUI)?;
        for rel in GUI_REMOVE_LAUNCHD_PLISTS {
            let p = dst_sys.join(rel);
            if p.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&p);
            }
        }
        let ld_dir = dst_sys.join("System/Library/LaunchDaemons");
        fs::create_dir_all(&ld_dir)?;
        let ap = ld_dir.join("com.naios.agent.plist");
        fs::write(&ap, COM_NAIOS_AGENT_PLIST)?;
        fs::set_permissions(&ap, fs::Permissions::from_mode(0o644))?;
        chown_root(&ap);
    } else {
        fs::write(&rc_server, RC_SERVER_CORE)?;
    }
    fs::set_permissions(&rc_server, fs::Permissions::from_mode(0o755))?;
    chown_root(&rc_server);
    Ok(())
}

fn setup_system_symlinks(src_sys: &Path, dst_sys: &Path, is_gui: bool) -> Result<()> {
    for req in ["sbin/launchd", "usr/lib/dyld"] {
        if !dst_sys.join(req).is_file() {
            bail!("required binary missing from staged System volume: {req}");
        }
    }
    for link in ["etc", "tmp", "var"] {
        let src_l = src_sys.join(link);
        if let Ok(target) = fs::read_link(&src_l) {
            symlink_force(&target.to_string_lossy(), &dst_sys.join(link))?;
        }
    }
    for d in [
        "cores",
        "dev",
        "pkg",
        "private",
        "System/Volumes/Data",
        "System/Volumes/Preboot",
        "System/Volumes/VM",
        "System/Volumes/Hardware",
        "System/Volumes/xarts",
        "System/Volumes/iSCPreboot",
    ] {
        fs::create_dir_all(dst_sys.join(d))?;
    }
    if !is_gui {
        for (target, link) in [
            ("/System/Volumes/Data/private/var", "private/var"),
            ("/System/Volumes/Data/private/etc", "private/etc"),
            ("/System/Volumes/Data/private/tmp", "private/tmp"),
            ("/System/Volumes/Data/Applications", "Applications"),
            ("/System/Volumes/Data/Library", "Library"),
            ("/System/Volumes/Data/Users", "Users"),
        ] {
            symlink_force(target, &dst_sys.join(link))?;
        }
    }
    for (target, link) in [
        ("/System/Volumes/Data/Volumes", "Volumes"),
        ("/System/Volumes/Data/opt", "opt"),
        ("/System/Volumes/Data/usr/local", "usr/local"),
    ] {
        symlink_force(target, &dst_sys.join(link))?;
    }
    Ok(())
}

fn stage_core_system(
    src_sys: &Path,
    dst_sys: &Path,
    is_root: bool,
    strip_x86_64: bool,
) -> Result<usize> {
    let mut stripped = 0usize;
    for rel in [
        "usr/libexec",
        "System/Library/Filesystems",
        "System/Cryptexes",
    ] {
        fs::create_dir_all(dst_sys.join(rel))?;
    }
    copy_tree(
        &src_sys.join("System/Cryptexes"),
        &dst_sys.join("System/Cryptexes"),
        &CopyOpts {
            is_root,
            ..Default::default()
        },
    )?;

    let bin_opts = CopyOpts {
        is_root,
        strip_x86_64,
        ..Default::default()
    };
    for d in ["bin", "sbin"] {
        stripped += copy_tree(&src_sys.join(d), &dst_sys.join(d), &bin_opts)?;
    }

    let mut usr_excludes: Vec<&str> = USR_CORE_EXCLUDES.to_vec();
    usr_excludes.extend_from_slice(USR_CORE_ONLY_EXCLUDES);
    stripped += copy_tree(
        &src_sys.join("usr"),
        &dst_sys.join("usr"),
        &CopyOpts {
            is_root,
            excludes: &usr_excludes,
            strip_x86_64,
            ..Default::default()
        },
    )?;

    for item in LIBEXEC_ALLOW {
        let sp = src_sys.join("usr/libexec").join(item);
        if sp.symlink_metadata().is_ok() {
            stripped += copy_tree(&sp, &dst_sys.join("usr/libexec").join(item), &bin_opts)?;
        }
    }

    let syslib_opts = CopyOpts {
        is_root,
        excludes: CORE_SYSLIB_EXCLUDES,
        ..Default::default()
    };
    for sub in CORE_SYSLIB_SUBS {
        let sp = src_sys.join("System/Library").join(sub);
        if sp.symlink_metadata().is_ok() {
            copy_tree(&sp, &dst_sys.join("System/Library").join(sub), &syslib_opts)?;
        }
    }
    for fs_name in CORE_FILESYSTEMS {
        let sp = src_sys.join("System/Library/Filesystems").join(fs_name);
        if sp.symlink_metadata().is_ok() {
            copy_tree(
                &sp,
                &dst_sys.join("System/Library/Filesystems").join(fs_name),
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            )?;
        }
    }
    Ok(stripped)
}

fn stage_base_data(src_data: &Path, dst_data: &Path, is_root: bool) -> Result<()> {
    for d in [
        "private/etc",
        "private/var/db/timezone",
        "private/var/run",
        "private/var/tmp",
        "private/var/log/com.apple.xpc.launchd",
        "private/tmp",
        "Library/LaunchDaemons",
        "Library/Preferences",
        "Users/admin",
        "Volumes",
        "Applications",
        "opt",
        "usr/local",
    ] {
        fs::create_dir_all(dst_data.join(d))?;
    }
    for (rel, ex) in [
        ("private/etc", &["rc.server"][..]),
        ("private/var/db/dslocal", &[][..]),
        ("Users/admin/.ssh", &[][..]),
    ] {
        let s = src_data.join(rel);
        if s.is_dir() {
            copy_tree(
                &s,
                &dst_data.join(rel),
                &CopyOpts {
                    is_root,
                    excludes: ex,
                    ..Default::default()
                },
            )?;
        }
    }
    Ok(())
}

fn stage_gui_layer2(
    src_sys: &Path,
    dst_sys: &Path,
    dst_data: &Path,
    is_root: bool,
    strip_x86_64: bool,
) -> Result<usize> {
    let mut stripped = 0usize;
    fs::create_dir_all(dst_sys.join("System/Library/Extensions"))?;

    let skip_opts = CopyOpts {
        is_root,
        skip_existing: true,
        ..Default::default()
    };
    for sub in ["usr/share/i18n", "usr/share/locale", "usr/share/langid"] {
        let p = src_sys.join(sub);
        if p.symlink_metadata().is_ok() {
            copy_tree(&p, &dst_sys.join(sub), &skip_opts)?;
        }
    }
    let icu_dir = src_sys.join("usr/share/icu");
    if icu_dir.is_dir() {
        for ent in fs::read_dir(&icu_dir)?.flatten() {
            let n = ent.file_name();
            let ns = n.to_string_lossy();
            if ns.starts_with("icudt") && ns.ends_with(".dat") {
                copy_tree(&ent.path(), &dst_sys.join("usr/share/icu").join(&n), &skip_opts)?;
            }
        }
    }

    let lproj_opts = CopyOpts {
        is_root,
        strip_lproj: true,
        skip_existing: true,
        ..Default::default()
    };
    for ext in GUI_METAL_EXTENSIONS {
        let sp = src_sys.join("System/Library/Extensions").join(ext);
        if sp.symlink_metadata().is_ok() {
            copy_tree(&sp, &dst_sys.join("System/Library/Extensions").join(ext), &lproj_opts)?;
        }
    }
    for sub in GUI_SUPPORT_SUBS {
        let sp = src_sys.join("System/Library").join(sub);
        if sp.symlink_metadata().is_ok() {
            copy_tree(&sp, &dst_sys.join("System/Library").join(sub), &lproj_opts)?;
        }
    }

    copy_tree(
        &src_sys.join("System/Library/CoreServices"),
        &dst_sys.join("System/Library/CoreServices"),
        &CopyOpts {
            is_root,
            excludes: GUI_CORESERVICES_EXCLUDES,
            strip_lproj: true,
            skip_existing: true,
            ..Default::default()
        },
    )?;
    copy_tree(
        &src_sys.join("System/Library/Frameworks"),
        &dst_sys.join("System/Library/Frameworks"),
        &CopyOpts {
            is_root,
            excludes: GUI_FRAMEWORKS_EXCLUDES,
            strip_lproj: true,
            skip_existing: true,
            ..Default::default()
        },
    )?;
    copy_tree(
        &src_sys.join("System/Library/PrivateFrameworks"),
        &dst_sys.join("System/Library/PrivateFrameworks"),
        &CopyOpts {
            is_root,
            excludes: GUI_PRIVATEFRAMEWORKS_EXCLUDES,
            strip_lproj: true,
            skip_existing: true,
            ..Default::default()
        },
    )?;

    for item in GUI_LIBEXEC_ALLOW {
        let sp = src_sys.join("usr/libexec").join(item);
        if sp.symlink_metadata().is_ok() {
            stripped += copy_tree(
                &sp,
                &dst_sys.join("usr/libexec").join(item),
                &CopyOpts {
                    is_root,
                    skip_existing: true,
                    strip_x86_64,
                    ..Default::default()
                },
            )?;
        }
    }
    for pfw in GUI_RESTORE_PRIVATEFRAMEWORKS {
        let sp = src_sys.join("System/Library/PrivateFrameworks").join(pfw);
        if sp.symlink_metadata().is_ok() {
            copy_tree(
                &sp,
                &dst_sys.join("System/Library/PrivateFrameworks").join(pfw),
                &lproj_opts,
            )?;
        }
    }

    // Neutralize Dock first-run app-injection template
    let dock_fixup =
        dst_sys.join("System/Library/CoreServices/Dock.app/Contents/Resources/com.apple.dockfixup.plist");
    if dock_fixup.is_file() {
        if let Ok(Value::Dictionary(mut doc)) = plist::from_file::<_, Value>(&dock_fixup) {
            doc.insert("add-app".to_string(), Value::Array(Vec::new()));
            doc.insert("add-doc".to_string(), Value::Array(Vec::new()));
            let _ = plist::to_file_binary(&dock_fixup, &Value::Dictionary(doc));
        }
    }

    // Fonts
    let fonts_src = src_sys.join("System/Library/Fonts");
    let fonts_dst = dst_sys.join("System/Library/Fonts");
    fs::create_dir_all(&fonts_dst)?;
    if fonts_src.is_dir() {
        let matchers: Vec<globset::GlobMatcher> = GUI_FONT_PATTERNS
            .iter()
            .filter_map(|p| Glob::new(p).ok().map(|g| g.compile_matcher()))
            .collect();
        let mut seen = BTreeSet::new();
        for ent in fs::read_dir(&fonts_src)?.flatten() {
            let n = ent.file_name();
            let ns = n.to_string_lossy().to_string();
            if seen.contains(&ns) {
                continue;
            }
            if matchers.iter().any(|m| m.is_match(&ns)) {
                seen.insert(ns);
                copy_tree(
                    &ent.path(),
                    &fonts_dst.join(&n),
                    &CopyOpts {
                        is_root,
                        ..Default::default()
                    },
                )?;
            }
        }
    }

    // Terminal.app + HID + DriverKit + extra libexec
    let term_src = src_sys.join("System/Applications/Utilities/Terminal.app");
    if term_src.is_dir() {
        copy_tree(
            &term_src,
            &dst_sys.join("System/Applications/Utilities/Terminal.app"),
            &CopyOpts {
                is_root,
                ..Default::default()
            },
        )?;
    }
    copy_tree(
        &src_sys.join("System/Library/HIDPlugins"),
        &dst_sys.join("System/Library/HIDPlugins"),
        &CopyOpts {
            is_root,
            ..Default::default()
        },
    )?;
    for plugin in GUI_HID_PLUGINS {
        let p = src_sys
            .join("System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns")
            .join(plugin);
        if p.is_dir() {
            copy_tree(
                &p,
                &dst_sys
                    .join("System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns")
                    .join(plugin),
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            )?;
        }
    }
    for dext in GUI_DRIVER_EXTENSIONS {
        let p = src_sys.join("System/Library/DriverExtensions").join(dext);
        if p.is_dir() {
            copy_tree(
                &p,
                &dst_sys.join("System/Library/DriverExtensions").join(dext),
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            )?;
        }
    }
    if src_sys.join("System/DriverKit").is_dir() {
        copy_tree(
            &src_sys.join("System/DriverKit"),
            &dst_sys.join("System/DriverKit"),
            &CopyOpts {
                is_root,
                skip_existing: true,
                no_clobber_symlinks: true,
                ..Default::default()
            },
        )?;
    }
    for bin_name in GUI_EXTRA_LIBEXEC_BINS {
        let p = src_sys.join("usr/libexec").join(bin_name);
        if p.is_file() {
            let dst_p = dst_sys.join("usr/libexec").join(bin_name);
            stripped += copy_tree(
                &p,
                &dst_p,
                &CopyOpts {
                    is_root,
                    strip_x86_64,
                    ..Default::default()
                },
            )?;
            let _ = fs::set_permissions(&dst_p, fs::Permissions::from_mode(0o755));
            chown_root(&dst_p);
        }
    }

    // Signed /System/Library/xpc/ & launchd disabled.plist whitelist
    fs::create_dir_all(dst_sys.join("System/Library/xpc"))?;
    fs::create_dir_all(dst_data.join("private/var/db/com.apple.xpc.launchd"))?;
    fs::create_dir_all(dst_data.join("private/var/log/com.apple.xpc.launchd"))?;
    copy_tree(
        &src_sys.join("System/Library/xpc"),
        &dst_sys.join("System/Library/xpc"),
        &skip_opts,
    )?;

    let src_ld = src_sys.join("System/Library/xpc/launchd.plist");
    if src_ld.is_file() {
        let allow = launchd_allow_exact_set();
        if let Ok(Value::Dictionary(doc)) = plist::from_file::<_, Value>(&src_ld) {
            let mut sys_disabled = Dictionary::new();
            let mut u501_disabled = Dictionary::new();
            if let Some(Value::Dictionary(ld)) = doc.get("LaunchDaemons") {
                for (path_key, entry) in ld {
                    let Some(label) = entry
                        .as_dictionary()
                        .and_then(|d| d.get("Label"))
                        .and_then(|v| v.as_string())
                    else {
                        continue;
                    };
                    if !allow.contains(path_key.as_str()) {
                        if path_key.contains("/LaunchDaemons/") {
                            sys_disabled.insert(label.to_string(), Value::Boolean(true));
                        } else {
                            u501_disabled.insert(label.to_string(), Value::Boolean(true));
                        }
                    }
                }
            }
            plist::to_file_xml(
                dst_data.join("private/var/db/com.apple.xpc.launchd/disabled.plist"),
                &Value::Dictionary(sys_disabled),
            )?;
            plist::to_file_xml(
                dst_data.join("private/var/db/com.apple.xpc.launchd/disabled.501.plist"),
                &Value::Dictionary(u501_disabled),
            )?;
        }
    }
    Ok(stripped)
}

fn materialize_data_into_sys(dst_data: &Path, dst_sys: &Path, is_root: bool) -> Result<()> {
    for d in [
        "Library",
        "Users",
        "Applications",
        "private/etc",
        "private/var",
        "private/tmp",
    ] {
        fs::create_dir_all(dst_sys.join(d))?;
        let sd = dst_data.join(d);
        if sd.is_dir() {
            copy_tree(
                &sd,
                &dst_sys.join(d),
                &CopyOpts {
                    is_root,
                    try_clone: true,
                    ..Default::default()
                },
            )?;
        }
    }
    if is_root {
        for d in ["Users/Shared", "private/tmp", "private/var/tmp"] {
            let p = dst_sys.join(d);
            if p.exists() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o1777));
            }
        }
    }
    Ok(())
}

/// Build the layered Minimal macOS OverlayBD stack (`preboot` + `core` [+ `gui`]).
pub fn build_layered(args: &LayeredBuildArgs) -> Result<LayeredBuildResult> {
    let t_total = std::time::Instant::now();
    let is_root = unsafe { libc::geteuid() } == 0;
    fs::create_dir_all(&args.out_dir)?;
    let work_dir = tempfile::tempdir().context("create layered work tempdir")?;
    let work_mnt = work_dir.path();
    let guard = CleanupGuard::new();

    let preboot_raw = args.out_dir.join("work-preboot-base.raw");
    let core_raw = args.out_dir.join("work-core-unsealed.raw");
    let gui_raw = args.out_dir.join("work-gui-unsealed.raw");
    let preboot_obd = args
        .out_dir
        .join(format!("naios-{}-preboot.{}.obd", args.os_tag, args.compression));
    let core_obd = args
        .out_dir
        .join(format!("naios-{}-core.{}.obd", args.os_tag, args.compression));
    let gui_obd = args
        .out_dir
        .join(format!("naios-{}-gui.{}.obd", args.os_tag, args.compression));

    let resolved_source_path = if args.source_live_root {
        PathBuf::from("/")
    } else if args.source_is_block_dev {
        PathBuf::from(crate::apfs::resolve_block_dev_spec(&args.source_img)?)
    } else {
        args.source_img.clone()
    };

    let attach_src = |g: &CleanupGuard| -> Result<(String, Option<String>)> {
        if args.source_is_block_dev {
            let s = resolved_source_path.to_string_lossy().to_string();
            Ok((s, None))
        } else {
            let d = hdiutil_attach_raw(&resolved_source_path, true, g)?;
            Ok((d.clone(), Some(d)))
        }
    };

    // ==================== Layer 0: Preboot + Cryptexes ====================
    let t_l0 = std::time::Instant::now();
    eprintln!("[nai-mkrootfs] Layer 0: building preboot base ({} GiB sparse)...", args.virtual_size_gib);
    let (src_preboot_mp, l0_src_detach, l0_src_mounted) = if args.source_live_root {
        (PathBuf::from("/System/Volumes/Preboot"), None, false)
    } else {
        let (src_dev, src_detach) = attach_src(&guard)?;
        let (_, src_roles, _) = find_container_and_volumes(&src_dev, "Apple_APFS")?;
        let src_preboot = src_roles
            .get("Preboot")
            .ok_or_else(|| anyhow!("source Preboot volume not found"))?
            .clone();
        let mp = work_mnt.join("src_preboot");
        mount_apfs_ro(&src_preboot, &mp, &guard)?;
        (mp, src_detach, true)
    };

    create_sparse_gpt_disk(&preboot_raw, args.virtual_size_gib, true)?;
    let (attached_l0, dst_cont_l0, vols_l0) = format_fresh_apfs_volumes(&preboot_raw, &guard)?;
    let dst_preboot_mp = work_mnt.join("dst_preboot_l0");
    mount_apfs_rw(&vols_l0.preboot_dev, &dst_preboot_mp, &guard)?;

    let (src_uuid, dyld_uuid) = stage_preboot_from_source(
        &src_preboot_mp,
        &dst_preboot_mp,
        work_mnt,
        &vols_l0.volume_group_uuid,
        is_root,
        args.strip_rosetta,
        &guard,
    )?;

    unmount_fsck_and_detach(&[dst_preboot_mp], &dst_cont_l0, Some(&attached_l0), &guard)?;

    if l0_src_mounted {
        let _ = Command::new("umount").args(["-f"]).arg(&src_preboot_mp).output();
        guard.unregister_mount(&src_preboot_mp);
    }
    if let Some(ref sd) = l0_src_detach {
        hdiutil_detach(sd, true, 3, &guard)?;
    }

    let (isc_src_path, isc_src_off) = if args.source_live_root {
        (find_live_root_isc_rdev()?, 0u64)
    } else if args.source_is_block_dev {
        let rdev = resolved_source_path
            .to_string_lossy()
            .replacen("/dev/disk", "/dev/rdisk", 1);
        (PathBuf::from(rdev), ISC_P1_OFF)
    } else {
        (resolved_source_path.clone(), ISC_P1_OFF)
    };

    let t_isc = std::time::Instant::now();
    finalize_isc_partition(
        &preboot_raw,
        &isc_src_path,
        isc_src_off,
        &src_uuid,
        &vols_l0.volume_group_uuid,
        work_mnt,
        is_root,
        &guard,
    )?;
    cow_clone_file(&preboot_raw, &core_raw)?;
    set_gpt_p1_type_guid(&core_raw, GPT_TYPE_BASIC_DATA)?;
    eprintln!(
        "[nai-mkrootfs] [timing] Layer 0 (preboot): {:.2}s (finalize-isc: {:.2}s)",
        t_l0.elapsed().as_secs_f64(),
        t_isc.elapsed().as_secs_f64()
    );

    // ==================== Attach Source ONCE for Layer 1 (+ Layer 2) ====================
    let (src_sys_mp, src_data_mp, l12_src_detach, l12_src_mounted) = if args.source_live_root {
        (
            PathBuf::from("/"),
            PathBuf::from("/System/Volumes/Data"),
            None,
            false,
        )
    } else {
        let (src_dev, src_detach) = attach_src(&guard)?;
        let (_, src_roles, _) = find_container_and_volumes(&src_dev, "Apple_APFS")?;
        let src_sys = src_roles
            .get("System")
            .ok_or_else(|| anyhow!("source System volume not found"))?
            .clone();
        let src_data = src_roles
            .get("Data")
            .ok_or_else(|| anyhow!("source Data volume not found"))?
            .clone();
        let s_mp = work_mnt.join("src_sys");
        let d_mp = work_mnt.join("src_data");
        mount_apfs_ro(&src_sys, &s_mp, &guard)?;
        mount_apfs_ro(&src_data, &d_mp, &guard)?;
        (s_mp, d_mp, src_detach, true)
    };

    let (mut os_version, mut os_build) = (None, None);
    let sv_p = src_sys_mp.join("System/Library/CoreServices/SystemVersion.plist");
    if let Ok(Value::Dictionary(d)) = plist::from_file::<_, Value>(&sv_p) {
        os_version = d
            .get("ProductVersion")
            .and_then(|v| v.as_string())
            .map(str::to_string);
        os_build = d
            .get("ProductBuildVersion")
            .and_then(|v| v.as_string())
            .map(str::to_string);
    }

    // ==================== Layer 1: Headless Core ====================
    let t_l1 = std::time::Instant::now();
    eprintln!("[nai-mkrootfs] Layer 1: streaming headless core directly into APFS...");
    let attached_l1 = hdiutil_attach_raw(&core_raw, false, &guard)?;
    let (dst_cont_l1, dst_roles_l1, _) = find_container_and_volumes(&attached_l1, "Apple_APFS")?;
    let dst_sys_l1 = dst_roles_l1
        .get("System")
        .ok_or_else(|| anyhow!("L1 System volume missing"))?
        .clone();
    let dst_data_l1 = dst_roles_l1
        .get("Data")
        .ok_or_else(|| anyhow!("L1 Data volume missing"))?
        .clone();
    let dst_sys_mp_l1 = work_mnt.join("dst_sys_l1");
    let dst_data_mp_l1 = work_mnt.join("dst_data_l1");
    mount_apfs_rw(&dst_sys_l1, &dst_sys_mp_l1, &guard)?;
    mount_apfs_rw(&dst_data_l1, &dst_data_mp_l1, &guard)?;
    let mut l1_mps = vec![dst_sys_mp_l1.clone(), dst_data_mp_l1.clone()];
    let mut cached_os_l1 = None;
    if args.strip_rosetta {
        if let Some(pb) = dst_roles_l1.get("Preboot") {
            let pb_mp = work_mnt.join("dst_pb_l1_ro");
            mount_apfs_ro(pb, &pb_mp, &guard)?;
            l1_mps.push(pb_mp.clone());
            cached_os_l1 = Some(pb_mp.join("Cryptexes/OS"));
        }
    }

    let thinned_core = stage_core_system(&src_sys_mp, &dst_sys_mp_l1, is_root, args.strip_rosetta)?;
    eprintln!("[nai-mkrootfs] Layer 1: thinned x86_64 from {thinned_core} universal binaries");
    install_agent_bootstrap(
        &args.agent_bin,
        args.netinit_bin.as_deref(),
        work_mnt,
        &dst_sys_mp_l1,
        &dst_data_mp_l1,
        false,
        true,
    )?;
    setup_system_symlinks(&src_sys_mp, &dst_sys_mp_l1, false)?;
    if args.strip_rosetta {
        merge_os_cryptex_into_sys(
            &src_preboot_mp,
            &dst_sys_mp_l1,
            cached_os_l1.as_deref(),
            &["usr/lib", "System/Library/CoreServices"],
            true,
            is_root,
            work_mnt,
            &guard,
        )?;
    }
    stage_base_data(&src_data_mp, &dst_data_mp_l1, is_root)?;
    unmount_fsck_and_detach(&l1_mps, &dst_cont_l1, Some(&attached_l1), &guard)?;
    eprintln!(
        "[nai-mkrootfs] [timing] Layer 1 (core): {:.2}s",
        t_l1.elapsed().as_secs_f64()
    );

    // ==================== Layer 2 (optional): Minimal GUI ====================
    if args.with_gui {
        let t_l2 = std::time::Instant::now();
        eprintln!("[nai-mkrootfs] Layer 2: CoW-cloning core -> gui and streaming GUI userland...");
        cow_clone_file(&core_raw, &gui_raw)?;
        set_gpt_p1_type_guid(&core_raw, GPT_TYPE_APPLE_APFS_ISC)?;

        let attached_l2 = hdiutil_attach_raw(&gui_raw, false, &guard)?;
        let (dst_cont_l2, dst_roles_l2, _) =
            find_container_and_volumes(&attached_l2, "Apple_APFS")?;
        let dst_sys_l2 = dst_roles_l2
            .get("System")
            .ok_or_else(|| anyhow!("L2 System volume missing"))?
            .clone();
        let dst_data_l2 = dst_roles_l2
            .get("Data")
            .ok_or_else(|| anyhow!("L2 Data volume missing"))?
            .clone();
        let dst_sys_mp_l2 = work_mnt.join("dst_sys_l2");
        let dst_data_mp_l2 = work_mnt.join("dst_data_l2");
        mount_apfs_rw(&dst_sys_l2, &dst_sys_mp_l2, &guard)?;
        mount_apfs_rw(&dst_data_l2, &dst_data_mp_l2, &guard)?;
        let mut l2_mps = vec![dst_sys_mp_l2.clone(), dst_data_mp_l2.clone()];
        let mut cached_os_l2 = None;
        if args.strip_rosetta {
            if let Some(pb) = dst_roles_l2.get("Preboot") {
                let pb_mp = work_mnt.join("dst_pb_l2_ro");
                mount_apfs_ro(pb, &pb_mp, &guard)?;
                l2_mps.push(pb_mp.clone());
                cached_os_l2 = Some(pb_mp.join("Cryptexes/OS"));
            }
        }

        // Remove headless symlinks that become real directories on unsealed GUI System
        for rel in [
            "Library",
            "Users",
            "Applications",
            "private/etc",
            "private/var",
            "private/tmp",
        ] {
            let p = dst_sys_mp_l2.join(rel);
            if p.symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                let _ = fs::remove_file(&p);
            }
        }
        for rel in GUI_REMOVE_LAUNCHD_PLISTS {
            let p = dst_sys_mp_l2.join(rel);
            if p.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&p);
            }
        }

        let thinned_gui = stage_gui_layer2(
            &src_sys_mp,
            &dst_sys_mp_l2,
            &dst_data_mp_l2,
            is_root,
            args.strip_rosetta,
        )?;
        eprintln!("[nai-mkrootfs] Layer 2: thinned x86_64 from {thinned_gui} GUI binaries");
        if args.strip_rosetta {
            merge_os_cryptex_into_sys(
                &src_preboot_mp,
                &dst_sys_mp_l2,
                cached_os_l2.as_deref(),
                &[
                    "System/Library/CoreServices",
                    "System/Library/Frameworks",
                    "System/Library/PrivateFrameworks",
                ],
                false,
                is_root,
                work_mnt,
                &guard,
            )?;
        }
        install_agent_bootstrap(
            &args.agent_bin,
            args.netinit_bin.as_deref(),
            work_mnt,
            &dst_sys_mp_l2,
            &dst_data_mp_l2,
            true,
            false,
        )?;
        provision_gui_data(
            &dst_data_mp_l2,
            &dst_sys_mp_l2,
            &args.gui_user,
            &args.gui_password,
            is_root,
        )?;
        materialize_data_into_sys(&dst_data_mp_l2, &dst_sys_mp_l2, is_root)?;
        unmount_fsck_and_detach(&l2_mps, &dst_cont_l2, Some(&attached_l2), &guard)?;
        set_gpt_p1_type_guid(&gui_raw, GPT_TYPE_APPLE_APFS_ISC)?;
        eprintln!(
            "[nai-mkrootfs] [timing] Layer 2 (gui): {:.2}s",
            t_l2.elapsed().as_secs_f64()
        );
    } else {
        // Restore p1 GUID on core_raw before OverlayBD diff import
        set_gpt_p1_type_guid(&core_raw, GPT_TYPE_APPLE_APFS_ISC)?;
    }

    // Release source volumes cleanly (skip when reading live root directly)
    if l12_src_mounted {
        for mp in [&src_data_mp, &src_sys_mp] {
            let _ = Command::new("umount").args(["-f"]).arg(mp).output();
            guard.unregister_mount(mp);
        }
    }
    if let Some(ref sd) = l12_src_detach {
        hdiutil_detach(sd, true, 3, &guard)?;
    }

    let virtual_size_bytes = args.virtual_size_gib * 1024 * 1024 * 1024;
    if args.raw_only {
        return Ok(LayeredBuildResult {
            os_version,
            os_build,
            dyld_uuid,
            preboot_raw: Some(preboot_raw),
            core_raw: Some(core_raw),
            gui_raw: args.with_gui.then_some(gui_raw),
            preboot_obd: None,
            core_obd: None,
            gui_obd: None,
            virtual_size_bytes,
        });
    }

    // ==================== Host-side OverlayBD Import (F_LOG2PHYS_EXT sparse skip) ====================
    eprintln!("[nai-mkrootfs] importing OverlayBD layers into {}...", args.out_dir.display());
    let t_imp0 = std::time::Instant::now();
    nai_storage::import_raw_to_layer(&preboot_raw, &preboot_obd, &args.compression)?;
    eprintln!(
        "[nai-mkrootfs] [timing] import-obd (preboot): {:.2}s",
        t_imp0.elapsed().as_secs_f64()
    );
    // NOTE: `import_raw_diff_to_layer(target_raw, base_raw, dest_obd, compression)` takes TARGET first!
    let t_imp1 = std::time::Instant::now();
    nai_storage::import_raw_diff_to_layer(&core_raw, &preboot_raw, &core_obd, &args.compression)?;
    eprintln!(
        "[nai-mkrootfs] [timing] import-obd-diff (core): {:.2}s",
        t_imp1.elapsed().as_secs_f64()
    );
    let gui_obd_out = if args.with_gui {
        let t_imp2 = std::time::Instant::now();
        nai_storage::import_raw_diff_to_layer(&gui_raw, &core_raw, &gui_obd, &args.compression)?;
        eprintln!(
            "[nai-mkrootfs] [timing] import-obd-diff (gui): {:.2}s",
            t_imp2.elapsed().as_secs_f64()
        );
        Some(gui_obd)
    } else {
        None
    };
    eprintln!(
        "[nai-mkrootfs] [timing] build_layered total: {:.2}s",
        t_total.elapsed().as_secs_f64()
    );

    if !args.keep_raw {
        let _ = fs::remove_file(&preboot_raw);
        let _ = fs::remove_file(&core_raw);
        let _ = fs::remove_file(&gui_raw);
    }

    Ok(LayeredBuildResult {
        os_version,
        os_build,
        dyld_uuid,
        preboot_raw: args.keep_raw.then_some(preboot_raw),
        core_raw: args.keep_raw.then_some(core_raw),
        gui_raw: (args.keep_raw && args.with_gui).then_some(gui_raw),
        preboot_obd: Some(preboot_obd),
        core_obd: Some(core_obd),
        gui_obd: gui_obd_out,
        virtual_size_bytes,
    })
}
