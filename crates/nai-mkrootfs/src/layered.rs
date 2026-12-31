//! Minimal `layered` macOS rootfs builder (Layer 0 `preboot` + Layer 1 `core` + optional Layer 2 `gui`).
//!
//! Pure-Rust migration of `tools/naios_mkrootfs/builders.py::build_layered` + `staging.py`,
//! supporting both:
//! - Host direct execution (`raw_only: false`: writes APFS raw disks + imports OverlayBD via `nai-storage`)
//! - Rootless Builder VM execution (`raw_only: true`: writes APFS directly on `virtio-blk` / work `.raw`
//!   disks inside Guest root, leaving OverlayBD compression to the host with full CPU + `F_LOG2PHYS_EXT`).

use crate::apfs::{
    create_isolated_isc_gpt_disk, create_sparse_gpt_disk, find_container_and_volumes,
    format_fresh_apfs_volumes, format_fresh_apfs_volumes_on_block_dev, hdiutil_attach_dmg,
    hdiutil_attach_raw, hdiutil_detach, mount_apfs_ro, mount_apfs_rw, resolve_block_dev_spec,
    run_cmd, set_gpt_p1_type_guid, sparse_copy_range, unmount_fsck_and_detach,
    write_gpt_to_block_dev, CleanupGuard, GPT_TYPE_APPLE_APFS_ISC, GPT_TYPE_BASIC_DATA, ISC_P1_LEN,
    ISC_P1_OFF,
};
use crate::config::{
    launchd_allow_core_set, launchd_allow_exact_set, CORE_FILESYSTEMS, CORE_SYSLIB_EXCLUDES,
    CORE_SYSLIB_SUBS, CRYPTEX_CURRENT_FILES, GUI_EXTRA_LIBEXEC_BINS, GUI_HID_PLUGINS,
    GUI_LIBEXEC_ALLOW, GUI_METAL_EXTENSIONS, GUI_REMOVE_LAUNCHD_PLISTS,
    GUI_RESTORE_PRIVATEFRAMEWORKS, GUI_SUPPORT_SUBS, LIBEXEC_ALLOW, USR_CORE_ONLY_EXCLUDES,
};
use crate::fs::{copy_tree, cow_clone_file, symlink_force, CopyOpts};
use crate::gui_provision::{provision_core_user, provision_gui_data_with_opts, GuiProvisionOpts};
use crate::launchd_tune::{tune_launchd, LaunchdScope, LaunchdTuneArgs};
use crate::macho::extract_dyld_uuid;
use crate::profile::{FeaturePack, MkrootfsProfile, ProfileBase, ResolvedProfile};
use crate::stock::find_os_dmg;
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
    /// Optional declarative `profile.toml` overriding built-in rules, features, and GUI provisioning.
    pub profile: Option<PathBuf>,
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

    for rel_dyld in [
        "System/Library/dyld",
        "System/DriverKit/System/Library/dyld",
    ] {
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

    let _ = Command::new("umount")
        .args(["-f"])
        .arg(&src_osdmg_mp)
        .output();
    guard.unregister_mount(&src_osdmg_mp);
    hdiutil_detach(&os_dev, true, 3, guard)?;

    // Unpack optional app.dmg
    let app_dmg = src_cx.join("app.dmg");
    if app_dmg.is_file() {
        let src_appdmg_mp = work_mnt.join("src_appdmg");
        let (app_dev, app_vol) = hdiutil_attach_dmg(&app_dmg, guard)?;
        mount_apfs_ro(&app_vol, &src_appdmg_mp, guard)?;
        copy_tree(
            &src_appdmg_mp,
            &dst_preboot.join("Cryptexes/App"),
            &copy_opts,
        )?;
        let _ = Command::new("umount")
            .args(["-f"])
            .arg(&src_appdmg_mp)
            .output();
        guard.unregister_mount(&src_appdmg_mp);
        hdiutil_detach(&app_dev, true, 3, guard)?;
    }

    let dyld_cache = os_dst.join("System/Library/dyld/dyld_shared_cache_arm64e");
    if !dyld_cache.is_file() {
        bail!("failed to populate '{}'", dyld_cache.display());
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
    let src_uuid = uuid_dir.file_name().unwrap().to_string_lossy().to_string();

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

#[allow(clippy::too_many_arguments)]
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
        let mut dst = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(preboot_raw)?;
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
    if new_dir.is_dir() {
        // Protect iSCPreboot/<vg_uuid>/LocalPolicy from macOS `opendirectoryd` (`libbootpolicy`)
        // garbage-collecting the boot policy on GUI auto-login (which otherwise breaks Ambrosia boot).
        let _ = run_cmd(
            "/usr/bin/chflags",
            &["-R", "uchg", &new_dir.to_string_lossy()],
        );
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
            if let Some(ch) = d.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
                stack.extend(ch.iter());
            }
        }
    }
    bail!("could not locate live root Apple_APFS_ISC partition in IORegistry")
}

#[allow(clippy::too_many_arguments)]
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
    let mut reader =
        fs::File::open(src).with_context(|| format!("open binary '{}'", src.display()))?;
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
    _agent_bin: &Path,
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
        // `nai-agent` is injected at runtime via read-only `virtio-fs` (`tag=nai-tools` -> `/opt/nai`),
        // so user images never embed the `nai-agent` binary.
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
    } else {
        fs::write(&rc_server, RC_SERVER_CORE)?;
    }
    let ld_dir = dst_sys.join("System/Library/LaunchDaemons");
    fs::create_dir_all(&ld_dir)?;
    let ap = ld_dir.join("com.naios.agent.plist");
    fs::write(&ap, COM_NAIOS_AGENT_PLIST)?;
    fs::set_permissions(&ap, fs::Permissions::from_mode(0o644))?;
    chown_root(&ap);
    fs::set_permissions(&rc_server, fs::Permissions::from_mode(0o755))?;
    chown_root(&rc_server);
    Ok(())
}

fn setup_system_symlinks(src_sys: &Path, dst_sys: &Path, _is_gui: bool) -> Result<()> {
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
    for d in [
        "private/var",
        "private/etc",
        "private/tmp",
        "Applications",
        "Library",
        "Users",
    ] {
        let p = dst_sys.join(d);
        if p.symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            let _ = fs::remove_file(&p);
        }
        fs::create_dir_all(&p)?;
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
    dst_data: &Path,
    profile: &ResolvedProfile,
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

    let mut usr_excludes_owned: Vec<String> = profile.usr_core_excludes.clone();
    usr_excludes_owned.extend(USR_CORE_ONLY_EXCLUDES.iter().map(|&s| s.to_string()));
    usr_excludes_owned.extend(profile.extra_exclude_globs.iter().cloned());
    let usr_excludes: Vec<&str> = usr_excludes_owned.iter().map(String::as_str).collect();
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

    let mut syslib_ex_owned: Vec<String> = CORE_SYSLIB_EXCLUDES
        .iter()
        .map(|&s| s.to_string())
        .collect();
    syslib_ex_owned.extend(profile.extra_exclude_globs.iter().cloned());
    let syslib_ex: Vec<&str> = syslib_ex_owned.iter().map(String::as_str).collect();
    let syslib_opts = CopyOpts {
        is_root,
        excludes: &syslib_ex,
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
    // Retain minimal UTF-8 locales (~48 KiB) so `tar`, Ruby/Homebrew, Python, and CLI tools work
    // cleanly with `LANG=en_US.UTF-8` / `C.UTF-8` in headless `core`.
    for loc in ["UTF-8", "en_US.UTF-8", "C.UTF-8"] {
        let sp = src_sys.join("usr/share/locale").join(loc);
        if sp.symlink_metadata().is_ok() {
            copy_tree(
                &sp,
                &dst_sys.join("usr/share/locale").join(loc),
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            )?;
        }
    }

    // Stage signed /System/Library/xpc & default-deny launchd disabled.plist whitelist for `core`
    let core_allow = launchd_allow_core_set();
    write_launchd_disabled_plists(src_sys, dst_sys, dst_data, &core_allow, profile, is_root)?;

    // Apply profile extra include_paths & core-level feature packs if base is core/empty
    if profile.base != ProfileBase::BuiltinGui {
        for rel in &profile.extra_include_paths {
            let sp = src_sys.join(rel);
            if sp.symlink_metadata().is_ok() {
                stripped += copy_tree(&sp, &dst_sys.join(rel), &bin_opts)?;
            }
        }
        for pack in &profile.feature_packs {
            let rep =
                apply_feature_to_root(src_sys, dst_sys, dst_data, pack, is_root, strip_x86_64)?;
            stripped += rep.thinned_binaries;
        }
    }
    Ok(stripped)
}

/// Mirror top-level directory skeleton of `src_data/private/var/*` into `dst_data/private/var/*`
/// as empty directories while preserving original mode bits (`0750`, `0555`, `1777`, `0775`, etc.)
/// and ownership (`uid:gid` when `is_root`). Zero data bloat, and automatically stays aligned with
/// future macOS versions without maintaining a hand-coded `/private/var` allowlist.
fn mirror_var_skeleton(src_data: &Path, dst_data: &Path, is_root: bool) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let src_var = src_data.join("private/var");
    let dst_var = dst_data.join("private/var");
    if !src_var.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(&dst_var)?;
    let Ok(entries) = fs::read_dir(&src_var) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.as_bytes().starts_with(b".") {
            continue;
        }
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let dst_dir = dst_var.join(&name);
        fs::create_dir_all(&dst_dir)?;
        let mode = meta.mode() & 0o7777;
        let _ = fs::set_permissions(&dst_dir, fs::Permissions::from_mode(mode));
        if is_root {
            if let Ok(c_path) = std::ffi::CString::new(dst_dir.as_os_str().as_bytes()) {
                unsafe {
                    let _ = libc::chown(c_path.as_ptr(), meta.uid(), meta.gid());
                }
            }
        }
    }
    Ok(())
}

fn stage_base_data(src_data: &Path, dst_data: &Path, is_root: bool) -> Result<()> {
    mirror_var_skeleton(src_data, dst_data, is_root)?;
    for d in [
        "private/etc",
        "private/var/db/timezone",
        "private/var/db/mds/messages",
        "private/var/db/crls",
        "private/var/folders",
        "private/var/run",
        "private/var/tmp",
        "private/var/root/Library/Preferences",
        "private/var/root/Library/Caches",
        "private/var/root/Library/Keychains",
        "private/var/log/com.apple.xpc.launchd",
        "private/tmp",
        "Library/LaunchDaemons",
        "Library/Keychains",
        "Library/Preferences",
        "Users/admin",
        "Volumes",
        "Applications",
        "opt",
        "usr/local",
    ] {
        fs::create_dir_all(dst_data.join(d))?;
    }
    let _ = fs::set_permissions(
        dst_data.join("private/var/root"),
        fs::Permissions::from_mode(0o750),
    );
    for (rel, ex) in [
        ("private/etc", &["rc.server"][..]),
        ("private/var/db/dslocal", &[][..]),
        ("private/var/db/mds", &[][..]),
        ("Library/Keychains", &[][..]),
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
    let syskey_src = src_data.join("private/var/db/SystemKey");
    if syskey_src.is_file() {
        let _ = fs::copy(&syskey_src, dst_data.join("private/var/db/SystemKey"));
    }
    // Copy Gatekeeper/syspolicyd base database & policy plists (~600 KiB) so `spctl --assess`
    // evaluates code signatures cleanly instead of returning errSecInternalError (99999).
    let sp_src = src_data.join("private/var/db/SystemPolicyConfiguration");
    let sp_dst = dst_data.join("private/var/db/SystemPolicyConfiguration");
    fs::create_dir_all(&sp_dst)?;
    for fname in [
        "Default.plist",
        "SystemPolicy",
        "SystemPolicy-prefs.plist",
        "KextClassification.plist",
        "TamperExceptions.plist",
    ] {
        let p = sp_src.join(fname);
        if p.is_file() {
            let _ = fs::copy(&p, sp_dst.join(fname));
        }
    }
    for dname in ["gke", "gke.bundle"] {
        let p = sp_src.join(dname);
        if p.is_dir() {
            let _ = copy_tree(
                &p,
                &sp_dst.join(dname),
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            );
        }
    }
    // Copy network service definitions (`preferences.plist`, `NetworkInterfaces.plist`) and patch
    // `en0` from DHCP to static Manual (`10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`) matching
    // `nai-net`'s fixed COW-fork-safe guest topology. This lets `configd` publish
    // `State:/Network/Global/{IPv4,DNS}` immediately on startup without a 5-7s DHCP/ARP wait.
    let sc_src = src_data.join("Library/Preferences/SystemConfiguration");
    let sc_dst = dst_data.join("Library/Preferences/SystemConfiguration");
    fs::create_dir_all(&sc_dst)?;
    for fname in ["preferences.plist", "NetworkInterfaces.plist"] {
        let sp = sc_src.join(fname);
        if sp.is_file() {
            let _ = fs::copy(&sp, sc_dst.join(fname));
        }
    }
    patch_static_network_preferences(&sc_dst.join("preferences.plist"))?;

    // Provision the standard `nai` admin user (uid 501, password `password`, NOPASSWD sudoers,
    // `/Users/nai/Library/{Preferences,Keychains}`) directly in Layer 1 `core` so Stock, headless,
    // gui-base, dev, and gui-dev all share the exact same out-of-the-box user.
    provision_core_user(dst_data, "nai", "password", is_root)?;
    Ok(())
}

/// Rewrite `en0` in macOS `preferences.plist` to static `Manual` IPv4 (`10.0.2.15/24`, router
/// `10.0.2.2`) + static DNS (`10.0.2.3`) + `LocalHostName`/`ComputerName = "nai"` so `configd`
/// and `mDNSResponder` resolve DNS immediately at boot without waiting for a DHCP/ARP probe.
fn patch_static_network_preferences(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let Ok(Value::Dictionary(mut root)) = plist::from_file::<_, Value>(path) else {
        return Ok(());
    };
    if let Some(Value::Dictionary(services)) = root.get_mut("NetworkServices") {
        for (_svc_id, svc_val) in services.iter_mut() {
            let Value::Dictionary(svc) = svc_val else {
                continue;
            };
            let is_en0 = svc
                .get("Interface")
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("DeviceName"))
                .and_then(|v| v.as_string())
                == Some("en0");
            if !is_en0 {
                continue;
            }
            let mut ipv4 = Dictionary::new();
            ipv4.insert("ConfigMethod".into(), Value::String("Manual".into()));
            ipv4.insert(
                "Addresses".into(),
                Value::Array(vec![Value::String("10.0.2.15".into())]),
            );
            ipv4.insert(
                "SubnetMasks".into(),
                Value::Array(vec![Value::String("255.255.255.0".into())]),
            );
            ipv4.insert("Router".into(), Value::String("10.0.2.2".into()));
            svc.insert("IPv4".into(), Value::Dictionary(ipv4));

            let mut dns = Dictionary::new();
            dns.insert(
                "ServerAddresses".into(),
                Value::Array(vec![Value::String("10.0.2.3".into())]),
            );
            svc.insert("DNS".into(), Value::Dictionary(dns));
        }
    }
    let mut hostnames = Dictionary::new();
    hostnames.insert("LocalHostName".into(), Value::String("nai".into()));
    let mut net_sys = Dictionary::new();
    net_sys.insert("HostNames".into(), Value::Dictionary(hostnames));
    let mut sys_inner = Dictionary::new();
    sys_inner.insert("ComputerName".into(), Value::String("nai".into()));
    sys_inner.insert(
        "ComputerNameEncoding".into(),
        Value::Integer(134_217_984u64.into()),
    );
    let mut sys_root = Dictionary::new();
    sys_root.insert("Network".into(), Value::Dictionary(net_sys));
    sys_root.insert("System".into(), Value::Dictionary(sys_inner));
    root.insert("System".into(), Value::Dictionary(sys_root));

    plist::to_file_xml(path, &Value::Dictionary(root))
        .with_context(|| format!("write static preferences.plist '{}'", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    Ok(())
}

fn write_launchd_disabled_plists(
    src_sys: &Path,
    dst_sys: &Path,
    dst_data: &Path,
    allow: &std::collections::HashSet<&str>,
    profile: &ResolvedProfile,
    is_root: bool,
) -> Result<()> {
    let skip_opts = CopyOpts {
        is_root,
        skip_existing: true,
        ..Default::default()
    };
    fs::create_dir_all(dst_sys.join("System/Library/xpc"))?;
    fs::create_dir_all(dst_data.join("private/var/db/com.apple.xpc.launchd"))?;
    fs::create_dir_all(dst_data.join("private/var/log/com.apple.xpc.launchd"))?;
    if src_sys.join("System/Library/xpc").is_dir() {
        copy_tree(
            &src_sys.join("System/Library/xpc"),
            &dst_sys.join("System/Library/xpc"),
            &skip_opts,
        )?;
    }

    let src_ld = src_sys.join("System/Library/xpc/launchd.plist");
    if src_ld.is_file() {
        if let Ok(Value::Dictionary(mut doc)) = plist::from_file::<_, Value>(&src_ld) {
            let mut sys_disabled = Dictionary::new();
            let mut u501_disabled = Dictionary::new();
            let mut configd_patched = false;
            if let Some(Value::Dictionary(ld)) = doc.get_mut("LaunchDaemons") {
                for (path_key, entry) in ld.iter_mut() {
                    let Some(dict) = entry.as_dictionary_mut() else {
                        continue;
                    };
                    let Some(label) = dict
                        .get("Label")
                        .and_then(|v| v.as_string())
                        .map(str::to_string)
                    else {
                        continue;
                    };
                    if path_key == "/System/Library/LaunchDaemons/com.apple.configd.plist" {
                        dict.insert("RunAtLoad".to_string(), Value::Boolean(true));
                        configd_patched = true;
                    }
                    if !allow.contains(path_key.as_str()) {
                        if path_key.contains("/LaunchDaemons/") {
                            sys_disabled.insert(label, Value::Boolean(true));
                        } else {
                            u501_disabled.insert(label, Value::Boolean(true));
                        }
                    }
                }
            }
            if configd_patched {
                let dst_ld = dst_sys.join("System/Library/xpc/launchd.plist");
                let _ = plist::to_file_binary(&dst_ld, &Value::Dictionary(doc));
                let cfgd_plist =
                    dst_sys.join("System/Library/LaunchDaemons/com.apple.configd.plist");
                if let Ok(Value::Dictionary(mut cd)) = plist::from_file::<_, Value>(&cfgd_plist) {
                    cd.insert("RunAtLoad".to_string(), Value::Boolean(true));
                    let _ = plist::to_file_xml(&cfgd_plist, &Value::Dictionary(cd));
                }
            }
            for label in &profile.launchd_enable {
                sys_disabled.insert(label.clone(), Value::Boolean(false));
                u501_disabled.insert(label.clone(), Value::Boolean(false));
            }
            for label in &profile.launchd_disable {
                sys_disabled.insert(label.clone(), Value::Boolean(true));
                u501_disabled.insert(label.clone(), Value::Boolean(true));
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
    Ok(())
}

fn stage_gui_layer2(
    src_sys: &Path,
    dst_sys: &Path,
    dst_data: &Path,
    profile: &ResolvedProfile,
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
                copy_tree(
                    &ent.path(),
                    &dst_sys.join("usr/share/icu").join(&n),
                    &skip_opts,
                )?;
            }
        }
    }

    let extra_ex_refs: Vec<&str> = profile
        .extra_exclude_globs
        .iter()
        .map(String::as_str)
        .collect();
    let lproj_opts = CopyOpts {
        is_root,
        excludes: &extra_ex_refs,
        strip_lproj: true,
        skip_existing: true,
        ..Default::default()
    };
    for ext in GUI_METAL_EXTENSIONS {
        let sp = src_sys.join("System/Library/Extensions").join(ext);
        if sp.symlink_metadata().is_ok() {
            copy_tree(
                &sp,
                &dst_sys.join("System/Library/Extensions").join(ext),
                &lproj_opts,
            )?;
        }
    }
    for sub in GUI_SUPPORT_SUBS {
        let sp = src_sys.join("System/Library").join(sub);
        if sp.symlink_metadata().is_ok() {
            copy_tree(&sp, &dst_sys.join("System/Library").join(sub), &lproj_opts)?;
        }
    }

    let mut cs_ex: Vec<&str> = profile
        .gui_coreservices_excludes
        .iter()
        .map(String::as_str)
        .collect();
    cs_ex.extend_from_slice(&extra_ex_refs);
    copy_tree(
        &src_sys.join("System/Library/CoreServices"),
        &dst_sys.join("System/Library/CoreServices"),
        &CopyOpts {
            is_root,
            excludes: &cs_ex,
            strip_lproj: true,
            skip_existing: true,
            ..Default::default()
        },
    )?;

    let mut fw_ex: Vec<&str> = profile
        .gui_frameworks_excludes
        .iter()
        .map(String::as_str)
        .collect();
    fw_ex.extend_from_slice(&extra_ex_refs);
    copy_tree(
        &src_sys.join("System/Library/Frameworks"),
        &dst_sys.join("System/Library/Frameworks"),
        &CopyOpts {
            is_root,
            excludes: &fw_ex,
            strip_lproj: true,
            skip_existing: true,
            ..Default::default()
        },
    )?;

    let mut pfw_ex: Vec<&str> = profile
        .gui_privateframeworks_excludes
        .iter()
        .map(String::as_str)
        .collect();
    pfw_ex.extend_from_slice(&extra_ex_refs);
    copy_tree(
        &src_sys.join("System/Library/PrivateFrameworks"),
        &dst_sys.join("System/Library/PrivateFrameworks"),
        &CopyOpts {
            is_root,
            excludes: &pfw_ex,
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
    let dock_fixup = dst_sys
        .join("System/Library/CoreServices/Dock.app/Contents/Resources/com.apple.dockfixup.plist");
    if dock_fixup.is_file() {
        if let Ok(Value::Dictionary(mut doc)) = plist::from_file::<_, Value>(&dock_fixup) {
            doc.insert("add-app".to_string(), Value::Array(Vec::new()));
            doc.insert("add-doc".to_string(), Value::Array(Vec::new()));
            let _ = plist::to_file_binary(&dock_fixup, &Value::Dictionary(doc));
        }
    }

    // Fonts (configured by profile + merged feature packs)
    let fonts_src = src_sys.join("System/Library/Fonts");
    let fonts_dst = dst_sys.join("System/Library/Fonts");
    fs::create_dir_all(&fonts_dst)?;
    if fonts_src.is_dir() {
        let matchers: Vec<globset::GlobMatcher> = profile
            .gui_font_patterns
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

    // Configurable system apps (legacy defaults to Terminal.app; `gui-base.toml` sets `[]`)
    for app_rel in &profile.system_apps {
        let app_src = src_sys.join(app_rel);
        if app_src.is_dir() {
            copy_tree(
                &app_src,
                &dst_sys.join(app_rel),
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            )?;
        }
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
    for dext in &profile.gui_driver_extensions {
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

    // Signed /System/Library/xpc/ & launchd disabled.plist whitelist (expanded for GUI)
    // Ensure GUI never disables any LaunchDaemon already enabled in headless `core`.
    let mut gui_allow = launchd_allow_exact_set();
    gui_allow.extend(launchd_allow_core_set());
    write_launchd_disabled_plists(src_sys, dst_sys, dst_data, &gui_allow, profile, is_root)?;

    // Apply profile escape-hatch extra_include_paths and referenced feature packs
    for rel in &profile.extra_include_paths {
        let sp = src_sys.join(rel);
        if sp.symlink_metadata().is_ok() {
            stripped += copy_tree(
                &sp,
                &dst_sys.join(rel),
                &CopyOpts {
                    is_root,
                    strip_lproj: true,
                    strip_x86_64,
                    ..Default::default()
                },
            )?;
        }
    }
    for pack in &profile.feature_packs {
        let rep = apply_feature_to_root(src_sys, dst_sys, dst_data, pack, is_root, strip_x86_64)?;
        stripped += rep.thinned_binaries;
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
    let preboot_obd = args.out_dir.join(format!(
        "naios-{}-preboot.{}.obd",
        args.os_tag, args.compression
    ));
    let core_obd = args.out_dir.join(format!(
        "naios-{}-core.{}.obd",
        args.os_tag, args.compression
    ));
    let gui_obd = args.out_dir.join(format!(
        "naios-{}-gui.{}.obd",
        args.os_tag, args.compression
    ));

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
    eprintln!(
        "[nai-mkrootfs] Layer 0: building preboot base ({} GiB sparse)...",
        args.virtual_size_gib
    );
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
        let _ = Command::new("umount")
            .args(["-f"])
            .arg(&src_preboot_mp)
            .output();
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

    let core_profile = match &args.profile {
        Some(p) => {
            let loaded = MkrootfsProfile::load(p)?;
            if loaded.base_kind()? == ProfileBase::BuiltinGui {
                ResolvedProfile::builtin_legacy(ProfileBase::BuiltinCore, args.strip_rosetta)
            } else {
                ResolvedProfile::from_profile(
                    &loaded,
                    os_version.as_deref(),
                    &[],
                    args.strip_rosetta,
                )?
            }
        }
        None => ResolvedProfile::builtin_legacy(ProfileBase::BuiltinCore, args.strip_rosetta),
    };
    let gui_profile = match &args.profile {
        Some(p) => {
            let loaded = MkrootfsProfile::load(p)?;
            ResolvedProfile::from_profile(&loaded, os_version.as_deref(), &[], args.strip_rosetta)?
        }
        None => ResolvedProfile::builtin_legacy(ProfileBase::BuiltinGui, args.strip_rosetta),
    };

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

    let thinned_core = stage_core_system(
        &src_sys_mp,
        &dst_sys_mp_l1,
        &dst_data_mp_l1,
        &core_profile,
        is_root,
        core_profile.strip_rosetta,
    )?;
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
    materialize_data_into_sys(&dst_data_mp_l1, &dst_sys_mp_l1, is_root)?;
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
            &gui_profile,
            is_root,
            gui_profile.strip_rosetta,
        )?;
        eprintln!("[nai-mkrootfs] Layer 2: thinned x86_64 from {thinned_gui} GUI binaries");
        if gui_profile.strip_rosetta {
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
        let eff_user = gui_profile.user.as_deref().unwrap_or(&args.gui_user);
        let eff_pass = gui_profile
            .password
            .as_deref()
            .unwrap_or(&args.gui_password);
        provision_gui_data_with_opts(
            &dst_data_mp_l2,
            &dst_sys_mp_l2,
            eff_user,
            eff_pass,
            is_root,
            &GuiProvisionOpts {
                autologin: gui_profile.autologin,
                dock_apps: &gui_profile.dock_apps,
            },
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
    eprintln!(
        "[nai-mkrootfs] importing OverlayBD layers into {}...",
        args.out_dir.display()
    );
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

// =================================================================================================
// Phase M1 Atomic Stage Primitives (`stage-preboot`, `stage-core`, `stage-gui`, `stage-addon`,
// `apply-feature`) — composable building blocks for multi-stage `layered.Dockerfile` & Layer 3.
// =================================================================================================

/// Report returned by `apply_feature_to_root`.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct FeatureApplyReport {
    pub feature: String,
    pub copied_paths: usize,
    pub copied_fonts: usize,
    pub skipped_optional: usize,
    pub thinned_binaries: usize,
}

/// Apply one `FeaturePack` onto a staged or live root filesystem (`dst_sys` & `dst_data`).
///
/// Works both offline during `stage-addon`/`stage-gui` (separate System/Data mountpoints) and
/// online inside a Layer 3 Dockerfile (`dst_sys == dst_data == Path::new("/")`).
pub fn apply_feature_to_root(
    src_sys: &Path,
    dst_sys: &Path,
    dst_data: &Path,
    pack: &FeaturePack,
    is_root: bool,
    strip_x86_64: bool,
) -> Result<FeatureApplyReport> {
    let mut rep = FeatureApplyReport {
        feature: pack.name.clone(),
        ..Default::default()
    };
    let opts = CopyOpts {
        is_root,
        strip_lproj: true,
        strip_x86_64,
        ..Default::default()
    };

    for rel in pack.required_rel_paths() {
        let sp = src_sys.join(&rel);
        if sp.symlink_metadata().is_err() {
            bail!(
                "feature pack '{}' requires source path '{}', which does not exist under '{}'",
                pack.name,
                rel,
                src_sys.display()
            );
        }
        rep.thinned_binaries += copy_tree(&sp, &dst_sys.join(&rel), &opts)?;
        rep.copied_paths += 1;
    }

    for rel in pack.optional_rel_paths() {
        let sp = src_sys.join(&rel);
        if sp.symlink_metadata().is_ok() {
            rep.thinned_binaries += copy_tree(&sp, &dst_sys.join(&rel), &opts)?;
            rep.copied_paths += 1;
        } else {
            rep.skipped_optional += 1;
        }
    }

    if !pack.files.fonts.is_empty() {
        let fonts_src = src_sys.join("System/Library/Fonts");
        let fonts_dst = dst_sys.join("System/Library/Fonts");
        fs::create_dir_all(&fonts_dst)?;
        if fonts_src.is_dir() {
            let matchers: Vec<globset::GlobMatcher> = pack
                .files
                .fonts
                .iter()
                .filter_map(|p| Glob::new(p).ok().map(|g| g.compile_matcher()))
                .collect();
            for ent in fs::read_dir(&fonts_src)?.flatten() {
                let name = ent.file_name();
                let ns = name.to_string_lossy();
                if matchers.iter().any(|m| m.is_match(ns.as_ref())) {
                    copy_tree(
                        &ent.path(),
                        &fonts_dst.join(&name),
                        &CopyOpts {
                            is_root,
                            ..Default::default()
                        },
                    )?;
                    rep.copied_fonts += 1;
                }
            }
        }
    }

    if !pack.launchd.enable.is_empty() || !pack.launchd.disable.is_empty() {
        tune_launchd(&LaunchdTuneArgs {
            root: dst_data.to_path_buf(),
            enable: pack.launchd.enable.clone(),
            disable: pack.launchd.disable.clone(),
            user_uid: 501,
            scope: LaunchdScope::Both,
        })?;
    }

    Ok(rep)
}

/// How an atomic stage reads its macOS source volumes.
#[derive(Clone, Debug)]
pub enum StageSourceSpec {
    LiveRoot,
    RawImage(PathBuf),
    BlockDev(PathBuf),
}

/// How an atomic stage targets its output disk (either a sparse `.raw` file or an already-attached
/// `virtio-blk` device such as `$NAI_DISK_PREBOOT`).
#[derive(Clone, Debug)]
pub struct StageTargetDisk {
    pub path: PathBuf,
    pub is_block_dev: bool,
}

fn attach_target_disk(
    target: &StageTargetDisk,
    guard: &CleanupGuard,
) -> Result<(String, Option<String>)> {
    if target.is_block_dev {
        let resolved = resolve_block_dev_spec(&target.path)?;
        Ok((resolved, None))
    } else {
        let dev = hdiutil_attach_raw(&target.path, false, guard)?;
        Ok((dev.clone(), Some(dev)))
    }
}

fn read_os_version_and_build(src_sys: &Path) -> (Option<String>, Option<String>) {
    let sv_p = src_sys.join("System/Library/CoreServices/SystemVersion.plist");
    let mut os_version = None;
    let mut os_build = None;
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
    (os_version, os_build)
}

#[derive(Clone, Debug)]
pub struct StagePrebootArgs {
    pub source: StageSourceSpec,
    pub target: StageTargetDisk,
    pub virtual_size_gib: u64,
    pub strip_rosetta: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct StagePrebootResult {
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub dyld_uuid: Option<String>,
    pub volume_group_uuid: String,
    pub virtual_size_bytes: u64,
}

/// Atomic Stage 1: Format target disk, populate `Preboot` + `Cryptexes/OS`, finalize `p1` ISC,
/// and return `os_version` / `os_build` / `dyld_uuid` lineage metadata.
pub fn stage_preboot(args: &StagePrebootArgs) -> Result<StagePrebootResult> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let work_dir = tempfile::tempdir().context("create stage-preboot tempdir")?;
    let work_mnt = work_dir.path();
    let guard = CleanupGuard::new();

    let (src_preboot_mp, src_sys_ver, src_detach, src_mounted, isc_src_path, isc_src_off) =
        match &args.source {
            StageSourceSpec::LiveRoot => {
                let (v, b) = read_os_version_and_build(Path::new("/"));
                (
                    PathBuf::from("/System/Volumes/Preboot"),
                    (v, b),
                    None,
                    false,
                    find_live_root_isc_rdev()?,
                    0u64,
                )
            }
            StageSourceSpec::RawImage(p) => {
                let d = hdiutil_attach_raw(p, true, &guard)?;
                let (_, roles, _) = find_container_and_volumes(&d, "Apple_APFS")?;
                let pb = roles
                    .get("Preboot")
                    .ok_or_else(|| anyhow!("source Preboot volume not found"))?
                    .clone();
                let pb_mp = work_mnt.join("src_preboot");
                mount_apfs_ro(&pb, &pb_mp, &guard)?;
                let ver = if let Some(sys) = roles.get("System") {
                    let s_mp = work_mnt.join("src_sys_ver");
                    mount_apfs_ro(sys, &s_mp, &guard)?;
                    let vb = read_os_version_and_build(&s_mp);
                    let _ = Command::new("umount").args(["-f"]).arg(&s_mp).output();
                    guard.unregister_mount(&s_mp);
                    vb
                } else {
                    (None, None)
                };
                (pb_mp, ver, Some(d), true, p.clone(), ISC_P1_OFF)
            }
            StageSourceSpec::BlockDev(p) => {
                let dev = resolve_block_dev_spec(p)?;
                let (_, roles, _) = find_container_and_volumes(&dev, "Apple_APFS")?;
                let pb = roles
                    .get("Preboot")
                    .ok_or_else(|| anyhow!("source Preboot volume not found"))?
                    .clone();
                let pb_mp = work_mnt.join("src_preboot");
                mount_apfs_ro(&pb, &pb_mp, &guard)?;
                let ver = if let Some(sys) = roles.get("System") {
                    let s_mp = work_mnt.join("src_sys_ver");
                    mount_apfs_ro(sys, &s_mp, &guard)?;
                    let vb = read_os_version_and_build(&s_mp);
                    let _ = Command::new("umount").args(["-f"]).arg(&s_mp).output();
                    guard.unregister_mount(&s_mp);
                    vb
                } else {
                    (None, None)
                };
                let rdev = dev.replacen("/dev/disk", "/dev/rdisk", 1);
                (pb_mp, ver, None, true, PathBuf::from(rdev), ISC_P1_OFF)
            }
        };

    let (target_write_path, attached_opt, cont, vols) = if args.target.is_block_dev {
        let whole_dev = resolve_block_dev_spec(&args.target.path)?;
        write_gpt_to_block_dev(&whole_dev, args.virtual_size_gib, true)?;
        let (c, v) = format_fresh_apfs_volumes_on_block_dev(&whole_dev)?;
        (PathBuf::from(&whole_dev), None, c, v)
    } else {
        create_sparse_gpt_disk(&args.target.path, args.virtual_size_gib, true)?;
        let (att, c, v) = format_fresh_apfs_volumes(&args.target.path, &guard)?;
        (args.target.path.clone(), Some(att), c, v)
    };
    let dst_pb_mp = work_mnt.join("dst_preboot");
    mount_apfs_rw(&vols.preboot_dev, &dst_pb_mp, &guard)?;

    let (src_uuid, dyld_uuid) = stage_preboot_from_source(
        &src_preboot_mp,
        &dst_pb_mp,
        work_mnt,
        &vols.volume_group_uuid,
        is_root,
        args.strip_rosetta,
        &guard,
    )?;

    unmount_fsck_and_detach(&[dst_pb_mp], &cont, attached_opt.as_deref(), &guard)?;

    if src_mounted {
        let _ = Command::new("umount")
            .args(["-f"])
            .arg(&src_preboot_mp)
            .output();
        guard.unregister_mount(&src_preboot_mp);
    }
    if let Some(ref sd) = src_detach {
        hdiutil_detach(sd, true, 3, &guard)?;
    }

    if args.target.is_block_dev {
        let whole_dev = target_write_path.to_string_lossy().to_string();
        let dev_leaf = whole_dev.strip_prefix("/dev/").unwrap_or(&whole_dev);
        let dst_p1_rdev = PathBuf::from(format!("/dev/r{dev_leaf}s1"));
        // Wrap the 500 MiB ISC partition in an isolated single-partition GPT disk image so
        // `hdiutil` synthesizes `Apple_APFS_ISC` cleanly (never reopening `/dev/rdiskN` EBUSY!),
        // copy `LocalPolicy/<src_uuid> -> <dst_vg_uuid>` with fail-fast verification, fsck,
        // detach, and sparse-copy `[ISC_P1_OFF..ISC_P1_OFF+ISC_P1_LEN)` into `/dev/rdiskNs1`!
        let isc_stage_raw = work_mnt.join("isc-stage.raw");
        create_isolated_isc_gpt_disk(&isc_stage_raw)?;
        {
            let mut src = fs::File::open(&isc_src_path)
                .with_context(|| format!("open ISC source '{}'", isc_src_path.display()))?;
            if isc_src_off > 0 {
                std::io::Seek::seek(&mut src, std::io::SeekFrom::Start(isc_src_off))?;
            }
            let mut tmp = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&isc_stage_raw)?;
            let mut buf = vec![0u8; 1024 * 1024];
            let mut rem = ISC_P1_LEN;
            let mut cur = 0u64;
            while rem > 0 {
                let want = (rem as usize).min(buf.len());
                let n = std::io::Read::read(&mut src, &mut buf[..want])?;
                if n == 0 {
                    break;
                }
                if buf[..n].iter().any(|&b| b != 0) {
                    std::io::Seek::seek(&mut tmp, std::io::SeekFrom::Start(ISC_P1_OFF + cur))?;
                    std::io::Write::write_all(&mut tmp, &buf[..n])?;
                }
                cur += n as u64;
                rem -= n as u64;
            }
            tmp.sync_all()?;
        }
        let isc_att = hdiutil_attach_raw(&isc_stage_raw, false, &guard)?;
        let (isc_cont, roles, _) = find_container_and_volumes(&isc_att, "Apple_APFS_ISC")
            .context("isolated ISC GPT image failed to synthesize Apple_APFS_ISC")?;
        let isc_vol = roles
            .get("Preboot")
            .or_else(|| roles.values().next())
            .ok_or_else(|| anyhow!("isolated ISC container '{isc_cont}' has no APFS volume"))?
            .clone();
        let isc_mp = work_mnt.join("dst_isc_l0");
        mount_apfs_rw(&isc_vol, &isc_mp, &guard)?;
        let old_dir = isc_mp.join(&src_uuid);
        let new_dir = isc_mp.join(&vols.volume_group_uuid);
        if !old_dir.is_dir() {
            bail!(
                "source ISC LocalPolicy directory '{}' missing (available entries: {:?})",
                old_dir.display(),
                fs::read_dir(&isc_mp)
                    .ok()
                    .map(|rd| rd.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
            );
        }
        if src_uuid != vols.volume_group_uuid {
            copy_tree(
                &old_dir,
                &new_dir,
                &CopyOpts {
                    is_root,
                    ..Default::default()
                },
            )?;
        }
        if !new_dir.is_dir() {
            bail!("failed to populate ISC LocalPolicy '{}'", new_dir.display());
        }
        // Protect iSCPreboot/<vg_uuid>/LocalPolicy from macOS `opendirectoryd` (`libbootpolicy`)
        // garbage-collecting the boot policy during GUI auto-login (which otherwise breaks Ambrosia boot).
        let _ = run_cmd(
            "/usr/bin/chflags",
            &["-R", "uchg", &new_dir.to_string_lossy()],
        );
        unmount_fsck_and_detach(&[isc_mp], &isc_cont, Some(&isc_att), &guard)?;

        // Copy finalized ISC partition bytes `[ISC_P1_OFF..]` straight into `/dev/rdiskNs1`
        // (p1 stays masked BASIC_DATA on the raw disk; host `FromScratchAssembler` restores
        // `Apple_APFS_ISC` cleanly before OverlayBD sealing!).
        {
            let mut src = fs::File::open(&isc_stage_raw)?;
            std::io::Seek::seek(&mut src, std::io::SeekFrom::Start(ISC_P1_OFF))?;
            let mut dst = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&dst_p1_rdev)
                .with_context(|| format!("open target p1 '{}'", dst_p1_rdev.display()))?;
            let mut buf = vec![0u8; 1024 * 1024];
            let mut rem = ISC_P1_LEN;
            let mut cur = 0u64;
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
        }
        let _ = fs::remove_file(&isc_stage_raw);
    } else {
        finalize_isc_partition(
            &target_write_path,
            &isc_src_path,
            isc_src_off,
            &src_uuid,
            &vols.volume_group_uuid,
            work_mnt,
            is_root,
            &guard,
        )?;
    }

    Ok(StagePrebootResult {
        os_version: src_sys_ver.0,
        os_build: src_sys_ver.1,
        dyld_uuid,
        volume_group_uuid: vols.volume_group_uuid,
        virtual_size_bytes: args.virtual_size_gib * 1024 * 1024 * 1024,
    })
}

#[derive(Clone, Debug)]
pub struct StageCoreArgs {
    pub source: StageSourceSpec,
    pub target: StageTargetDisk,
    pub profile: Option<PathBuf>,
    pub strip_rosetta: bool,
    pub agent_bin: PathBuf,
    pub netinit_bin: Option<PathBuf>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct StageCoreResult {
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub thinned_binaries: usize,
}

/// Atomic Stage 2: Populate headless `core` onto an APFS disk cloned from `stage-preboot`.
pub fn stage_core(args: &StageCoreArgs) -> Result<StageCoreResult> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let work_dir = tempfile::tempdir().context("create stage-core tempdir")?;
    let work_mnt = work_dir.path();
    let guard = CleanupGuard::new();

    // Temporarily mask p1 ISC GUID while mounting target disk (prevents Apple_APFS_ISC collision)
    if !args.target.is_block_dev {
        set_gpt_p1_type_guid(&args.target.path, GPT_TYPE_BASIC_DATA)?;
    }

    let (src_sys_mp, src_data_mp, src_preboot_mp, src_detach, src_mounted) =
        mount_stage_source(&args.source, work_mnt, &guard)?;
    let (os_version, os_build) = read_os_version_and_build(&src_sys_mp);

    let profile = match &args.profile {
        Some(p) => {
            let loaded = MkrootfsProfile::load(p)?;
            ResolvedProfile::from_profile(&loaded, os_version.as_deref(), &[], args.strip_rosetta)?
        }
        None => ResolvedProfile::builtin_legacy(ProfileBase::BuiltinCore, args.strip_rosetta),
    };

    let (dst_dev, dst_detach) = attach_target_disk(&args.target, &guard)?;
    let (dst_cont, dst_roles, _) = find_container_and_volumes(&dst_dev, "Apple_APFS")?;
    let dst_sys_mp = work_mnt.join("dst_sys");
    let dst_data_mp = work_mnt.join("dst_data");
    mount_apfs_rw(
        dst_roles
            .get("System")
            .ok_or_else(|| anyhow!("target System volume missing"))?,
        &dst_sys_mp,
        &guard,
    )?;
    mount_apfs_rw(
        dst_roles
            .get("Data")
            .ok_or_else(|| anyhow!("target Data volume missing"))?,
        &dst_data_mp,
        &guard,
    )?;
    let mut mps = vec![dst_sys_mp.clone(), dst_data_mp.clone()];
    let mut cached_os = None;
    if profile.strip_rosetta {
        if let Some(pb) = dst_roles.get("Preboot") {
            let pb_mp = work_mnt.join("dst_pb_ro");
            mount_apfs_ro(pb, &pb_mp, &guard)?;
            mps.push(pb_mp.clone());
            cached_os = Some(pb_mp.join("Cryptexes/OS"));
        }
    }

    let thinned = stage_core_system(
        &src_sys_mp,
        &dst_sys_mp,
        &dst_data_mp,
        &profile,
        is_root,
        profile.strip_rosetta,
    )?;
    install_agent_bootstrap(
        &args.agent_bin,
        args.netinit_bin.as_deref(),
        work_mnt,
        &dst_sys_mp,
        &dst_data_mp,
        false,
        true,
    )?;
    setup_system_symlinks(&src_sys_mp, &dst_sys_mp, false)?;
    if profile.strip_rosetta {
        merge_os_cryptex_into_sys(
            &src_preboot_mp,
            &dst_sys_mp,
            cached_os.as_deref(),
            &["usr/lib", "System/Library/CoreServices"],
            true,
            is_root,
            work_mnt,
            &guard,
        )?;
    }
    stage_base_data(&src_data_mp, &dst_data_mp, is_root)?;
    materialize_data_into_sys(&dst_data_mp, &dst_sys_mp, is_root)?;
    unmount_fsck_and_detach(&mps, &dst_cont, dst_detach.as_deref(), &guard)?;
    if !args.target.is_block_dev {
        set_gpt_p1_type_guid(&args.target.path, GPT_TYPE_APPLE_APFS_ISC)?;
    }
    unmount_stage_source(
        &src_sys_mp,
        &src_data_mp,
        &src_preboot_mp,
        src_detach.as_deref(),
        src_mounted,
        &guard,
    )?;

    Ok(StageCoreResult {
        os_version,
        os_build,
        thinned_binaries: thinned,
    })
}

#[derive(Clone, Debug)]
pub struct StageGuiArgs {
    pub source: StageSourceSpec,
    pub target: StageTargetDisk,
    pub profile: Option<PathBuf>,
    pub strip_rosetta: bool,
    pub agent_bin: PathBuf,
    pub netinit_bin: Option<PathBuf>,
    pub gui_user: String,
    pub gui_password: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct StageGuiResult {
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub thinned_binaries: usize,
    pub system_apps_count: usize,
    pub dock_apps_count: usize,
}

/// Atomic Stage 3: Overlay minimal GUI userland + provisioning onto an APFS disk cloned from `stage-core`.
pub fn stage_gui(args: &StageGuiArgs) -> Result<StageGuiResult> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let work_dir = tempfile::tempdir().context("create stage-gui tempdir")?;
    let work_mnt = work_dir.path();
    let guard = CleanupGuard::new();

    if !args.target.is_block_dev {
        set_gpt_p1_type_guid(&args.target.path, GPT_TYPE_BASIC_DATA)?;
    }

    let (src_sys_mp, src_data_mp, src_preboot_mp, src_detach, src_mounted) =
        mount_stage_source(&args.source, work_mnt, &guard)?;
    let (os_version, os_build) = read_os_version_and_build(&src_sys_mp);

    let profile = match &args.profile {
        Some(p) => {
            let loaded = MkrootfsProfile::load(p)?;
            ResolvedProfile::from_profile(&loaded, os_version.as_deref(), &[], args.strip_rosetta)?
        }
        None => ResolvedProfile::builtin_legacy(ProfileBase::BuiltinGui, args.strip_rosetta),
    };

    let (dst_dev, dst_detach) = attach_target_disk(&args.target, &guard)?;
    let (dst_cont, dst_roles, _) = find_container_and_volumes(&dst_dev, "Apple_APFS")?;
    let dst_sys_mp = work_mnt.join("dst_sys");
    let dst_data_mp = work_mnt.join("dst_data");
    mount_apfs_rw(
        dst_roles
            .get("System")
            .ok_or_else(|| anyhow!("target System volume missing"))?,
        &dst_sys_mp,
        &guard,
    )?;
    mount_apfs_rw(
        dst_roles
            .get("Data")
            .ok_or_else(|| anyhow!("target Data volume missing"))?,
        &dst_data_mp,
        &guard,
    )?;
    let mut mps = vec![dst_sys_mp.clone(), dst_data_mp.clone()];
    let mut cached_os = None;
    if profile.strip_rosetta {
        if let Some(pb) = dst_roles.get("Preboot") {
            let pb_mp = work_mnt.join("dst_pb_ro");
            mount_apfs_ro(pb, &pb_mp, &guard)?;
            mps.push(pb_mp.clone());
            cached_os = Some(pb_mp.join("Cryptexes/OS"));
        }
    }

    for rel in [
        "Library",
        "Users",
        "Applications",
        "private/etc",
        "private/var",
        "private/tmp",
    ] {
        let p = dst_sys_mp.join(rel);
        if p.symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            let _ = fs::remove_file(&p);
        }
    }
    for rel in GUI_REMOVE_LAUNCHD_PLISTS {
        let p = dst_sys_mp.join(rel);
        if p.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&p);
        }
    }

    let thinned = stage_gui_layer2(
        &src_sys_mp,
        &dst_sys_mp,
        &dst_data_mp,
        &profile,
        is_root,
        profile.strip_rosetta,
    )?;
    if profile.strip_rosetta {
        merge_os_cryptex_into_sys(
            &src_preboot_mp,
            &dst_sys_mp,
            cached_os.as_deref(),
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
        &dst_sys_mp,
        &dst_data_mp,
        true,
        false,
    )?;
    let eff_user = profile.user.as_deref().unwrap_or(&args.gui_user);
    let eff_pass = profile.password.as_deref().unwrap_or(&args.gui_password);
    provision_gui_data_with_opts(
        &dst_data_mp,
        &dst_sys_mp,
        eff_user,
        eff_pass,
        is_root,
        &GuiProvisionOpts {
            autologin: profile.autologin,
            dock_apps: &profile.dock_apps,
        },
    )?;
    materialize_data_into_sys(&dst_data_mp, &dst_sys_mp, is_root)?;
    unmount_fsck_and_detach(&mps, &dst_cont, dst_detach.as_deref(), &guard)?;
    if !args.target.is_block_dev {
        set_gpt_p1_type_guid(&args.target.path, GPT_TYPE_APPLE_APFS_ISC)?;
    }
    unmount_stage_source(
        &src_sys_mp,
        &src_data_mp,
        &src_preboot_mp,
        src_detach.as_deref(),
        src_mounted,
        &guard,
    )?;

    Ok(StageGuiResult {
        os_version,
        os_build,
        thinned_binaries: thinned,
        system_apps_count: profile.system_apps.len(),
        dock_apps_count: profile.dock_apps.len(),
    })
}

#[derive(Clone, Debug)]
pub struct StageAddonArgs {
    pub source: StageSourceSpec,
    pub target: StageTargetDisk,
    pub feature_paths: Vec<PathBuf>,
    pub strip_rosetta: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct StageAddonResult {
    pub os_version: Option<String>,
    pub applied: Vec<FeatureApplyReport>,
}

/// Atomic Add-on Stage: overlay one or more `feature.toml` capability packs onto an existing APFS
/// target disk (e.g. `core + apfs-tools` -> `< 2s` `apfs-builder`).
pub fn stage_addon(args: &StageAddonArgs) -> Result<StageAddonResult> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let work_dir = tempfile::tempdir().context("create stage-addon tempdir")?;
    let work_mnt = work_dir.path();
    let guard = CleanupGuard::new();

    if !args.target.is_block_dev {
        set_gpt_p1_type_guid(&args.target.path, GPT_TYPE_BASIC_DATA)?;
    }

    let (src_sys_mp, src_data_mp, src_preboot_mp, src_detach, src_mounted) =
        mount_stage_source(&args.source, work_mnt, &guard)?;
    let (os_version, _) = read_os_version_and_build(&src_sys_mp);

    let mut packs = Vec::with_capacity(args.feature_paths.len());
    for fp in &args.feature_paths {
        packs.push(FeaturePack::load(fp)?.with_macos_major_overlay(os_version.as_deref()));
    }
    let ordered =
        crate::profile::resolve_feature_dag(&packs, &["core", "headless", "gui", "gui-base"])?;

    let (dst_dev, dst_detach) = attach_target_disk(&args.target, &guard)?;
    let (dst_cont, dst_roles, _) = find_container_and_volumes(&dst_dev, "Apple_APFS")?;
    let dst_sys_mp = work_mnt.join("dst_sys");
    let dst_data_mp = work_mnt.join("dst_data");
    mount_apfs_rw(
        dst_roles
            .get("System")
            .ok_or_else(|| anyhow!("target System volume missing"))?,
        &dst_sys_mp,
        &guard,
    )?;
    mount_apfs_rw(
        dst_roles
            .get("Data")
            .ok_or_else(|| anyhow!("target Data volume missing"))?,
        &dst_data_mp,
        &guard,
    )?;

    let mut applied = Vec::with_capacity(ordered.len());
    for pack in &ordered {
        applied.push(apply_feature_to_root(
            &src_sys_mp,
            &dst_sys_mp,
            &dst_data_mp,
            pack,
            is_root,
            args.strip_rosetta,
        )?);
    }

    unmount_fsck_and_detach(
        &[dst_sys_mp, dst_data_mp],
        &dst_cont,
        dst_detach.as_deref(),
        &guard,
    )?;
    if !args.target.is_block_dev {
        set_gpt_p1_type_guid(&args.target.path, GPT_TYPE_APPLE_APFS_ISC)?;
    }
    unmount_stage_source(
        &src_sys_mp,
        &src_data_mp,
        &src_preboot_mp,
        src_detach.as_deref(),
        src_mounted,
        &guard,
    )?;

    Ok(StageAddonResult {
        os_version,
        applied,
    })
}

fn mount_stage_source(
    source: &StageSourceSpec,
    work_mnt: &Path,
    guard: &CleanupGuard,
) -> Result<(PathBuf, PathBuf, PathBuf, Option<String>, bool)> {
    match source {
        StageSourceSpec::LiveRoot => Ok((
            PathBuf::from("/"),
            PathBuf::from("/System/Volumes/Data"),
            PathBuf::from("/System/Volumes/Preboot"),
            None,
            false,
        )),
        StageSourceSpec::RawImage(p) => {
            let d = hdiutil_attach_raw(p, true, guard)?;
            let (_, roles, _) = find_container_and_volumes(&d, "Apple_APFS")?;
            let s_mp = work_mnt.join("src_sys");
            let d_mp = work_mnt.join("src_data");
            let pb_mp = work_mnt.join("src_preboot");
            mount_apfs_ro(
                roles
                    .get("System")
                    .ok_or_else(|| anyhow!("source System volume not found"))?,
                &s_mp,
                guard,
            )?;
            mount_apfs_ro(
                roles
                    .get("Data")
                    .ok_or_else(|| anyhow!("source Data volume not found"))?,
                &d_mp,
                guard,
            )?;
            mount_apfs_ro(
                roles
                    .get("Preboot")
                    .ok_or_else(|| anyhow!("source Preboot volume not found"))?,
                &pb_mp,
                guard,
            )?;
            Ok((s_mp, d_mp, pb_mp, Some(d), true))
        }
        StageSourceSpec::BlockDev(p) => {
            let dev = resolve_block_dev_spec(p)?;
            let (_, roles, _) = find_container_and_volumes(&dev, "Apple_APFS")?;
            let s_mp = work_mnt.join("src_sys");
            let d_mp = work_mnt.join("src_data");
            let pb_mp = work_mnt.join("src_preboot");
            mount_apfs_ro(
                roles
                    .get("System")
                    .ok_or_else(|| anyhow!("source System volume not found"))?,
                &s_mp,
                guard,
            )?;
            mount_apfs_ro(
                roles
                    .get("Data")
                    .ok_or_else(|| anyhow!("source Data volume not found"))?,
                &d_mp,
                guard,
            )?;
            mount_apfs_ro(
                roles
                    .get("Preboot")
                    .ok_or_else(|| anyhow!("source Preboot volume not found"))?,
                &pb_mp,
                guard,
            )?;
            Ok((s_mp, d_mp, pb_mp, None, true))
        }
    }
}

fn unmount_stage_source(
    src_sys: &Path,
    src_data: &Path,
    src_preboot: &Path,
    src_detach: Option<&str>,
    mounted: bool,
    guard: &CleanupGuard,
) -> Result<()> {
    if mounted {
        for mp in [src_preboot, src_data, src_sys] {
            let _ = Command::new("umount").args(["-f"]).arg(mp).output();
            guard.unregister_mount(mp);
        }
    }
    if let Some(sd) = src_detach {
        hdiutil_detach(sd, true, 3, guard)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_feature_to_root_copies_files_fonts_skips_missing_optional_and_tunes_launchd() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst_sys = tmp.path().join("dst_sys");
        let dst_data = tmp.path().join("dst_data");
        fs::create_dir_all(src.join("usr/bin")).unwrap();
        fs::create_dir_all(src.join("System/Library/PrivateFrameworks/APFS.framework")).unwrap();
        fs::create_dir_all(src.join("System/Library/Fonts")).unwrap();
        fs::write(src.join("usr/bin/hdiutil"), b"#!/bin/sh\n").unwrap();
        fs::write(
            src.join("System/Library/PrivateFrameworks/APFS.framework/APFS"),
            b"lib",
        )
        .unwrap();
        fs::write(src.join("System/Library/Fonts/PingFang.ttc"), b"font").unwrap();
        fs::write(src.join("System/Library/Fonts/Other.ttf"), b"font").unwrap();

        let feat_dir = tmp.path().join("apfs-tools");
        fs::create_dir_all(&feat_dir).unwrap();
        fs::write(
            feat_dir.join("feature.toml"),
            r#"
name = "apfs-tools"
requires = ["core"]

[files]
binaries = ["usr/bin/hdiutil"]
frameworks = ["System/Library/PrivateFrameworks/APFS.framework"]
fonts = ["PingFang*"]
optional = ["usr/libexec/nonexistent_helper"]

[launchd]
enable = ["com.apple.diskimagesiod"]
disable = ["com.apple.unused.agent"]
"#,
        )
        .unwrap();

        let pack = FeaturePack::load(&feat_dir).unwrap();
        let rep = apply_feature_to_root(&src, &dst_sys, &dst_data, &pack, false, false).unwrap();
        assert_eq!(rep.copied_paths, 2);
        assert_eq!(rep.copied_fonts, 1);
        assert_eq!(rep.skipped_optional, 1);
        assert!(dst_sys.join("usr/bin/hdiutil").is_file());
        assert!(dst_sys
            .join("System/Library/PrivateFrameworks/APFS.framework/APFS")
            .is_file());
        assert!(dst_sys.join("System/Library/Fonts/PingFang.ttc").is_file());
        assert!(!dst_sys.join("System/Library/Fonts/Other.ttf").exists());

        let (sys_ld, _) = crate::launchd_tune::list_launchd_overrides(&dst_data, 501).unwrap();
        assert_eq!(sys_ld.get("com.apple.diskimagesiod"), Some(&false));
        assert_eq!(sys_ld.get("com.apple.unused.agent"), Some(&true));
    }

    #[test]
    fn mirror_var_skeleton_preserves_dirs_and_modes_without_copying_files() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_data");
        let dst = tmp.path().join("dst_data");
        let src_var = src.join("private/var");
        fs::create_dir_all(src_var.join("root")).unwrap();
        fs::create_dir_all(src_var.join("select")).unwrap();
        fs::create_dir_all(src_var.join("tmp")).unwrap();
        fs::create_dir_all(src_var.join(".hidden")).unwrap();
        fs::write(src_var.join("root/secret.txt"), b"must not be copied").unwrap();
        fs::set_permissions(src_var.join("root"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(src_var.join("tmp"), fs::Permissions::from_mode(0o1777)).unwrap();

        mirror_var_skeleton(&src, &dst, false).unwrap();

        assert!(dst.join("private/var/root").is_dir());
        assert!(dst.join("private/var/select").is_dir());
        assert!(dst.join("private/var/tmp").is_dir());
        assert!(!dst.join("private/var/.hidden").exists());
        assert!(!dst.join("private/var/root/secret.txt").exists());
        assert_eq!(
            fs::metadata(dst.join("private/var/root"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o750
        );
        assert_eq!(
            fs::metadata(dst.join("private/var/tmp"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o1777
        );
    }
}
