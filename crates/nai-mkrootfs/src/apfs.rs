//! Zero-`diskutil` macOS APFS, GPT, `hdiutil`, `ioreg`, and `APFS.framework` primitives.
//!
//! Preserves all 4 battle-tested performance bypasses from `tools/naios_mkrootfs/apfs.py`:
//! 1. Direct `APFS.framework` (`dlopen` + `APFSVolumeCreate` + `APFSContainerVolumeGroupAdd`, ~0.18s)
//! 2. Topology discovery via `ioreg -a -r -c IOMedia -l` (zero `diskutil list` / `storagekitd`)
//! 3. Direct `mount -t apfs -o nobrowse,noatime` (zero `diskarbitrationd` 12–36s stalls)
//! 4. Direct BSD `umount` + `fsck_apfs -n` (zero `storagekitd` CacheDelete stalls)

use anyhow::{anyhow, bail, Context, Result};
use plist::Value as PlistValue;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use uuid::Uuid;

pub const GPT_TYPE_APPLE_APFS_ISC: &str = "69646961-6700-11AA-AA11-00306543ECAC";
pub const GPT_TYPE_APPLE_APFS: &str = "7C3457EF-0000-11AA-AA11-00306543ECAC";
pub const GPT_TYPE_BASIC_DATA: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
pub const ISC_P1_OFF: u64 = 40 * 512;
pub const ISC_P1_LEN: u64 = 1_024_000 * 512;

/// RAII cleanup guard ensuring every mounted APFS volume and `hdiutil`-attached device is released
/// in reverse order even if a step errors out.
#[derive(Default)]
pub struct CleanupGuard {
    mounts: Mutex<Vec<PathBuf>>,
    devs: Mutex<Vec<String>>,
}

impl CleanupGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_mount(&self, mp: PathBuf) {
        let mut g = self.mounts.lock().unwrap();
        if !g.contains(&mp) {
            g.push(mp);
        }
    }

    pub fn unregister_mount(&self, mp: &Path) {
        let mut g = self.mounts.lock().unwrap();
        g.retain(|p| p != mp);
    }

    pub fn register_dev(&self, dev: String) {
        let mut g = self.devs.lock().unwrap();
        if !g.contains(&dev) {
            g.push(dev);
        }
    }

    pub fn unregister_dev(&self, dev: &str) {
        let mut g = self.devs.lock().unwrap();
        g.retain(|d| d != dev);
    }

    pub fn cleanup_all(&self) {
        let mounts: Vec<PathBuf> = {
            let mut g = self.mounts.lock().unwrap();
            std::mem::take(&mut *g)
        };
        for mp in mounts.into_iter().rev() {
            let _ = Command::new("umount").arg("-f").arg(&mp).output();
        }
        let devs: Vec<String> = {
            let mut g = self.devs.lock().unwrap();
            std::mem::take(&mut *g)
        };
        for dev in devs.into_iter().rev() {
            let _ = Command::new("hdiutil")
                .args(["detach", "-force", &dev])
                .output();
        }
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        self.cleanup_all();
    }
}

pub fn run_cmd(program: &str, args: &[&str]) -> Result<Output> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("spawn {program} {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "{program} {:?} failed ({}): {}",
            args,
            out.status,
            stderr.trim()
        );
    }
    Ok(out)
}

fn is_whole_disk_dev(s: &str) -> bool {
    s.strip_prefix("/dev/disk")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn pick_whole_disk_dev(entities: &[PlistValue]) -> Result<String> {
    for ent in entities {
        if let Some(d) = ent.as_dictionary() {
            let dev = d.get("dev-entry").and_then(|v| v.as_string()).unwrap_or("");
            let hint = d
                .get("content-hint")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            if is_whole_disk_dev(dev) && hint.contains("partition_scheme") {
                return Ok(dev.to_string());
            }
        }
    }
    let all_devs: Vec<&str> = entities
        .iter()
        .filter_map(|e| e.as_dictionary()?.get("dev-entry")?.as_string())
        .collect();
    if let Some(whole) = all_devs.iter().copied().find(|d| is_whole_disk_dev(d)) {
        return Ok(whole.to_string());
    }
    let first = all_devs
        .first()
        .ok_or_else(|| anyhow!("hdiutil attach returned no dev-entry"))?;
    // Strip trailing `sN` slice suffix if present.
    if let Some(idx) = first.rfind('s') {
        if first[idx + 1..].chars().all(|c| c.is_ascii_digit()) {
            return Ok(first[..idx].to_string());
        }
    }
    Ok((*first).to_string())
}

/// Attach a `.raw`/`.img` disk image without auto-mounting via `hdiutil attach -nomount -plist`.
pub fn hdiutil_attach_raw(img: &Path, readonly: bool, guard: &CleanupGuard) -> Result<String> {
    let img_s = img.to_string_lossy();
    let mut args = vec![
        "attach",
        "-imagekey",
        "diskimage-class=CRawDiskImage",
        "-nobrowse",
        "-noverify",
        "-nomount",
        "-plist",
    ];
    if readonly {
        args.push("-readonly");
    }
    args.push(&img_s);
    let out = run_cmd("hdiutil", &args)?;
    let doc: PlistValue = plist::from_bytes(&out.stdout).context("parse hdiutil attach plist")?;
    let entities = doc
        .as_dictionary()
        .and_then(|d| d.get("system-entities"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            anyhow!(
                "hdiutil attach returned no system-entities for {}",
                img.display()
            )
        })?;
    let dev = pick_whole_disk_dev(entities)?;
    guard.register_dev(dev.clone());
    Ok(dev)
}

/// Attach a `.dmg` (e.g. Cryptex `os.dmg` / `app.dmg`) read-only without mounting.
/// Returns `(whole_dev, apfs_volume_dev)`.
pub fn hdiutil_attach_dmg(dmg: &Path, guard: &CleanupGuard) -> Result<(String, String)> {
    let dmg_s = dmg.to_string_lossy();
    let out = run_cmd(
        "hdiutil",
        &[
            "attach",
            "-readonly",
            "-nobrowse",
            "-noverify",
            "-nomount",
            "-plist",
            &dmg_s,
        ],
    )?;
    let doc: PlistValue = plist::from_bytes(&out.stdout).context("parse hdiutil dmg plist")?;
    let entities = doc
        .as_dictionary()
        .and_then(|d| d.get("system-entities"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("hdiutil attach returned no entities for {}", dmg.display()))?;
    let base_dev = pick_whole_disk_dev(entities)?;
    guard.register_dev(base_dev.clone());

    let mut apfs_vol = String::new();
    for ent in entities {
        if let Some(d) = ent.as_dictionary() {
            let dev_entry = d.get("dev-entry").and_then(|v| v.as_string()).unwrap_or("");
            let hint = d
                .get("content-hint")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let leaf = dev_entry.rsplit('/').next().unwrap_or("");
            if (hint.contains("Apple_APFS") || hint.contains("41504653-0000-11AA-AA11-0030654"))
                && leaf.contains('s')
            {
                apfs_vol = dev_entry.to_string();
                break;
            }
        }
    }
    if apfs_vol.is_empty() {
        for c in ioreg_find_containers(&base_dev)? {
            if let Some(v) = c.volumes.first() {
                apfs_vol = format!("/dev/{}", v.device_id);
                break;
            }
        }
    }
    if apfs_vol.is_empty() {
        bail!("no APFS volume found inside '{}'", dmg.display());
    }
    Ok((base_dev, apfs_vol))
}

pub fn hdiutil_detach(dev: &str, force: bool, retries: usize, guard: &CleanupGuard) -> Result<()> {
    guard.unregister_dev(dev);
    if force {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force", dev])
            .output();
        return Ok(());
    }
    for _ in 0..retries {
        let st = Command::new("hdiutil").args(["detach", dev]).output()?;
        if st.status.success() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    bail!("clean hdiutil detach failed for {dev}");
}

#[derive(Clone, Debug)]
pub struct ApfsVolumeInfo {
    pub device_id: String,
    pub roles: Vec<String>,
    pub uuid: String,
}

#[derive(Clone, Debug)]
pub struct ApfsContainerInfo {
    pub container_ref: String,
    pub store_content: String,
    pub volumes: Vec<ApfsVolumeInfo>,
}

fn ioreg_iomedia_roots() -> Result<Vec<PlistValue>> {
    let out = run_cmd("ioreg", &["-a", "-r", "-c", "IOMedia", "-l"])?;
    if out.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let val: PlistValue = plist::from_bytes(&out.stdout).context("parse ioreg IOMedia plist")?;
    Ok(val.as_array().cloned().unwrap_or_default())
}

fn ioreg_find_bsd_node<'a>(nodes: &'a [PlistValue], bsd_name: &str) -> Option<&'a PlistValue> {
    let mut stack: Vec<&PlistValue> = nodes.iter().collect();
    while let Some(cur) = stack.pop() {
        if let Some(d) = cur.as_dictionary() {
            if d.get("BSD Name").and_then(|v| v.as_string()) == Some(bsd_name) {
                return Some(cur);
            }
            if let Some(children) = d.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
                stack.extend(children.iter());
            }
        }
    }
    None
}

fn ioreg_collect_apfs_volumes(container_node: &PlistValue) -> Vec<ApfsVolumeInfo> {
    let mut vols = Vec::new();
    let mut stack = vec![container_node];
    while let Some(cur) = stack.pop() {
        if let Some(d) = cur.as_dictionary() {
            let content = d.get("Content").and_then(|v| v.as_string()).unwrap_or("");
            if content == "41504653-0000-11AA-AA11-00306543ECAC" {
                if let Some(bsd) = d.get("BSD Name").and_then(|v| v.as_string()) {
                    let roles: Vec<String> = d
                        .get("Role")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_string().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let uuid = d
                        .get("UUID")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    vols.push(ApfsVolumeInfo {
                        device_id: bsd.to_string(),
                        roles,
                        uuid,
                    });
                }
            }
            if let Some(children) = d.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
                stack.extend(children.iter());
            }
        }
    }
    vols
}

fn ioreg_collect_containers_under(
    node: &PlistValue,
    store_content: &str,
    out: &mut Vec<ApfsContainerInfo>,
) {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if let Some(d) = cur.as_dictionary() {
            let content = d.get("Content").and_then(|v| v.as_string()).unwrap_or("");
            if content == "EF57347C-0000-11AA-AA11-00306543ECAC" {
                if let Some(bsd) = d.get("BSD Name").and_then(|v| v.as_string()) {
                    out.push(ApfsContainerInfo {
                        container_ref: bsd.to_string(),
                        store_content: store_content.to_string(),
                        volumes: ioreg_collect_apfs_volumes(cur),
                    });
                }
                continue;
            }
            if let Some(children) = d.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
                stack.extend(children.iter());
            }
        }
    }
}

/// Resolve a block device spec: either a literal `/dev/diskN` path or `serial:<virtio-blk-id>`
/// (looked up deterministically via `ioreg -a -r -c IOBlockStorageDevice -l` so Guest VM scripts
/// never hardcode `/dev/disk1` vs `/dev/disk2`).
pub fn resolve_block_dev_spec(spec: &Path) -> Result<String> {
    let s = spec.to_string_lossy();
    let Some(want_serial) = s.strip_prefix("serial:") else {
        return Ok(s.to_string());
    };
    let out = run_cmd("ioreg", &["-a", "-r", "-c", "IOBlockStorageDevice", "-l"])?;
    let val: PlistValue =
        plist::from_bytes(&out.stdout).context("parse ioreg IOBlockStorageDevice plist")?;
    let roots = val.as_array().cloned().unwrap_or_default();
    let mut stack: Vec<&PlistValue> = roots.iter().collect();
    while let Some(cur) = stack.pop() {
        let Some(d) = cur.as_dictionary() else {
            continue;
        };
        let matched = d
            .get("Device Characteristics")
            .and_then(|v| v.as_dictionary())
            .and_then(|dc| dc.get("Serial Number"))
            .and_then(|v| v.as_string())
            .map(|sn| sn.trim() == want_serial)
            .unwrap_or(false)
            || d.get("Serial Number")
                .and_then(|v| v.as_string())
                .map(|sn| sn.trim() == want_serial)
                .unwrap_or(false);
        if matched {
            // Walk children to find the whole-disk IOMedia `BSD Name` (e.g. `disk2`)
            let mut sub_stack = vec![cur];
            while let Some(node) = sub_stack.pop() {
                if let Some(nd) = node.as_dictionary() {
                    if nd.get("Whole").and_then(|v| v.as_boolean()) == Some(true) {
                        if let Some(bsd) = nd.get("BSD Name").and_then(|v| v.as_string()) {
                            return Ok(format!("/dev/{bsd}"));
                        }
                    }
                    if let Some(ch) = nd.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
                        sub_stack.extend(ch.iter());
                    }
                }
            }
        }
        if let Some(ch) = d.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
            stack.extend(ch.iter());
        }
    }
    bail!("VirtIO-BLK device with serial '{want_serial}' not found in Guest IORegistry")
}

/// Discover synthesized APFS containers and volumes under a whole-disk device (`/dev/diskN`) via
/// `ioreg` (completely bypassing slow `diskutil` / `storagekitd`).
pub fn ioreg_find_containers(whole_dev: &str) -> Result<Vec<ApfsContainerInfo>> {
    let dev_id = whole_dev.strip_prefix("/dev/").unwrap_or(whole_dev);
    let roots = ioreg_iomedia_roots()?;
    let Some(root) = ioreg_find_bsd_node(&roots, dev_id) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if let Some(d) = cur.as_dictionary() {
            let bsd = d.get("BSD Name").and_then(|v| v.as_string()).unwrap_or("");
            let content = d.get("Content").and_then(|v| v.as_string()).unwrap_or("");
            if bsd != dev_id && bsd.starts_with(&format!("{dev_id}s")) {
                let mapped = match content {
                    GPT_TYPE_APPLE_APFS => "Apple_APFS",
                    GPT_TYPE_APPLE_APFS_ISC => "Apple_APFS_ISC",
                    other => other,
                };
                if mapped == "Apple_APFS" || mapped == "Apple_APFS_ISC" {
                    ioreg_collect_containers_under(cur, mapped, &mut out);
                }
                continue;
            }
            if let Some(children) = d.get("IORegistryEntryChildren").and_then(|v| v.as_array()) {
                stack.extend(children.iter());
            }
        }
    }
    Ok(out)
}

/// `(container_id, role -> device_id map, volume_id -> uuid map)`.
type ContainerVolumes = (String, BTreeMap<String, String>, BTreeMap<String, String>);

/// Find the APFS container matching `content_type` (`"Apple_APFS"` or `"Apple_APFS_ISC"`) and return
/// `(container_id, role -> device_id map, volume_id -> uuid map)`.
pub fn find_container_and_volumes(whole_dev: &str, content_type: &str) -> Result<ContainerVolumes> {
    for c in ioreg_find_containers(whole_dev)? {
        if c.store_content == content_type {
            let mut roles = BTreeMap::new();
            let mut uuids = BTreeMap::new();
            for v in c.volumes {
                uuids.insert(v.device_id.clone(), v.uuid.clone());
                for r in v.roles {
                    roles.entry(r).or_insert_with(|| v.device_id.clone());
                }
            }
            return Ok((c.container_ref, roles, uuids));
        }
    }
    bail!("APFS container ({content_type}) not found under {whole_dev}");
}

pub fn mount_apfs_ro(dev: &str, mp: &Path, guard: &CleanupGuard) -> Result<()> {
    fs::create_dir_all(mp)?;
    let dev_path = if dev.starts_with("/dev/") {
        dev.to_string()
    } else {
        format!("/dev/{dev}")
    };
    let mp_s = mp.to_string_lossy();
    for attempt in 0..6 {
        let out = Command::new("mount")
            .args([
                "-t",
                "apfs",
                "-o",
                "rdonly,nobrowse,noatime",
                &dev_path,
                &mp_s,
            ])
            .output()?;
        if out.status.success() {
            guard.register_mount(mp.to_path_buf());
            return Ok(());
        }
        let _ = Command::new("umount").args(["-f", &dev_path]).output();
        thread::sleep(Duration::from_millis(if attempt < 3 { 250 } else { 500 }));
    }
    run_cmd(
        "mount",
        &[
            "-t",
            "apfs",
            "-o",
            "rdonly,nobrowse,noatime",
            &dev_path,
            &mp_s,
        ],
    )?;
    guard.register_mount(mp.to_path_buf());
    Ok(())
}

/// Mount an APFS volume RW directly via BSD `mount -t apfs -o nobrowse,noatime` (bypassing
/// `diskarbitrationd` / `storagekitd` 12–36s stalls) and place `.metadata_never_index`.
pub fn mount_apfs_rw(vol_dev: &str, mp: &Path, guard: &CleanupGuard) -> Result<()> {
    fs::create_dir_all(mp)?;
    let dev_path = if vol_dev.starts_with("/dev/") {
        vol_dev.to_string()
    } else {
        format!("/dev/{vol_dev}")
    };
    let mp_s = mp.to_string_lossy();
    for attempt in 0..6 {
        let out = Command::new("mount")
            .args(["-t", "apfs", "-o", "nobrowse,noatime", &dev_path, &mp_s])
            .output()?;
        if out.status.success() {
            guard.register_mount(mp.to_path_buf());
            let _ = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(mp.join(".metadata_never_index"));
            return Ok(());
        }
        let _ = Command::new("umount").args(["-f", &dev_path]).output();
        thread::sleep(Duration::from_millis(if attempt < 3 { 250 } else { 500 }));
    }
    run_cmd(
        "mount",
        &["-t", "apfs", "-o", "nobrowse,noatime", &dev_path, &mp_s],
    )?;
    guard.register_mount(mp.to_path_buf());
    let _ = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(mp.join(".metadata_never_index"));
    Ok(())
}

/// Cleanly unmount all mountpoints via BSD `umount` (bypassing `storagekitd` CacheDelete stalls),
/// run `fsck_apfs -n` on the container, and detach the backing `hdiutil` device (when `detach_dev`
/// is `Some`).
pub fn unmount_fsck_and_detach(
    mps: &[PathBuf],
    container: &str,
    detach_dev: Option<&str>,
    guard: &CleanupGuard,
) -> Result<()> {
    for mp in mps.iter().rev() {
        let mp_s = mp.to_string_lossy();
        let mut unmounted = false;
        for _ in 0..12 {
            let out = Command::new("umount").arg(&*mp_s).output()?;
            if out.status.success() {
                unmounted = true;
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        if !unmounted {
            let _ = Command::new("umount").args(["-f", &*mp_s]).output();
        }
        guard.unregister_mount(mp);
    }
    let cont_dev = if container.starts_with("/dev/") {
        container.to_string()
    } else {
        format!("/dev/{container}")
    };
    if Path::new("/sbin/fsck_apfs").is_file() {
        run_cmd("/sbin/fsck_apfs", &["-n", &cont_dev])?;
    }
    if let Some(dev) = detach_dev {
        hdiutil_detach(dev, false, 8, guard)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Direct `APFS.framework` volume creation (zero `diskutil` / `storagekitd`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CreatedApfsVolumes {
    pub data_dev: String,
    pub system_dev: String,
    pub preboot_dev: String,
    pub volume_group_uuid: String,
}

/// Create `Data` (`0x40`), `naiOS-System` (`0x01`, grouped with `Data`), `Preboot` (`0x10`), and
/// `VM` (`0x08`) inside `dst_cont` directly via Apple's `APFS.framework` (~0.18s, zero `diskutil`).
/// Fails fast with an explicit error if `APFS.framework` returns a non-zero status.
#[cfg(target_os = "macos")]
pub fn create_apfs_volumes_fast(dst_cont: &str) -> Result<CreatedApfsVolumes> {
    use std::ffi::c_void;

    unsafe {
        let apfs_path =
            CString::new("/System/Library/PrivateFrameworks/APFS.framework/APFS").unwrap();
        let cf_path =
            CString::new("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
                .unwrap();
        let apfs = libc::dlopen(apfs_path.as_ptr(), libc::RTLD_LAZY);
        if apfs.is_null() {
            bail!("dlopen(APFS.framework) failed");
        }
        let cf = libc::dlopen(cf_path.as_ptr(), libc::RTLD_LAZY);
        if cf.is_null() {
            bail!("dlopen(CoreFoundation.framework) failed");
        }

        macro_rules! sym {
            ($lib:expr, $name:literal, $ty:ty) => {{
                let cname = CString::new($name).unwrap();
                let p = libc::dlsym($lib, cname.as_ptr());
                if p.is_null() {
                    bail!("missing symbol {}", $name);
                }
                std::mem::transmute::<*mut c_void, $ty>(p)
            }};
        }

        type CfDictCreateMutableFn =
            unsafe extern "C" fn(*const c_void, isize, *const c_void, *const c_void) -> *mut c_void;
        type CfDictSetValueFn = unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void);
        type CfDictGetValueFn = unsafe extern "C" fn(*const c_void, *const c_void) -> *const c_void;
        type CfStrCreateFn =
            unsafe extern "C" fn(*const c_void, *const libc::c_char, u32) -> *const c_void;
        type CfNumCreateFn =
            unsafe extern "C" fn(*const c_void, isize, *const c_void) -> *const c_void;
        type CfNumGetValueFn = unsafe extern "C" fn(*const c_void, isize, *mut c_void) -> bool;
        type CfArrCreateFn = unsafe extern "C" fn(
            *const c_void,
            *const *const c_void,
            isize,
            *const c_void,
        ) -> *const c_void;
        type CfReleaseFn = unsafe extern "C" fn(*const c_void);
        type ApfsVolCreateFn = unsafe extern "C" fn(*const libc::c_char, *mut c_void) -> i32;
        type ApfsVgAddFn = unsafe extern "C" fn(*const libc::c_char, *const c_void, *mut u8) -> i32;

        let cf_dict_create = sym!(cf, "CFDictionaryCreateMutable", CfDictCreateMutableFn);
        let cf_dict_set = sym!(cf, "CFDictionarySetValue", CfDictSetValueFn);
        let cf_dict_get = sym!(cf, "CFDictionaryGetValue", CfDictGetValueFn);
        let cf_str_create = sym!(cf, "CFStringCreateWithCString", CfStrCreateFn);
        let cf_num_create = sym!(cf, "CFNumberCreate", CfNumCreateFn);
        let cf_num_get = sym!(cf, "CFNumberGetValue", CfNumGetValueFn);
        let cf_arr_create = sym!(cf, "CFArrayCreate", CfArrCreateFn);
        let cf_release = sym!(cf, "CFRelease", CfReleaseFn);

        let key_cb = sym!(cf, "kCFTypeDictionaryKeyCallBacks", *const c_void);
        let val_cb = sym!(cf, "kCFTypeDictionaryValueCallBacks", *const c_void);
        let arr_cb = sym!(cf, "kCFTypeArrayCallBacks", *const c_void);
        let cf_true_ptr = sym!(cf, "kCFBooleanTrue", *const *const c_void);
        let cf_true = *cf_true_ptr;

        let k_name = *sym!(apfs, "kAPFSVolumeNameKey", *const *const c_void);
        let k_role = *sym!(apfs, "kAPFSVolumeRoleKey", *const *const c_void);
        let k_noauto = *sym!(
            apfs,
            "kAPFSVolumeNoAutomountAtCreateKey",
            *const *const c_void
        );
        let k_sync = *sym!(
            apfs,
            "kAPFSVolumeCreateSynchronousKey",
            *const *const c_void
        );
        let k_fsidx = *sym!(apfs, "kAPFSVolumeFSIndexKey", *const *const c_void);

        let apfs_vol_create = sym!(apfs, "APFSVolumeCreate", ApfsVolCreateFn);
        let apfs_vg_add = sym!(apfs, "APFSContainerVolumeGroupAdd", ApfsVgAddFn);

        let cont_id = dst_cont.strip_prefix("/dev/").unwrap_or(dst_cont);
        let cont_c = CString::new(cont_id)?;

        let create_vol = |name: &str, role: i32| -> Result<i32> {
            let d = cf_dict_create(std::ptr::null(), 0, key_cb, val_cb);
            let cname = CString::new(name)?;
            let cf_name = cf_str_create(std::ptr::null(), cname.as_ptr(), 0x0800_0100);
            let rv = role;
            let cf_role = cf_num_create(std::ptr::null(), 3, (&rv as *const i32).cast());
            cf_dict_set(d, k_name, cf_name);
            cf_dict_set(d, k_role, cf_role);
            cf_dict_set(d, k_noauto, cf_true);
            cf_dict_set(d, k_sync, cf_true);
            let rc = apfs_vol_create(cont_c.as_ptr(), d);
            let mut out_idx: i32 = -1;
            let idx_ptr = cf_dict_get(d.cast_const(), k_fsidx);
            if !idx_ptr.is_null() {
                cf_num_get(idx_ptr, 3, (&mut out_idx as *mut i32).cast());
            }
            cf_release(cf_name);
            cf_release(cf_role);
            cf_release(d.cast_const());
            if rc != 0 || out_idx < 0 {
                bail!("APFSVolumeCreate({name}, role={role:#x}) failed on {cont_id}: rc={rc}");
            }
            Ok(out_idx)
        };

        // APFS roles: Data=0x40, System=0x01, Preboot=0x10, VM=0x08
        let data_idx = create_vol("Data", 0x0040)?;
        let sys_idx = create_vol("naiOS-System", 0x0001)?;

        let v_data: i8 = (data_idx + 1) as i8;
        let v_sys: i8 = (sys_idx + 1) as i8;
        let n_data = cf_num_create(std::ptr::null(), 1, (&v_data as *const i8).cast());
        let n_sys = cf_num_create(std::ptr::null(), 1, (&v_sys as *const i8).cast());
        let elems = [n_data, n_sys];
        let arr = cf_arr_create(std::ptr::null(), elems.as_ptr(), 2, arr_cb);
        let mut vg_bytes = [0u8; 16];
        let rc = apfs_vg_add(cont_c.as_ptr(), arr, vg_bytes.as_mut_ptr());
        cf_release(arr);
        cf_release(n_data);
        cf_release(n_sys);
        if rc != 0 {
            bail!("APFSContainerVolumeGroupAdd failed on {cont_id}: rc={rc}");
        }
        let vg_uuid = Uuid::from_bytes(vg_bytes)
            .hyphenated()
            .to_string()
            .to_ascii_uppercase();

        let pb_idx = create_vol("Preboot", 0x0010)?;
        let _vm_idx = create_vol("VM", 0x0008)?;

        Ok(CreatedApfsVolumes {
            data_dev: format!("{cont_id}s{}", data_idx + 1),
            system_dev: format!("{cont_id}s{}", sys_idx + 1),
            preboot_dev: format!("{cont_id}s{}", pb_idx + 1),
            volume_group_uuid: vg_uuid,
        })
    }
}

#[cfg(not(target_os = "macos"))]
pub fn create_apfs_volumes_fast(_dst_cont: &str) -> Result<CreatedApfsVolumes> {
    bail!("APFS.framework volume creation is only supported on macOS")
}

// ---------------------------------------------------------------------------
// Pure-Rust GPT generation, CRC32 verification & `p1` Type GUID patching
// ---------------------------------------------------------------------------

fn uuid_to_gpt_mixed_endian(s: &str) -> Result<[u8; 16]> {
    let u = Uuid::parse_str(s).with_context(|| format!("invalid GPT UUID '{s}'"))?;
    let (d1, d2, d3, d4) = u.as_fields();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..16].copy_from_slice(d4);
    Ok(out)
}

fn build_gpt_header(
    my_lba: u64,
    alt_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: &[u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32fast::hash(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

fn write_gpt_layout(f: &mut File, total_bytes: u64, defer_isc: bool) -> Result<()> {
    let sectors = total_bytes / 512;
    if sectors < 2_048_000 {
        bail!("disk size ({total_bytes} bytes) too small for macOS GPT layout");
    }

    // Protective MBR at LBA 0
    let mut mbr = [0u8; 512];
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_len = (sectors.saturating_sub(1)).min(u32::MAX as u64) as u32;
    mbr[446 + 12..446 + 16].copy_from_slice(&mbr_len.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let p1_start: u64 = 40;
    let p1_end: u64 = p1_start + 1_024_000 - 1;
    let p2_start: u64 = p1_end + 1;
    let p2_end: u64 = sectors - 34;

    let p1_type = uuid_to_gpt_mixed_endian(if defer_isc {
        GPT_TYPE_BASIC_DATA
    } else {
        GPT_TYPE_APPLE_APFS_ISC
    })?;
    let p2_type = uuid_to_gpt_mixed_endian(GPT_TYPE_APPLE_APFS)?;
    let p1_guid = uuid_to_gpt_mixed_endian(&Uuid::new_v4().to_string())?;
    let p2_guid = uuid_to_gpt_mixed_endian(&Uuid::new_v4().to_string())?;
    let disk_guid = uuid_to_gpt_mixed_endian(&Uuid::new_v4().to_string())?;

    let mut entries = vec![0u8; 128 * 128];
    let write_entry = |buf: &mut [u8],
                       idx: usize,
                       type_g: &[u8; 16],
                       part_g: &[u8; 16],
                       s: u64,
                       e: u64,
                       name: &str| {
        let base = idx * 128;
        buf[base..base + 16].copy_from_slice(type_g);
        buf[base + 16..base + 32].copy_from_slice(part_g);
        buf[base + 32..base + 40].copy_from_slice(&s.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&e.to_le_bytes());
        for (i, ch) in name.encode_utf16().take(35).enumerate() {
            let off = base + 56 + i * 2;
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
    };
    write_entry(
        &mut entries,
        0,
        &p1_type,
        &p1_guid,
        p1_start,
        p1_end,
        "iBootSystemContainer",
    );
    write_entry(
        &mut entries,
        1,
        &p2_type,
        &p2_guid,
        p2_start,
        p2_end,
        "Container",
    );

    let entries_crc = crc32fast::hash(&entries);
    let pri_hdr = build_gpt_header(1, sectors - 1, 34, sectors - 34, &disk_guid, 2, entries_crc);
    let sec_hdr = build_gpt_header(
        sectors - 1,
        1,
        34,
        sectors - 34,
        &disk_guid,
        sectors - 33,
        entries_crc,
    );

    // Combine LBA 0..34 into a single aligned 17 KiB write so raw character devices (`/dev/rdiskN`)
    // always receive block-aligned I/O.
    let mut head = Vec::with_capacity(34 * 512);
    head.extend_from_slice(&mbr);
    head.extend_from_slice(&pri_hdr);
    head.extend_from_slice(&entries);
    f.seek(SeekFrom::Start(0))?;
    f.write_all(&head)?;

    let mut tail = Vec::with_capacity(33 * 512);
    tail.extend_from_slice(&entries);
    tail.extend_from_slice(&sec_hdr);
    f.seek(SeekFrom::Start((sectors - 33) * 512))?;
    f.write_all(&tail)?;
    // Note: raw macOS character devices (`/dev/rdiskN`) are unbuffered and return ENOTTY on F_FULLFSYNC.
    let _ = f.sync_all();
    Ok(())
}

/// Write a minimal single-partition GPT disk image (`p1` at LBA 40 = `ISC_P1_OFF`, length `ISC_P1_LEN`,
/// Type = `GPT_TYPE_APPLE_APFS_ISC`) so an isolated ISC partition can be attached via `hdiutil`,
/// updated with `LocalPolicy/<dst_vg_uuid>`, fsck'd, and copied back to `/dev/rdiskNs1` without ever
/// reopening an active whole block device.
pub fn create_isolated_isc_gpt_disk(dst_raw: &Path) -> Result<()> {
    let p1_start: u64 = 40;
    let p1_sectors: u64 = ISC_P1_LEN / 512;
    let p1_end: u64 = p1_start + p1_sectors - 1;
    let total_sectors: u64 = p1_end + 34;
    let total_bytes: u64 = total_sectors * 512;

    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(dst_raw)?;
    f.set_len(total_bytes)?;

    let mut mbr = [0u8; 512];
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_len = (total_sectors - 1).min(u32::MAX as u64) as u32;
    mbr[446 + 12..446 + 16].copy_from_slice(&mbr_len.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let p1_type = uuid_to_gpt_mixed_endian(GPT_TYPE_APPLE_APFS_ISC)?;
    let p1_guid = uuid_to_gpt_mixed_endian(&Uuid::new_v4().to_string())?;
    let disk_guid = uuid_to_gpt_mixed_endian(&Uuid::new_v4().to_string())?;

    let mut entries = vec![0u8; 128 * 128];
    entries[0..16].copy_from_slice(&p1_type);
    entries[16..32].copy_from_slice(&p1_guid);
    entries[32..40].copy_from_slice(&p1_start.to_le_bytes());
    entries[40..48].copy_from_slice(&p1_end.to_le_bytes());
    for (i, ch) in "iBootSystemContainer".encode_utf16().enumerate() {
        let off = 56 + i * 2;
        entries[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    let entries_crc = crc32fast::hash(&entries);
    let pri_hdr = build_gpt_header(
        1,
        total_sectors - 1,
        34,
        total_sectors - 34,
        &disk_guid,
        2,
        entries_crc,
    );
    let sec_hdr = build_gpt_header(
        total_sectors - 1,
        1,
        34,
        total_sectors - 34,
        &disk_guid,
        total_sectors - 33,
        entries_crc,
    );

    f.seek(SeekFrom::Start(0))?;
    f.write_all(&mbr)?;
    f.write_all(&pri_hdr)?;
    f.write_all(&entries)?;
    f.seek(SeekFrom::Start((total_sectors - 33) * 512))?;
    f.write_all(&entries)?;
    f.write_all(&sec_hdr)?;
    f.sync_all()?;
    Ok(())
}

/// Create a fresh sparse GPT disk image with `p1` (500 MiB ISC slot) and `p2` (APFS main).
/// When `defer_isc == true`, `p1` is initially tagged `GPT_TYPE_BASIC_DATA` so macOS never collides
/// with the attached source image's `Apple_APFS_ISC` container UUID.
pub fn create_sparse_gpt_disk(
    dst_raw: &Path,
    virtual_size_gib: u64,
    defer_isc: bool,
) -> Result<()> {
    let total_bytes = virtual_size_gib * 1024 * 1024 * 1024;
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(dst_raw)
        .with_context(|| format!("create sparse GPT disk '{}'", dst_raw.display()))?;
    f.set_len(total_bytes)?;
    write_gpt_layout(&mut f, total_bytes, defer_isc)
}

/// Write a fresh macOS GPT layout (`p1` ISC + `p2` APFS) directly onto an attached raw block
/// device (`/dev/diskN` -> writes to `/dev/rdiskN` without `ftruncate`) and wait for macOS
/// `IOGUIDPartitionScheme` to expose `/dev/diskNs2`.
pub fn write_gpt_to_block_dev(
    whole_dev: &str,
    virtual_size_gib: u64,
    defer_isc: bool,
) -> Result<()> {
    let dev_leaf = whole_dev.strip_prefix("/dev/").unwrap_or(whole_dev);
    let rdev = format!("/dev/r{dev_leaf}");
    let total_bytes = virtual_size_gib * 1024 * 1024 * 1024;
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rdev)
            .with_context(|| format!("open raw block device '{rdev}'"))?;
        write_gpt_layout(&mut f, total_bytes, defer_isc)?;
    }
    let p2 = PathBuf::from(format!("/dev/{dev_leaf}s2"));
    for _ in 0..40 {
        if p2.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!(
        "partition '{}' did not appear after writing GPT to '{whole_dev}'",
        p2.display()
    )
}

/// Update Partition 1's GPT Type GUID in both primary and backup GPT tables and recompute CRCs.
/// Works on both regular `.raw` files AND raw macOS block devices (`/dev/diskN` -> `/dev/rdiskN`).
pub fn set_gpt_p1_type_guid(raw_img: &Path, type_guid: &str) -> Result<()> {
    let guid_bytes = uuid_to_gpt_mixed_endian(type_guid)?;
    let s = raw_img.to_string_lossy();
    let open_path = if s.starts_with("/dev/disk") {
        PathBuf::from(s.replacen("/dev/disk", "/dev/rdisk", 1))
    } else {
        raw_img.to_path_buf()
    };
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&open_path)
        .with_context(|| format!("open '{}' for GPT p1 patch", open_path.display()))?;

    let mut pri = vec![0u8; 33 * 512];
    f.seek(SeekFrom::Start(512))?;
    f.read_exact(&mut pri)?;
    if &pri[0..8] != b"EFI PART" {
        bail!(
            "'{}' does not have a valid primary GPT header",
            raw_img.display()
        );
    }
    let backup_lba = u64::from_le_bytes(pri[32..40].try_into().unwrap());
    let backup_arr_lba = backup_lba.saturating_sub(32);

    pri[512..528].copy_from_slice(&guid_bytes);
    let entries_crc = crc32fast::hash(&pri[512..512 + 128 * 128]);

    // Recompute primary header CRC
    pri[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    pri[16..20].fill(0);
    let pri_crc = crc32fast::hash(&pri[0..92]);
    pri[16..20].copy_from_slice(&pri_crc.to_le_bytes());

    let mut sec_hdr = [0u8; 512];
    f.seek(SeekFrom::Start(backup_lba * 512))?;
    f.read_exact(&mut sec_hdr)?;
    sec_hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    sec_hdr[16..20].fill(0);
    let sec_crc = crc32fast::hash(&sec_hdr[0..92]);
    sec_hdr[16..20].copy_from_slice(&sec_crc.to_le_bytes());

    f.seek(SeekFrom::Start(512))?;
    f.write_all(&pri)?;
    let mut tail = Vec::with_capacity(33 * 512);
    tail.extend_from_slice(&pri[512..512 + 128 * 128]);
    tail.extend_from_slice(&sec_hdr);
    f.seek(SeekFrom::Start(backup_arr_lba * 512))?;
    f.write_all(&tail)?;
    let _ = f.sync_all();
    Ok(())
}

/// Format `p2` directly on an already-attached whole block device (`/dev/diskN`, zero `hdiutil`),
/// wait for `AppleAPFSContainer` synthesis, and create Data/System(grouped)/Preboot/VM via `APFS.framework`.
pub fn format_fresh_apfs_volumes_on_block_dev(
    whole_dev: &str,
) -> Result<(String, CreatedApfsVolumes)> {
    let dev_leaf = whole_dev.strip_prefix("/dev/").unwrap_or(whole_dev);
    let raw_p2 = format!("/dev/r{dev_leaf}s2");
    run_cmd("newfs_apfs", &["-C", &raw_p2])?;
    // Trigger kernel partition/container synthesis by opening & closing whole raw device briefly
    let _ = OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/dev/r{dev_leaf}"));

    let mut dst_cont = String::new();
    for _ in 0..40 {
        if let Ok((c, _, _)) = find_container_and_volumes(whole_dev, "Apple_APFS") {
            dst_cont = c;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    if dst_cont.is_empty() {
        bail!("APFS container not synthesized under '{whole_dev}' after newfs_apfs -C");
    }
    let vols = create_apfs_volumes_fast(&dst_cont)?;
    Ok((dst_cont, vols))
}

/// Sparse-copy byte range `[offset..offset+len)` from `src_raw` into `dst_raw` (skipping all-zero
/// 1 MiB blocks so APFS sparse holes stay unallocated).
pub fn sparse_copy_range(src_raw: &Path, dst_raw: &Path, offset: u64, len: u64) -> Result<()> {
    let mut src = File::open(src_raw)?;
    let mut dst = OpenOptions::new().read(true).write(true).open(dst_raw)?;
    src.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut rem = len;
    let mut cur = offset;
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        let n = src.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            dst.seek(SeekFrom::Start(cur))?;
            dst.write_all(&buf[..n])?;
        }
        cur += n as u64;
        rem -= n as u64;
    }
    Ok(())
}

/// Format `p2` of `work_img` via `newfs_apfs -C`, discover its container via `ioreg` (or
/// `hdiutil info -plist`), and create Data/System(grouped)/Preboot/VM via `APFS.framework`.
/// Returns `(attached_dev, container_id, CreatedApfsVolumes)`.
pub fn format_fresh_apfs_volumes(
    work_img: &Path,
    guard: &CleanupGuard,
) -> Result<(String, String, CreatedApfsVolumes)> {
    let attached = hdiutil_attach_raw(work_img, false, guard)?;
    let dev_leaf = attached.strip_prefix("/dev/").unwrap_or(&attached);
    let raw_p2 = format!("/dev/r{dev_leaf}s2");
    run_cmd("newfs_apfs", &["-C", &raw_p2])?;
    hdiutil_detach(&attached, false, 5, guard)?;

    let attached = hdiutil_attach_raw(work_img, false, guard)?;
    let mut dst_cont = String::new();
    for _ in 0..25 {
        if let Ok((c, _, _)) = find_container_and_volumes(&attached, "Apple_APFS") {
            dst_cont = c;
            break;
        }
        // Empty freshly formatted container may appear in `hdiutil info -plist` before IOMedia settles.
        if let Ok(info_out) = run_cmd("hdiutil", &["info", "-plist"]) {
            if let Ok(doc) = plist::from_bytes::<PlistValue>(&info_out.stdout) {
                if let Some(imgs) = doc
                    .as_dictionary()
                    .and_then(|d| d.get("images"))
                    .and_then(|v| v.as_array())
                {
                    for img_ent in imgs {
                        let ents = img_ent
                            .as_dictionary()
                            .and_then(|d| d.get("system-entities"))
                            .and_then(|v| v.as_array());
                        let Some(ents) = ents else { continue };
                        if ents.iter().any(|e| {
                            e.as_dictionary()
                                .and_then(|d| d.get("dev-entry"))
                                .and_then(|v| v.as_string())
                                == Some(attached.as_str())
                        }) {
                            for e in ents {
                                if let Some(d) = e.as_dictionary() {
                                    if d.get("content-hint").and_then(|v| v.as_string())
                                        == Some("EF57347C-0000-11AA-AA11-00306543ECAC")
                                    {
                                        if let Some(de) =
                                            d.get("dev-entry").and_then(|v| v.as_string())
                                        {
                                            dst_cont =
                                                de.strip_prefix("/dev/").unwrap_or(de).to_string();
                                            break;
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
        if !dst_cont.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    if dst_cont.is_empty() {
        bail!("failed to discover freshly formatted APFS container on {attached}");
    }
    let vols = create_apfs_volumes_fast(&dst_cont)?;
    Ok((attached, dst_cont, vols))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_gpt_disk_and_p1_guid_patch_keep_valid_crcs() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("gpt-test.raw");
        create_sparse_gpt_disk(&img, 4, true).unwrap();

        let mut f = File::open(&img).unwrap();
        assert_eq!(f.metadata().unwrap().len(), 4 * 1024 * 1024 * 1024);

        let mut hdr = [0u8; 512];
        f.seek(SeekFrom::Start(512)).unwrap();
        f.read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr[0..8], b"EFI PART");
        let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let mut check_hdr = hdr;
        check_hdr[16..20].fill(0);
        assert_eq!(crc32fast::hash(&check_hdr[0..92]), stored_crc);

        let mut p1_type = [0u8; 16];
        f.seek(SeekFrom::Start(1024)).unwrap();
        f.read_exact(&mut p1_type).unwrap();
        assert_eq!(
            p1_type,
            uuid_to_gpt_mixed_endian(GPT_TYPE_BASIC_DATA).unwrap()
        );
        drop(f);

        set_gpt_p1_type_guid(&img, GPT_TYPE_APPLE_APFS_ISC).unwrap();
        let mut f = File::open(&img).unwrap();
        f.seek(SeekFrom::Start(512)).unwrap();
        f.read_exact(&mut hdr).unwrap();
        let stored_crc2 = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let mut check_hdr2 = hdr;
        check_hdr2[16..20].fill(0);
        assert_eq!(crc32fast::hash(&check_hdr2[0..92]), stored_crc2);

        f.seek(SeekFrom::Start(1024)).unwrap();
        f.read_exact(&mut p1_type).unwrap();
        assert_eq!(
            p1_type,
            uuid_to_gpt_mixed_endian(GPT_TYPE_APPLE_APFS_ISC).unwrap()
        );
    }
}
