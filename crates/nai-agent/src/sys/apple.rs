use anyhow::Result;
use nai_protocol::AgentMemStats;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) fn default_exec_path() -> Option<&'static str> {
    if std::env::consts::OS == "ios" {
        Some(concat!(
            "/var/jb/usr/local/bin:/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:",
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        ))
    } else {
        None
    }
}

/// Resolve an executable name or fallback rootless bootstrap shell (`/bin/sh` -> `/var/jb/bin/sh`)
/// when `/` is sealed read-only on iOS guests.
pub(crate) fn resolve_guest_program(cmd: &str) -> String {
    let p = Path::new(cmd);
    if std::env::consts::OS == "ios" && p.is_absolute() {
        if p.exists() {
            return cmd.to_string();
        }
        if let Ok(rel) = p.strip_prefix("/") {
            let jb_candidate = Path::new("/var/jb").join(rel);
            if jb_candidate.exists() {
                return jb_candidate.display().to_string();
            }
        }
        if let Some(name) = p.file_name() {
            for dir in [
                "/var/jb/usr/local/bin",
                "/var/jb/usr/bin",
                "/var/jb/bin",
                "/var/jb/usr/sbin",
                "/var/jb/sbin",
            ] {
                let cand = Path::new(dir).join(name);
                if cand.exists() {
                    return cand.display().to_string();
                }
            }
        }
    }
    cmd.to_string()
}

/// Early daemon initialization before starting the Tokio runtime:
/// - When spawned under a non-root launchd user domain (`vphoned` `loadServices` loads bootstrap
///   plists into both `system` and `user/501`), exit `0` so only the `uid == 0` daemon stays up.
/// - Raise XNU Jetsam high-water mark and task limit to 1024 MiB via `memorystatus_control` when
///   available (prevents iOS's default 6 MB LaunchDaemon Jetsam cap during large streaming I/O).
pub(crate) fn platform_daemon_init() {
    if std::env::consts::OS != "ios" {
        return;
    }
    if unsafe { libc::geteuid() } != 0
        && std::env::var_os("XPC_SERVICE_NAME").as_deref()
            == Some(std::ffi::OsStr::new("run.naiv.agent"))
    {
        std::process::exit(0);
    }

    type MemStatusControlFn =
        unsafe extern "C" fn(u32, i32, u32, *mut libc::c_void, usize) -> libc::c_int;
    const MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK: u32 = 5;
    const MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT: u32 = 6;

    unsafe {
        let sym = libc::dlsym(libc::RTLD_DEFAULT, c"memorystatus_control".as_ptr());
        if !sym.is_null() {
            let ctl: MemStatusControlFn = std::mem::transmute(sym);
            let pid = libc::getpid();
            let _ = ctl(
                MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK,
                pid,
                1024,
                std::ptr::null_mut(),
                0,
            );
            let _ = ctl(
                MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT,
                pid,
                1024,
                std::ptr::null_mut(),
                0,
            );
        }
    }
}

fn run_sbin_quiet(name: &str, args: &[&str]) -> bool {
    for dir in ["/sbin", "/usr/sbin", "/var/jb/sbin", "/var/jb/usr/sbin"] {
        let bin = Path::new(dir).join(name);
        if bin.is_file() {
            return Command::new(bin)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
        }
    }
    false
}

/// One-shot verification of guest `en0` dual-stack routing (`10.0.2.15/24` + `fd00:10:0:2::15/64`)
/// and `/private/var/run/resolv.conf`.
pub(crate) fn ensure_guest_dual_stack_network() {
    if unsafe { libc::geteuid() } != 0 || unsafe { libc::if_nametoindex(c"en0".as_ptr()) } == 0 {
        return;
    }
    let (mut has_v4, has_v6) = inspect_en0_guest_ips();
    if !has_v4 && std::env::consts::OS == "ios" {
        has_v4 = run_sbin_quiet(
            "ifconfig",
            &["en0", "inet", "10.0.2.15", "netmask", "255.255.255.0", "up"],
        );
    }
    if !has_v4 {
        return;
    }
    if std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("8.8.8.8:53"))
        .is_err()
    {
        let _ = run_sbin_quiet("route", &["-n", "add", "default", "10.0.2.2"]);
    }
    if !has_v6 {
        let _ = run_sbin_quiet(
            "ifconfig",
            &[
                "en0",
                "inet6",
                "fd00:10:0:2::15",
                "prefixlen",
                "64",
                "alias",
            ],
        );
    }
    if std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:4860:4860::8888]:53"))
        .is_err()
    {
        let _ = run_sbin_quiet(
            "route",
            &["-n", "add", "-inet6", "default", "fd00:10:0:2::2"],
        );
    }
    let resolv = Path::new("/private/var/run/resolv.conf");
    if !resolv.exists() {
        let _ = std::fs::write(resolv, "nameserver 10.0.2.3\n");
    }
}

fn inspect_en0_guest_ips() -> (bool, bool) {
    const EXPECTED_V4: [u8; 4] = [10, 0, 2, 15];
    const EXPECTED_V6: [u8; 16] = [
        0xfd, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x15,
    ];
    let mut has_v4 = false;
    let mut has_v6 = false;
    unsafe {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) != 0 || addrs.is_null() {
            return (false, false);
        }
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null()
                && !ifa.ifa_addr.is_null()
                && CStr::from_ptr(ifa.ifa_name).to_bytes() == b"en0"
            {
                let fam = i32::from((*ifa.ifa_addr).sa_family);
                if fam == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    if sin.sin_addr.s_addr.to_ne_bytes() == EXPECTED_V4 {
                        has_v4 = true;
                    }
                } else if fam == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    if sin6.sin6_addr.s6_addr == EXPECTED_V6 {
                        has_v6 = true;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(addrs);
    }
    (has_v4, has_v6)
}

pub(crate) fn lookup_supplementary_gids(username: Option<&str>, primary_gid: u32) -> Vec<u32> {
    let Some(name) = username else {
        return vec![primary_gid];
    };
    let Ok(c_name) = CString::new(name) else {
        return vec![primary_gid];
    };
    let mut ngroups: libc::c_int = 64;
    let mut buf: Vec<libc::c_int> = vec![0; ngroups as usize];
    let rc = unsafe {
        libc::getgrouplist(
            c_name.as_ptr(),
            primary_gid as libc::c_int,
            buf.as_mut_ptr(),
            &mut ngroups,
        )
    };
    if rc == -1 && ngroups > buf.len() as libc::c_int && ngroups <= 1024 {
        buf.resize(ngroups as usize, 0);
        let _ = unsafe {
            libc::getgrouplist(
                c_name.as_ptr(),
                primary_gid as libc::c_int,
                buf.as_mut_ptr(),
                &mut ngroups,
            )
        };
    }
    let count = (ngroups.max(0) as usize).min(buf.len());
    let mut gids: Vec<u32> = buf[..count].iter().map(|&g| g as u32).collect();
    if !gids.contains(&primary_gid) {
        gids.insert(0, primary_gid);
    }
    // XNU `setgroups(2)` rejects `ngroups > NGROUPS_MAX` (16) with `EINVAL`.
    gids.truncate(16);
    gids
}

pub(crate) unsafe fn initgroups_for_user(c_name: &CStr, gid: u32) -> i32 {
    libc::initgroups(c_name.as_ptr(), gid as libc::c_int)
}

pub(crate) unsafe fn set_supplementary_groups(gids: &[libc::gid_t]) -> i32 {
    libc::setgroups(gids.len() as libc::c_int, gids.as_ptr())
}

pub(crate) fn should_use_launchctl_asuser(uid: u32) -> Option<PathBuf> {
    if std::env::consts::OS != "macos" || uid == 0 || unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let launchctl = Path::new("/bin/launchctl");
    if !launchctl.is_file() {
        return None;
    }
    let self_exe = std::env::current_exe().ok()?;
    for domain in [format!("gui/{uid}"), format!("user/{uid}")] {
        if let Ok(st) = Command::new(launchctl)
            .args(["print", &domain])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if st.success() {
                return Some(self_exe);
            }
        }
    }
    None
}

pub(crate) fn should_clean_macos_caches() -> bool {
    std::env::consts::OS == "macos"
}

pub(crate) fn extra_quiesce_paths() -> &'static [&'static str] {
    if std::env::consts::OS == "ios" {
        &["/private/var"]
    } else {
        &[]
    }
}

pub(crate) fn fsync_full(fd: i32) -> bool {
    unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) == 0 || libc::fsync(fd) == 0 }
}

pub(crate) fn strip_quarantine(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            let _ = libc::removexattr(
                c_path.as_ptr(),
                c"com.apple.quarantine".as_ptr(),
                libc::XATTR_NOFOLLOW,
            );
        }
    }
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = CString::new(name).ok()?;
    let mut val64: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut val64 as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        return Some(if len == 4 { val64 & 0xffff_ffff } else { val64 });
    }
    None
}

pub(crate) fn query_guest_mem_stats() -> Result<AgentMemStats> {
    #[repr(C)]
    #[derive(Default)]
    struct VmStatistics64 {
        free_count: u32,
        active_count: u32,
        inactive_count: u32,
        wire_count: u32,
        zero_fill_count: u64,
        reactivations: u64,
        pageins: u64,
        pageouts: u64,
        faults: u64,
        cow_faults: u64,
        lookups: u64,
        hits: u64,
        purges: u64,
        purgeable_count: u32,
        speculative_count: u32,
        decompressions: u64,
        compressions: u64,
        swapins: u64,
        swapouts: u64,
        total_uncompressed_pages_in_compressor: u32,
        compressor_page_count: u32,
        throttled_count: u32,
        external_page_count: u32,
        internal_page_count: u32,
    }
    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics64(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_out_cnt: *mut u32,
        ) -> i32;
    }
    const HOST_VM_INFO64: i32 = 4;
    let mut stat = VmStatistics64::default();
    let mut count = (std::mem::size_of::<VmStatistics64>() / std::mem::size_of::<i32>()) as u32;
    let kr = unsafe {
        host_statistics64(
            mach_host_self(),
            HOST_VM_INFO64,
            &mut stat as *mut VmStatistics64 as *mut i32,
            &mut count,
        )
    };
    if kr != 0 {
        anyhow::bail!("host_statistics64(HOST_VM_INFO64) failed: kr={kr}");
    }
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let total_bytes = sysctl_u64("hw.memsize").unwrap_or(0);
    let memorystatus_level = sysctl_u64("kern.memorystatus_level").unwrap_or(0).min(100) as u32;
    let vm_pressure_level = sysctl_u64("kern.memorystatus_vm_pressure_level").unwrap_or(1) as u32;
    Ok(AgentMemStats {
        total_bytes,
        free_bytes: (stat.free_count as u64).saturating_mul(page_size),
        external_bytes: (stat.external_page_count as u64).saturating_mul(page_size),
        inactive_bytes: (stat.inactive_count as u64).saturating_mul(page_size),
        active_bytes: (stat.active_count as u64).saturating_mul(page_size),
        wire_bytes: (stat.wire_count as u64).saturating_mul(page_size),
        compressor_bytes: (stat.compressor_page_count as u64).saturating_mul(page_size),
        swapouts: stat.swapouts,
        memorystatus_level,
        vm_pressure_level,
    })
}

pub(crate) fn halt_kernel() {
    type Reboot3Fn = unsafe extern "C" fn(u64) -> libc::c_int;
    type RebootFn = unsafe extern "C" fn(libc::c_int) -> libc::c_int;
    const RB2_FULLREBOOT: u64 = 0x8000_0000_0000_0000;
    const RB_HALT_U64: u64 = 0x08;
    const RB_HALT: libc::c_int = 0x08;

    unsafe {
        if std::env::consts::OS == "ios" {
            let sym3 = libc::dlsym(libc::RTLD_DEFAULT, c"reboot3".as_ptr());
            if !sym3.is_null() {
                let rb3: Reboot3Fn = std::mem::transmute(sym3);
                if rb3(RB2_FULLREBOOT | RB_HALT_U64) == 0 {
                    return;
                }
            }
        }
        let sym = libc::dlsym(libc::RTLD_DEFAULT, c"reboot".as_ptr());
        if !sym.is_null() {
            let rb: RebootFn = std::mem::transmute(sym);
            let _ = rb(RB_HALT);
        }
    }
}
