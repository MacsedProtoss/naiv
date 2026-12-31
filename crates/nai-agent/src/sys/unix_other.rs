use anyhow::Result;
use nai_protocol::AgentMemStats;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

pub(crate) fn default_exec_path() -> Option<&'static str> {
    None
}

pub(crate) fn resolve_guest_program(cmd: &str) -> String {
    cmd.to_owned()
}

pub(crate) fn platform_daemon_init() {}

pub(crate) fn ensure_guest_dual_stack_network() {}

pub(crate) fn lookup_supplementary_gids(username: Option<&str>, primary_gid: u32) -> Vec<u32> {
    let Some(name) = username else {
        return vec![primary_gid];
    };
    let Ok(c_name) = CString::new(name) else {
        return vec![primary_gid];
    };
    let mut ngroups: libc::c_int = 64;
    let mut buf: Vec<libc::gid_t> = vec![0; ngroups as usize];
    let rc = unsafe {
        libc::getgrouplist(
            c_name.as_ptr(),
            primary_gid as libc::gid_t,
            buf.as_mut_ptr(),
            &mut ngroups,
        )
    };
    if rc == -1 && ngroups > buf.len() as libc::c_int && ngroups <= 1024 {
        buf.resize(ngroups as usize, 0);
        let _ = unsafe {
            libc::getgrouplist(
                c_name.as_ptr(),
                primary_gid as libc::gid_t,
                buf.as_mut_ptr(),
                &mut ngroups,
            )
        };
    }
    let count = (ngroups.max(0) as usize).min(buf.len());
    #[allow(clippy::unnecessary_cast)]
    let mut gids: Vec<u32> = buf[..count].iter().map(|&g| g as u32).collect();
    if !gids.contains(&primary_gid) {
        gids.insert(0, primary_gid);
    }
    gids
}

pub(crate) unsafe fn initgroups_for_user(c_name: &CStr, gid: u32) -> i32 {
    libc::initgroups(c_name.as_ptr(), gid as libc::gid_t)
}

pub(crate) unsafe fn set_supplementary_groups(gids: &[libc::gid_t]) -> i32 {
    libc::setgroups(gids.len() as _, gids.as_ptr())
}

pub(crate) fn should_use_launchctl_asuser(_uid: u32) -> Option<PathBuf> {
    None
}

pub(crate) fn should_clean_macos_caches() -> bool {
    false
}

pub(crate) fn extra_quiesce_paths() -> &'static [&'static str] {
    &[]
}

pub(crate) fn fsync_full(fd: i32) -> bool {
    unsafe { libc::fsync(fd) == 0 }
}

pub(crate) fn strip_quarantine(_path: &Path) {}

pub(crate) fn query_guest_mem_stats() -> Result<AgentMemStats> {
    Ok(AgentMemStats::default())
}

pub(crate) fn halt_kernel() {}
