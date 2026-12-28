//! `nai-agent`: Lightweight guest-side daemon for post-fork `ResumeContext` application,
//! automatic `virtio-fs` & `virtio-blk` mounting, streaming `exec` / PTY sessions,
//! bidirectional `cp`, graceful `poweroff`, and TCP port tunneling.

mod cp;
mod exec;
mod mounts;

use anyhow::Result;
use clap::Parser;
use mounts::{reconcile_mounts, MountResultItem};
use nai_protocol::{
    AgentCopyFromPathParams, AgentExecStreamParams, AgentMemStats, AgentMountDirective,
    AgentPathStat, AgentQuiesceFsParams, ResumeContext, NAI_AGENT_PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser, Debug)]
#[command(
    name = "nai-agent",
    about = "Lightweight guest agent for nai macOS VMs"
)]
struct Args {
    /// TCP listen address inside the guest (reached via `nai-manager` DIAL / dynamic proxy).
    #[arg(long, default_value = "0.0.0.0:9900")]
    listen: SocketAddr,
}

fn default_tunnel_host() -> String {
    "127.0.0.1".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum AgentReq {
    Ping,
    ApplyResume {
        ctx: ResumeContext,
    },
    ApplyMounts {
        #[serde(default)]
        mounts: Vec<AgentMountDirective>,
        #[serde(default)]
        unmount_paths: Vec<PathBuf>,
        /// Whether to fall back to `umount -f` when a normal unmount fails (default: `true`).
        /// Set to `false` for non-disruptive pre-snapshot unmounts so busy volumes fail cleanly.
        #[serde(default = "default_true")]
        force_unmount: bool,
    },
    ListMounts,
    Exec {
        cmd: String,
        args: Vec<String>,
    },
    /// Upgrade connection into a full-duplex binary-framed stream (pipe or PTY).
    ExecStream {
        #[serde(flatten)]
        params: AgentExecStreamParams,
    },
    /// Stat a path inside the guest (for `nai cp` destination resolution).
    StatPath {
        path: String,
        #[serde(default)]
        follow_link: bool,
    },
    /// Upgrade connection to stream a tar archive of `path` to host.
    CpDownload {
        path: String,
        #[serde(default)]
        follow_link: bool,
        #[serde(default)]
        user: Option<String>,
    },
    /// Upgrade connection to receive a tar archive from host and extract into `dest_dir`.
    CpUpload {
        dest_dir: String,
        #[serde(default)]
        archive: bool,
        #[serde(default)]
        user: Option<String>,
    },
    /// Stream a single regular file directly from guest disk without tar/pipe overhead.
    CpGetFile {
        path: String,
        #[serde(default)]
        follow_link: bool,
        #[serde(default)]
        user: Option<String>,
    },
    /// Stream a single regular file directly onto guest disk without tar/pipe overhead.
    CpPutFile {
        path: String,
        #[serde(default)]
        size: Option<u64>,
        #[serde(default)]
        mode: Option<u32>,
        #[serde(default)]
        archive: bool,
        #[serde(default)]
        user: Option<String>,
    },
    /// Trigger graceful OS shutdown (`shutdown -h now` -> `PSCI_SYSTEM_OFF`).
    Poweroff {
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Flush guest filesystem page cache (`sync()` + best-effort `F_FULLFSYNC`) before live layer
    /// sealing.
    QuiesceFs {
        #[serde(flatten)]
        params: AgentQuiesceFsParams,
    },
    /// Copy files/directories (or unpack an archive) directly from a mounted path (e.g.,
    /// `virtio-fs` build context or multi-stage root) into guest rootfs.
    CopyFromPath {
        #[serde(flatten)]
        params: AgentCopyFromPathParams,
    },
    /// Query 64-bit guest memory statistics and XNU memorystatus pressure level.
    MemStats,
    /// Upgrade this TCP connection into a raw bidirectional stream to `host:port` inside the guest
    /// (defaults to `127.0.0.1:<port>` so loopback-only services like Electron CDP are reachable).
    Tunnel {
        #[serde(default = "default_tunnel_host")]
        host: String,
        port: u16,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct AgentResp {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mounts: Option<Vec<MountResultItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stat: Option<AgentPathStat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_stats: Option<AgentMemStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
}

impl AgentResp {
    pub(crate) fn ok_empty() -> Self {
        Self {
            ok: true,
            output: None,
            error: None,
            mounts: None,
            stat: None,
            mem_stats: None,
            protocol_version: None,
            capabilities: None,
        }
    }

    pub(crate) fn ok_msg(msg: impl Into<String>) -> Self {
        Self {
            ok: true,
            output: Some(msg.into()),
            error: None,
            mounts: None,
            stat: None,
            mem_stats: None,
            protocol_version: None,
            capabilities: None,
        }
    }

    pub(crate) fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            output: None,
            error: Some(msg.into()),
            mounts: None,
            stat: None,
            mem_stats: None,
            protocol_version: None,
            capabilities: None,
        }
    }
}

pub(crate) async fn send_json_line(stream: &mut TcpStream, resp: &AgentResp) -> Result<()> {
    let mut out = serde_json::to_vec(resp)?;
    out.push(b'\n');
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args_os()
        .nth(1)
        .and_then(|a| a.into_string().ok())
        .as_deref()
        == Some(exec::INTERNAL_DROP_PRIVS_FLAG)
    {
        exec::run_internal_drop_privs_and_exit();
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let listener = TcpListener::bind(args.listen).await?;
    // Configure dual-stack guest IPv4/IPv6 routes asynchronously so TCP `:9900` readiness suffers
    // 0.0 ms latency. On fast cold boots (`nai-netinit --exec-agent`), `configd` IPMonitor can
    // finish initializing ~200–500 ms after `en0` comes up and flush the initial static default
    // route; re-checking twice in the background (zero subprocesses when already intact) ensures
    // outbound routing survives `configd` startup with zero boot-latency cost.
    std::thread::spawn(|| {
        ensure_guest_dual_stack_network();
        for delay_ms in [500u64, 1500] {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            ensure_guest_dual_stack_network();
        }
    });
    tracing::info!(listen = %args.listen, "nai-agent listening");
    serve_listener(listener).await
}

/// Idempotently configure fixed dual-stack IPv6 (`fd00:10:0:2::15/64`, gw `fd00:10:0:2::2`) and
/// `/private/var/run/resolv.conf` inside macOS guests when running as root on a VM interface
/// (`en0 = 10.0.2.15`).
///
/// Uses pure in-process `getifaddrs()` + in-kernel UDPv6 FIB lookup (`connect()`) so the common
/// Warm COW-fork `ApplyResume` path executes in < 0.1 ms with ZERO external subprocess spawns,
/// while still repairing any missing address, missing default IPv6 route, or missing `resolv.conf`.
fn ensure_guest_dual_stack_network() {
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let (has_vm_v4, has_vm_v6) = inspect_en0_guest_ips();
        if !has_vm_v4 {
            return;
        }
        let has_v4_default_route = has_kernel_ipv4_route();
        let has_v6_default_route = has_kernel_ipv6_route();
        let resolv_path = std::path::Path::new("/private/var/run/resolv.conf");
        let has_resolv = resolv_path.exists();
        if has_v4_default_route && has_vm_v6 && has_v6_default_route && has_resolv {
            return;
        }
        if !has_v4_default_route {
            let _ = Command::new("/sbin/route")
                .args(["-n", "add", "default", "10.0.2.2"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        if !has_vm_v6 {
            let _ = Command::new("/sbin/ifconfig")
                .args([
                    "en0",
                    "inet6",
                    "fd00:10:0:2::15",
                    "prefixlen",
                    "64",
                    "alias",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        if !has_v6_default_route {
            let _ = Command::new("/sbin/route")
                .args(["-n", "add", "-inet6", "default", "fd00:10:0:2::2"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        if !has_resolv {
            let _ = std::fs::write(resolv_path, "nameserver 10.0.2.3\n");
        }
    }
}

#[cfg(target_os = "macos")]
fn inspect_en0_guest_ips() -> (bool, bool) {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    const GUEST_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const GUEST_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 0x0015);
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
                let family = (*ifa.ifa_addr).sa_family as i32;
                if family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    if Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)) == GUEST_V4 {
                        has_v4 = true;
                    }
                } else if family == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    if Ipv6Addr::from(sin6.sin6_addr.s6_addr) == GUEST_V6 {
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

/// Low-cost heuristic in-kernel FIB probe via `UdpSocket::connect` (emits zero packets, spawns
/// zero subprocesses): verifies the guest kernel has a routable path to an external IPv6 address.
/// Pure in-process kernel FIB lookup via connected UDPv4 socket (no packet sent on the wire,
/// zero subprocesses): verifies the guest kernel has a routable path to an external IPv4 address.
#[cfg(target_os = "macos")]
fn has_kernel_ipv4_route() -> bool {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("8.8.8.8:53"))
        .is_ok()
}

#[cfg(target_os = "macos")]
fn has_kernel_ipv6_route() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:4860:4860::8888]:53"))
        .is_ok()
}

async fn serve_listener(listener: TcpListener) -> Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        tokio::spawn(handle_connection(stream));
    }
}

async fn handle_connection(stream: TcpStream) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
        return;
    }
    let req_line = line.trim().to_string();
    let buffered = reader.buffer().to_vec();
    let mut client = reader.into_inner();

    let req = match serde_json::from_str::<AgentReq>(&req_line) {
        Ok(r) => r,
        Err(e) => {
            let _ = send_json_line(&mut client, &AgentResp::err(format!("bad request: {e}"))).await;
            return;
        }
    };

    match req {
        AgentReq::Tunnel { host, port } => match TcpStream::connect((host.as_str(), port)).await {
            Ok(mut upstream) => {
                let _ = upstream.set_nodelay(true);
                let _ = client.set_nodelay(true);
                if send_json_line(&mut client, &AgentResp::ok_empty())
                    .await
                    .is_err()
                {
                    return;
                }
                if !buffered.is_empty() && upstream.write_all(&buffered).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut upstream,
                    256 * 1024,
                    256 * 1024,
                )
                .await;
            }
            Err(e) => {
                let _ = send_json_line(
                    &mut client,
                    &AgentResp::err(format!("tunnel connect {host}:{port} failed: {e}")),
                )
                .await;
            }
        },
        AgentReq::ExecStream { params } => {
            exec::handle_exec_stream(client, buffered, params).await;
        }
        AgentReq::CpDownload {
            path,
            follow_link,
            user,
        } => {
            cp::handle_cp_download(client, &path, follow_link, user.as_deref()).await;
        }
        AgentReq::CpUpload {
            dest_dir,
            archive,
            user,
        } => {
            cp::handle_cp_upload(client, buffered, &dest_dir, archive, user.as_deref()).await;
        }
        AgentReq::CpGetFile {
            path,
            follow_link,
            user,
        } => {
            cp::handle_cp_get_file(client, &path, follow_link, user.as_deref()).await;
        }
        AgentReq::CpPutFile {
            path,
            size,
            mode,
            archive,
            user,
        } => {
            cp::handle_cp_put_file(
                client,
                buffered,
                &path,
                size,
                mode,
                archive,
                user.as_deref(),
            )
            .await;
        }
        AgentReq::Poweroff { timeout_secs } => {
            let _ = send_json_line(
                &mut client,
                &AgentResp::ok_msg(format!(
                    "poweroff requested (timeout={}s)",
                    timeout_secs.unwrap_or(15)
                )),
            )
            .await;
            tokio::spawn(async move {
                // Brief grace yield so the TCP ack flushes before shutting down.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                trigger_poweroff();
            });
        }
        other => {
            let resp = tokio::task::spawn_blocking(move || handle_sync_req(other))
                .await
                .unwrap_or_else(|e| AgentResp::err(format!("agent worker panicked: {e}")));
            let _ = send_json_line(&mut client, &resp).await;
        }
    }
}

fn handle_sync_req(req: AgentReq) -> AgentResp {
    match req {
        AgentReq::Ping => {
            let mut resp = AgentResp::ok_msg("pong");
            resp.protocol_version = Some(NAI_AGENT_PROTOCOL_VERSION);
            resp.capabilities = Some(vec![
                "exec_stream".to_string(),
                "pgrp_kill".to_string(),
                "quiesce_fs".to_string(),
                "copy_from_path".to_string(),
                "settimeofday".to_string(),
                "poweroff_sync".to_string(),
                "mem_stats".to_string(),
            ]);
            resp
        }
        AgentReq::MemStats => match query_guest_mem_stats() {
            Ok(stats) => {
                let mut resp = AgentResp::ok_empty();
                resp.mem_stats = Some(stats);
                resp
            }
            Err(e) => AgentResp::err(format!("mem_stats failed: {e:#}")),
        },
        AgentReq::ApplyResume { ctx } => {
            ensure_guest_dual_stack_network();
            apply_resume_context(&ctx)
        }
        AgentReq::ApplyMounts {
            mounts,
            unmount_paths,
            force_unmount,
        } => apply_mounts_request(&mounts, &unmount_paths, force_unmount),
        AgentReq::ListMounts => run_exec("/sbin/mount", &[]),
        AgentReq::Exec { cmd, args } => run_exec(&cmd, &args),
        AgentReq::StatPath { path, follow_link } => {
            let mut resp = AgentResp::ok_empty();
            resp.stat = Some(cp::stat_guest_path(&path, follow_link));
            resp
        }
        AgentReq::QuiesceFs { params } => quiesce_fs(&params),
        AgentReq::CopyFromPath { params } => match cp::copy_from_path(&params) {
            Ok(msg) => AgentResp::ok_msg(msg),
            Err(e) => AgentResp::err(format!("{e:#}")),
        },
        _ => AgentResp::err("streaming op handled asynchronously"),
    }
}

fn quiesce_fs(params: &AgentQuiesceFsParams) -> AgentResp {
    if params.clean_caches && std::env::var_os("NAI_AGENT_SKIP_CLEAN_CACHES").is_none() {
        for dir in ["/tmp", "/Library/Caches"] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name == "nai-resume-context.json" {
                        continue;
                    }
                    let path = entry.path();
                    if path.is_dir() && !path.is_symlink() {
                        let _ = std::fs::remove_dir_all(&path);
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
    }
    unsafe {
        nix::libc::sync();
        nix::libc::sync();
    }
    let mut fsynced = 0usize;
    let mut targets: Vec<&str> = Vec::with_capacity(params.paths.len() + 1);
    targets.push("/");
    for p in &params.paths {
        if !p.is_empty() && p != "/" {
            targets.push(p.as_str());
        }
    }
    for path in targets {
        if let Ok(file) = std::fs::File::open(path) {
            use std::os::fd::AsRawFd;
            let fd = file.as_raw_fd();
            #[cfg(target_os = "macos")]
            unsafe {
                if nix::libc::fcntl(fd, nix::libc::F_FULLFSYNC) == 0 || nix::libc::fsync(fd) == 0 {
                    fsynced += 1;
                }
            }
            #[cfg(not(target_os = "macos"))]
            unsafe {
                if nix::libc::fsync(fd) == 0 {
                    fsynced += 1;
                }
            }
        }
    }
    let mut trimmed_ubc = false;
    if params.trim_ubc {
        // Custom nai-vm/xnu exposes `vm.naios_reclaim_now`; Stock macOS falls back to `/usr/sbin/purge`.
        trimmed_ubc = Command::new("/usr/sbin/sysctl")
            .args(["-w", "vm.naios_reclaim_now=1"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
            || Command::new("/usr/sbin/purge")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
    }
    AgentResp::ok_msg(format!(
        "quiesced (fsynced={fsynced}, trim_ubc={trimmed_ubc})"
    ))
}

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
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
        if len == 4 {
            return Some(val64 & 0xffff_ffff);
        }
        return Some(val64);
    }
    None
}

#[cfg(target_os = "macos")]
fn query_guest_mem_stats() -> Result<AgentMemStats> {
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

#[cfg(not(target_os = "macos"))]
fn query_guest_mem_stats() -> Result<AgentMemStats> {
    Ok(AgentMemStats::default())
}

pub(crate) fn host_time_ns_to_timeval(host_time_ns: u64) -> Option<nix::libc::timeval> {
    if host_time_ns == 0 {
        return None;
    }
    let secs = (host_time_ns / 1_000_000_000) as nix::libc::time_t;
    let usecs = ((host_time_ns % 1_000_000_000) / 1_000) as nix::libc::suseconds_t;
    Some(nix::libc::timeval {
        tv_sec: secs,
        tv_usec: usecs,
    })
}

fn trigger_poweroff() {
    // Test hook so unit/E2E tests can verify clean poweroff without shutting down the host Mac!
    if let Ok(marker) = std::env::var("NAI_AGENT_TEST_POWEROFF_MARKER") {
        if !marker.is_empty() {
            let _ = std::fs::write(&marker, b"poweroff\n");
        }
        if std::env::var("NAI_AGENT_TEST_EXIT_ON_POWEROFF").as_deref() == Ok("1") {
            std::process::exit(0);
        }
        return;
    }

    tracing::info!("unmounting non-root cache volumes and flushing guest page cache before halt");
    // Best-effort unmount of any attached build cache volumes so their APFS superblocks are clean
    // before kernel shutdown.
    if let Ok(entries) = std::fs::read_dir("/Volumes") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("nai-cache-") {
                let _ = Command::new("/sbin/umount").arg(entry.path()).status();
            }
        }
    }
    unsafe {
        nix::libc::sync();
        nix::libc::sync();
    }
    // Prefer `/sbin/halt` (WITHOUT `-q`) with a bounded 3s wait before falling back to
    // XNU `reboot(RB_HALT = 0x08)` directly:
    // - On Stock macOS, `/sbin/halt` flushes APFS and halts within ~0.5-2s.
    // - On Minimal headless macOS (where `powerd` / `opendirectoryd` are stripped or degraded),
    //   `/sbin/halt` can either exit 1 immediately OR block >30s waiting on launchd.
    // - Bounding `/sbin/halt` to 3s ensures we promptly invoke XNU `reboot(RB_HALT)` (without
    //   `RB_NOSYNC`), which cleanly flushes & unmounts all APFS volumes (`vfs_unmountall`) and
    //   triggers `PSCI_SYSTEM_OFF` in <0.5s!
    let mut halted_ok = false;
    if let Ok(mut child) = Command::new("/sbin/halt").spawn() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    halted_ok = st.success();
                    break;
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }
    if !halted_ok {
        #[cfg(target_os = "macos")]
        unsafe {
            extern "C" {
                fn reboot(howto: nix::libc::c_int) -> nix::libc::c_int;
            }
            const RB_HALT: nix::libc::c_int = 0x08;
            let _ = reboot(RB_HALT);
        }
        let _ = Command::new("/sbin/shutdown").args(["-h", "now"]).status();
    }
}

fn apply_resume_context(ctx: &ResumeContext) -> AgentResp {
    let mut notes = Vec::new();
    if let Some(tv) = host_time_ns_to_timeval(ctx.host_time_ns) {
        let skip = std::env::var_os("NAI_AGENT_SKIP_SETTIMEOFDAY").is_some();
        let is_root = unsafe { nix::libc::geteuid() == 0 };
        if !skip && is_root {
            let rc = unsafe { nix::libc::settimeofday(&tv, std::ptr::null()) };
            if rc == 0 {
                notes.push("clock_synced=true".to_string());
            } else {
                let err = std::io::Error::last_os_error();
                tracing::warn!(error = %err, "settimeofday failed during apply_resume");
                notes.push(format!("clock_synced=err({err})"));
            }
        } else {
            notes.push("clock_synced=skipped".to_string());
        }
    }
    if let Some(host) = ctx.env.get("HOSTNAME") {
        let _ = Command::new("/usr/sbin/scutil")
            .args(["--set", "LocalHostName", host])
            .status();
        notes.push(format!("hostname={host}"));
    }
    let _ = std::fs::write(
        "/tmp/nai-resume-context.json",
        serde_json::to_vec_pretty(ctx).unwrap_or_default(),
    );
    notes.push(format!("sandbox_id={}", ctx.sandbox_id));
    notes.push(format!("epoch={}", ctx.epoch));
    notes.push(format!("host_time_ns={}", ctx.host_time_ns));

    let (mounts_ok, mount_items, mount_err) =
        reconcile_mounts(&ctx.mounts, &ctx.unmount_paths, true);
    if !mount_items.is_empty() {
        notes.push(format!("mounts={}", mount_items.len()));
    }

    AgentResp {
        ok: mounts_ok,
        output: Some(notes.join(",")),
        error: mount_err,
        mounts: if mount_items.is_empty() {
            None
        } else {
            Some(mount_items)
        },
        stat: None,
        mem_stats: None,
        protocol_version: None,
        capabilities: None,
    }
}

fn apply_mounts_request(
    mounts: &[AgentMountDirective],
    unmount_paths: &[PathBuf],
    force_unmount: bool,
) -> AgentResp {
    let (ok, items, error) = reconcile_mounts(mounts, unmount_paths, force_unmount);
    AgentResp {
        ok,
        output: Some(format!("reconciled {} mount(s)", items.len())),
        error,
        mounts: Some(items),
        stat: None,
        mem_stats: None,
        protocol_version: None,
        capabilities: None,
    }
}

fn run_exec(cmd: &str, args: &[String]) -> AgentResp {
    match Command::new(cmd).args(args).output() {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            AgentResp {
                ok: out.status.success(),
                output: Some(combined),
                error: if out.status.success() {
                    None
                } else {
                    Some(format!("exit {:?}", out.status.code()))
                },
                mounts: None,
                stat: None,
                mem_stats: None,
                protocol_version: None,
                capabilities: None,
            }
        }
        Err(e) => AgentResp::err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{
        decode_agent_frame_header, decode_exit_payload, encode_agent_frame_header,
        encode_resize_payload, posix_exit_code, AgentStreamTag, AGENT_FRAME_HEADER_LEN,
    };
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_test_agent() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_listener(listener).await;
        });
        addr
    }

    async fn read_resp_line(stream: &mut BufReader<TcpStream>) -> AgentResp {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    #[tokio::test]
    async fn exec_stream_piped_stdout_stderr_stdin_and_exit_code() {
        let addr = spawn_test_agent().await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "exec_stream",
            "cmd": "/bin/sh",
            "args": ["-c", "read line; echo \"got:$line\"; echo \"err:$line\" >&2; exit 42"],
            "stdin": true,
            "tty": false
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok, "unexpected err: {:?}", resp.error);

        // Send stdin + EOF
        let data = b"hello-nai\n";
        br.get_mut()
            .write_all(&encode_agent_frame_header(
                AgentStreamTag::Stdin,
                data.len(),
            ))
            .await
            .unwrap();
        br.get_mut().write_all(data).await.unwrap();
        br.get_mut()
            .write_all(&encode_agent_frame_header(AgentStreamTag::StdinEof, 0))
            .await
            .unwrap();
        br.get_mut().flush().await.unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit = None;
        loop {
            let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
            if br.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let (tag, len) = decode_agent_frame_header(hdr).unwrap();
            let mut payload = vec![0u8; len];
            if len > 0 {
                br.read_exact(&mut payload).await.unwrap();
            }
            match tag {
                AgentStreamTag::Stdout => stdout.extend_from_slice(&payload),
                AgentStreamTag::Stderr => stderr.extend_from_slice(&payload),
                AgentStreamTag::Exit => {
                    let (c, s) = decode_exit_payload(&payload).unwrap();
                    exit = Some(posix_exit_code(c, s));
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(String::from_utf8_lossy(&stdout), "got:hello-nai\n");
        assert_eq!(String::from_utf8_lossy(&stderr), "err:hello-nai\n");
        assert_eq!(exit, Some(42));
    }

    #[tokio::test]
    async fn exec_stream_pty_allocates_tty_and_handles_resize() {
        let addr = spawn_test_agent().await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "exec_stream",
            "cmd": "/bin/sh",
            "args": ["-c", "tty && stty size"],
            "stdin": true,
            "tty": true,
            "cols": 100,
            "rows": 30
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok, "pty err: {:?}", resp.error);

        // Send an extra resize frame to verify handling doesn't break the stream
        let rz = encode_resize_payload(120, 40);
        let _ = br
            .get_mut()
            .write_all(&encode_agent_frame_header(AgentStreamTag::Resize, rz.len()))
            .await;
        let _ = br.get_mut().write_all(&rz).await;
        let _ = br.get_mut().flush().await;

        let mut output = Vec::new();
        let mut exit = None;
        loop {
            let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
            if br.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let (tag, len) = decode_agent_frame_header(hdr).unwrap();
            let mut payload = vec![0u8; len];
            if len > 0 {
                br.read_exact(&mut payload).await.unwrap();
            }
            match tag {
                AgentStreamTag::Stdout => output.extend_from_slice(&payload),
                AgentStreamTag::Exit => {
                    let (c, s) = decode_exit_payload(&payload).unwrap();
                    exit = Some(posix_exit_code(c, s));
                    break;
                }
                _ => {}
            }
        }
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("/dev/ttys") || text.contains("/dev/pts"),
            "tty output: {text}"
        );
        assert_eq!(exit, Some(0));
    }

    #[tokio::test]
    async fn cp_upload_stat_and_download_roundtrip() {
        let addr = spawn_test_agent().await;
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let guest_dir = tmp.path().join("guest");
        let dl_dir = tmp.path().join("dl");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&guest_dir).unwrap();
        std::fs::create_dir_all(&dl_dir).unwrap();
        std::fs::write(src_dir.join("hello.txt"), b"nai-cp-roundtrip").unwrap();

        // Build tar archive of hello.txt
        let tar_bytes = std::process::Command::new("/usr/bin/tar")
            .args(["-C", src_dir.to_str().unwrap(), "-cf", "-", "hello.txt"])
            .output()
            .unwrap()
            .stdout;

        // Upload into guest_dir
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "cp_upload",
            "dest_dir": guest_dir,
            "archive": true
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let ready = read_resp_line(&mut br).await;
        assert!(ready.ok);
        br.get_mut().write_all(&tar_bytes).await.unwrap();
        br.get_mut().shutdown().await.unwrap();
        let done = read_resp_line(&mut br).await;
        assert!(done.ok, "upload err: {:?}", done.error);
        assert_eq!(
            std::fs::read(guest_dir.join("hello.txt")).unwrap(),
            b"nai-cp-roundtrip"
        );

        // Stat uploaded file
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "stat_path",
            "path": guest_dir.join("hello.txt")
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let st = read_resp_line(&mut br).await;
        assert!(st.ok);
        let stat = st.stat.unwrap();
        assert!(stat.exists && stat.is_file && stat.size == 16 && stat.raw_file_cp);
        assert_eq!(stat.parent_exists, Some(true));
        assert_eq!(stat.parent_is_dir, Some(true));

        // Zero-tar single-file fast path (`cp_put_file` + `cp_get_file`)
        let raw_payload = vec![0x42u8; 512 * 1024 + 13];
        let raw_target = guest_dir.join("fast.bin");
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "cp_put_file",
            "path": raw_target,
            "size": raw_payload.len(),
            "mode": 0o755,
            "archive": true
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let ready = read_resp_line(&mut br).await;
        assert!(ready.ok, "cp_put_file ready err: {:?}", ready.error);
        br.get_mut().write_all(&raw_payload).await.unwrap();
        br.get_mut().shutdown().await.unwrap();
        let done = read_resp_line(&mut br).await;
        assert!(done.ok, "cp_put_file done err: {:?}", done.error);
        assert_eq!(std::fs::read(&raw_target).unwrap(), raw_payload);

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "cp_get_file",
            "path": raw_target
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let hdr = read_resp_line(&mut br).await;
        assert!(hdr.ok, "cp_get_file hdr err: {:?}", hdr.error);
        assert_eq!(hdr.stat.unwrap().size, raw_payload.len() as u64);
        let mut got = Vec::new();
        br.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, raw_payload);

        // Download uploaded file
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "cp_download",
            "path": guest_dir.join("hello.txt")
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let hdr = read_resp_line(&mut br).await;
        assert!(hdr.ok);
        let mut dl_tar = Vec::new();
        br.read_to_end(&mut dl_tar).await.unwrap();
        let mut child = std::process::Command::new("/usr/bin/tar")
            .args(["-C", dl_dir.to_str().unwrap(), "-xf", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&dl_tar).unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(
            std::fs::read(dl_dir.join("hello.txt")).unwrap(),
            b"nai-cp-roundtrip"
        );
    }

    #[tokio::test]
    async fn ping_protocol_v1_and_quiesce_fs_and_timeval() {
        assert!(host_time_ns_to_timeval(0).is_none());
        let tv = host_time_ns_to_timeval(1_700_000_001_234_567_890).unwrap();
        assert_eq!(tv.tv_sec, 1_700_000_001);
        assert_eq!(tv.tv_usec, 234_567);

        let addr = spawn_test_agent().await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        br.get_mut()
            .write_all(b"{\"op\":\"ping\"}\n")
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok);
        assert_eq!(resp.protocol_version, Some(NAI_AGENT_PROTOCOL_VERSION));
        let caps = resp.capabilities.unwrap();
        assert!(caps.iter().any(|c| c == "quiesce_fs"));
        assert!(caps.iter().any(|c| c == "copy_from_path"));
        assert!(caps.iter().any(|c| c == "pgrp_kill"));

        let tmp = tempfile::tempdir().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let qreq = serde_json::json!({
            "op": "quiesce_fs",
            "paths": [tmp.path()]
        });
        br.get_mut()
            .write_all(format!("{qreq}\n").as_bytes())
            .await
            .unwrap();
        let qresp = read_resp_line(&mut br).await;
        assert!(qresp.ok, "quiesce err: {:?}", qresp.error);
    }

    #[tokio::test]
    async fn copy_from_path_file_dir_symlink_chmod_and_archive() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let addr = spawn_test_agent().await;
        let tmp = tempfile::tempdir().unwrap();
        let ctx_dir = tmp.path().join("ctx");
        let dst_root = tmp.path().join("dst");
        std::fs::create_dir_all(ctx_dir.join("sub")).unwrap();
        std::fs::write(ctx_dir.join("sub/app.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        symlink("app.sh", ctx_dir.join("sub/link.sh")).unwrap();

        // 1. Copy directory preserving symlink + chmod 0755
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": ctx_dir.join("sub"),
            "dst": dst_root.join("opt/app"),
            "chmod": "0755"
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok, "copy dir err: {:?}", resp.error);
        assert_eq!(
            std::fs::read(dst_root.join("opt/app/app.sh")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
        let link_meta = std::fs::symlink_metadata(dst_root.join("opt/app/link.sh")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        let mode = std::fs::metadata(dst_root.join("opt/app/app.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);

        // 2. Unpack tar.gz archive via unpack_archive: true
        let archive = tmp.path().join("bundle.tar.gz");
        let st = std::process::Command::new("/usr/bin/tar")
            .args([
                "-C",
                ctx_dir.to_str().unwrap(),
                "-czf",
                archive.to_str().unwrap(),
                "sub",
            ])
            .status()
            .unwrap();
        assert!(st.success());

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": archive,
            "dst": dst_root.join("unpacked"),
            "unpack_archive": true
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok, "unpack err: {:?}", resp.error);
        assert_eq!(
            std::fs::read(dst_root.join("unpacked/sub/app.sh")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
    }

    #[tokio::test]
    async fn exec_stream_timeout_disconnect_pgrp_kill_and_isolation_guard() {
        let addr = spawn_test_agent().await;

        // 1. Reject unsupported isolation value
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "exec_stream",
            "cmd": "/bin/echo",
            "args": ["hi"],
            "isolation": "container"
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(!resp.ok);

        // 2. Timeout terminates entire process group (shell + background sleep grandchild)
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("child.pid");
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let script = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
        let req = serde_json::json!({
            "op": "exec_stream",
            "cmd": "/bin/sh",
            "args": ["-c", script],
            "timeout_secs": 1
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok);

        // Drain until Exit frame
        let mut exit_code = None;
        loop {
            let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
            if br.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let (tag, len) = decode_agent_frame_header(hdr).unwrap();
            let mut payload = vec![0u8; len];
            if len > 0 {
                br.read_exact(&mut payload).await.unwrap();
            }
            if tag == AgentStreamTag::Exit {
                let (c, s) = decode_exit_payload(&payload).unwrap();
                exit_code = Some(posix_exit_code(c, s));
                break;
            }
        }
        assert_ne!(exit_code, Some(0));
        // Grandchild sleep process must also be gone!
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
            if let Ok(gpid) = pid_str.trim().parse::<i32>() {
                let alive = unsafe { nix::libc::kill(gpid, 0) == 0 };
                assert!(!alive, "grandchild pid {gpid} survived timeout pgrp kill!");
            }
        }

        // 3. Client disconnect with cancel_on_disconnect: true terminates process group
        let pid_file2 = tmp.path().join("child2.pid");
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let script2 = format!(
            "sleep 30 & echo $! > {}; echo READY; wait",
            pid_file2.display()
        );
        let req = serde_json::json!({
            "op": "exec_stream",
            "cmd": "/bin/sh",
            "args": ["-c", script2],
            "cancel_on_disconnect": true
        });
        br.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok);
        // Wait for READY stdout frame, then drop TCP connection abruptly!
        let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
        br.read_exact(&mut hdr).await.unwrap();
        let (_tag, len) = decode_agent_frame_header(hdr).unwrap();
        let mut payload = vec![0u8; len];
        br.read_exact(&mut payload).await.unwrap();
        drop(br);

        // Give agent brief time to send SIGTERM to -pgid and reap
        for _ in 0..30 {
            if let Ok(pid_str) = std::fs::read_to_string(&pid_file2) {
                if let Ok(gpid) = pid_str.trim().parse::<i32>() {
                    let alive = unsafe { nix::libc::kill(gpid, 0) == 0 };
                    if !alive {
                        return;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let pid_str = std::fs::read_to_string(&pid_file2).unwrap_or_default();
        panic!("grandchild pid ({pid_str}) survived cancel_on_disconnect!");
    }
}

#[cfg(test)]
mod apply_mounts_req_tests {
    use super::*;

    #[test]
    fn apply_mounts_defaults_force_unmount_true_and_parses_false() {
        let req_default: AgentReq =
            serde_json::from_str(r#"{"op":"apply_mounts","unmount_paths":["/mnt/ws"]}"#).unwrap();
        match req_default {
            AgentReq::ApplyMounts { force_unmount, .. } => assert!(force_unmount),
            _ => panic!("expected ApplyMounts"),
        }
        let req_non_forced: AgentReq = serde_json::from_str(
            r#"{"op":"apply_mounts","unmount_paths":["/mnt/ws"],"force_unmount":false}"#,
        )
        .unwrap();
        match req_non_forced {
            AgentReq::ApplyMounts { force_unmount, .. } => assert!(!force_unmount),
            _ => panic!("expected ApplyMounts"),
        }
    }
}
