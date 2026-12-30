//! `nai-agent`: Lightweight guest-side daemon for post-fork `ResumeContext` application,
//! automatic `virtio-fs` & `virtio-blk` mounting, streaming `exec` / PTY sessions,
//! bidirectional `cp`, graceful `poweroff`, and TCP port tunneling.

mod cp;
mod exec;
mod mounts;
mod sys;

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
    about = "Lightweight guest agent for nai macOS, iOS, and Linux VMs"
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
    ExecStream {
        #[serde(flatten)]
        params: AgentExecStreamParams,
    },
    StatPath {
        path: String,
        #[serde(default)]
        follow_link: bool,
    },
    CpDownload {
        path: String,
        #[serde(default)]
        follow_link: bool,
    },
    CpUpload {
        dest_dir: String,
        #[serde(default)]
        archive: bool,
        #[serde(default)]
        user: Option<String>,
    },
    CpGetFile {
        path: String,
        #[serde(default)]
        follow_link: bool,
    },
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
    Poweroff {
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    QuiesceFs {
        #[serde(flatten)]
        params: AgentQuiesceFsParams,
    },
    CopyFromPath {
        #[serde(flatten)]
        params: AgentCopyFromPathParams,
    },
    MemStats,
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
    sys::platform_daemon_init();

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
    std::thread::spawn(sys::ensure_guest_dual_stack_network);
    tracing::info!(listen = %args.listen, "nai-agent listening");
    serve_listener(listener).await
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
        AgentReq::CpDownload { path, follow_link } => {
            cp::handle_cp_download(client, &path, follow_link).await;
        }
        AgentReq::CpUpload {
            dest_dir,
            archive,
            user,
        } => {
            cp::handle_cp_upload(client, buffered, &dest_dir, archive, user.as_deref()).await;
        }
        AgentReq::CpGetFile { path, follow_link } => {
            cp::handle_cp_get_file(client, &path, follow_link).await;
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
        AgentReq::MemStats => match sys::query_guest_mem_stats() {
            Ok(stats) => {
                let mut resp = AgentResp::ok_empty();
                resp.mem_stats = Some(stats);
                resp
            }
            Err(e) => AgentResp::err(format!("mem_stats failed: {e:#}")),
        },
        AgentReq::ApplyResume { ctx } => {
            sys::ensure_guest_dual_stack_network();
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
    if params.clean_caches
        && sys::should_clean_macos_caches()
        && std::env::var_os("NAI_AGENT_SKIP_CLEAN_CACHES").is_none()
    {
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
    let mut targets: Vec<&str> = Vec::with_capacity(params.paths.len() + 3);
    targets.push("/");
    targets.extend_from_slice(sys::extra_quiesce_paths());
    for p in &params.paths {
        if !p.is_empty() && p != "/" {
            targets.push(p.as_str());
        }
    }
    for path in targets {
        if let Ok(file) = std::fs::File::open(path) {
            use std::os::fd::AsRawFd;
            if sys::fsync_full(file.as_raw_fd()) {
                fsynced += 1;
            }
        }
    }
    let mut trimmed_ubc = false;
    if params.trim_ubc {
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
    let mut halted_ok = false;
    let halt_cmd = sys::resolve_guest_program("/sbin/halt");
    if let Ok(mut child) = Command::new(halt_cmd).spawn() {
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
        sys::halt_kernel();
        let shutdown_cmd = sys::resolve_guest_program("/sbin/shutdown");
        let _ = Command::new(shutdown_cmd).args(["-h", "now"]).status();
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
        mounts: if ctx.mounts.is_empty() && ctx.unmount_paths.is_empty() && mount_items.is_empty() {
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
    let resolved_prog = sys::resolve_guest_program(cmd);
    let mut command = Command::new(&resolved_prog);
    command.args(args);
    if let Some(path) = sys::default_exec_path() {
        command.env("PATH", path);
    }
    match command.output() {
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

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            builder
                .append_path_with_name(src_dir.join("hello.txt"), "hello.txt")
                .unwrap();
            builder.finish().unwrap();
        }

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
        tar::Archive::new(std::io::Cursor::new(dl_tar))
            .unpack(&dl_dir)
            .unwrap();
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

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": ctx_dir.join("sub"),
            "dst": dst_root.join("opt/app"),
            "chmod": "0755",
            "strip_quarantine": true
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

        let archive = tmp.path().join("bundle.tar.gz");
        {
            let f = std::fs::File::create(&archive).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            builder.follow_symlinks(false);
            builder.append_dir_all("sub", ctx_dir.join("sub")).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": archive,
            "dst": dst_root.join("unpacked"),
            "chmod": "0644",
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
        assert_eq!(
            std::fs::metadata(dst_root.join("unpacked/sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[tokio::test]
    async fn archive_unpack_confines_absolute_paths_and_rejects_traversal_or_symlink_escape() {
        use std::os::unix::fs::PermissionsExt;

        let addr = spawn_test_agent().await;
        let tmp = tempfile::tempdir().unwrap();
        let outside_file = tmp.path().join("outside.txt");
        std::fs::write(&outside_file, b"untouched").unwrap();
        std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 1. Archive with a raw absolute header path equal to `outside_file`: must unpack INSIDE
        // `dst` and chmod ONLY `dst/<stripped>`, leaving `outside_file` mode 0600!
        let abs_tar = tmp.path().join("abs.tar");
        {
            let mut raw = Vec::new();
            let payload = b"inside-dst
";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o600);
            hdr.set_entry_type(tar::EntryType::Regular);
            let outside_str = outside_file.to_str().unwrap().as_bytes();
            assert!(outside_str.len() < 100);
            hdr.as_mut_bytes()[..outside_str.len()].copy_from_slice(outside_str);
            hdr.set_cksum();
            raw.extend_from_slice(hdr.as_bytes());
            raw.extend_from_slice(payload);
            raw.resize(raw.len().div_ceil(512) * 512 + 1024, 0);
            std::fs::write(&abs_tar, raw).unwrap();
        }
        let dst_abs = tmp.path().join("dst-abs");
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": abs_tar,
            "dst": dst_abs,
            "chmod": "0755",
            "unpack_archive": true
        });
        br.get_mut()
            .write_all(
                format!(
                    "{req}
"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(resp.ok, "abs unpack err: {:?}", resp.error);
        assert_eq!(
            std::fs::metadata(&outside_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "outside file permissions must not be modified"
        );
        let expected_inside = dst_abs.join(outside_file.strip_prefix("/").unwrap());
        assert_eq!(
            std::fs::read(&expected_inside).unwrap(),
            b"inside-dst
"
        );
        assert_eq!(
            std::fs::metadata(&expected_inside)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // 2. Archive containing `../escape.txt` must be rejected.
        let trav_tar = tmp.path().join("trav.tar");
        {
            let mut raw = Vec::new();
            let payload = b"bad";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_entry_type(tar::EntryType::Regular);
            let p = b"a/../../escape.txt";
            hdr.as_mut_bytes()[..p.len()].copy_from_slice(p);
            hdr.set_cksum();
            raw.extend_from_slice(hdr.as_bytes());
            raw.extend_from_slice(payload);
            raw.resize(raw.len().div_ceil(512) * 512 + 1024, 0);
            std::fs::write(&trav_tar, raw).unwrap();
        }
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": trav_tar,
            "dst": tmp.path().join("dst-trav"),
            "unpack_archive": true
        });
        br.get_mut()
            .write_all(
                format!(
                    "{req}
"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(!resp.ok, "parent traversal archive must fail");

        // 3. Archive creating symlink `escape -> <outside_dir>` followed by `escape/pwn.txt` must fail.
        let outside_dir = tmp.path().join("outside-dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let sym_tar = tmp.path().join("sym.tar");
        {
            let f = std::fs::File::create(&sym_tar).unwrap();
            let mut b = tar::Builder::new(f);
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            b.append_link(&mut link_hdr, "escape", &outside_dir)
                .unwrap();

            let payload = b"escaped";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            b.append_data(&mut file_hdr, "escape/pwn.txt", &payload[..])
                .unwrap();
            b.finish().unwrap();
        }
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        let req = serde_json::json!({
            "op": "copy_from_path",
            "src": sym_tar,
            "dst": tmp.path().join("dst-sym"),
            "unpack_archive": true
        });
        br.get_mut()
            .write_all(
                format!(
                    "{req}
"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let resp = read_resp_line(&mut br).await;
        assert!(!resp.ok, "symlink ancestor escape must fail");
        assert!(!outside_dir.join("pwn.txt").exists());
    }

    #[tokio::test]
    async fn exec_stream_timeout_disconnect_pgrp_kill_and_isolation_guard() {
        let addr = spawn_test_agent().await;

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

        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("child.pid");
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(stream);
        // Bare wait can return zero when the group signal reaches sleep first.
        // Wait for that PID so the shell propagates the terminated child's status.
        let script = format!("sleep 30 & echo $! > {}; wait $!", pid_file.display());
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
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
            if let Ok(gpid) = pid_str.trim().parse::<i32>() {
                let alive = unsafe { nix::libc::kill(gpid, 0) == 0 };
                assert!(!alive, "grandchild pid {gpid} survived timeout pgrp kill!");
            }
        }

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
        let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
        br.read_exact(&mut hdr).await.unwrap();
        let (_tag, len) = decode_agent_frame_header(hdr).unwrap();
        let mut payload = vec![0u8; len];
        br.read_exact(&mut payload).await.unwrap();
        drop(br);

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

    #[test]
    fn apply_resume_unmount_only_emits_mounts_array_even_when_already_unmounted() {
        let ctx = ResumeContext {
            sandbox_id: "test-unmount-only".into(),
            epoch: 2,
            host_time_ns: 0,
            env: std::collections::BTreeMap::new(),
            mounts: Vec::new(),
            unmount_paths: vec![PathBuf::from("/nonexistent/nai-already-unmounted")],
        };
        let resp = apply_resume_context(&ctx);
        assert!(resp.ok);
        let serialized = serde_json::to_value(&resp).unwrap();
        assert_eq!(serialized.get("mounts"), Some(&serde_json::json!([])));
    }
}
