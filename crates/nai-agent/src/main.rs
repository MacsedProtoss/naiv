//! `nai-agent`: Lightweight guest-side daemon for post-fork `ResumeContext` application,
//! automatic `virtio-fs` & `virtio-blk` mounting, streaming `exec` / PTY sessions,
//! bidirectional `cp`, graceful `poweroff`, and TCP port tunneling.

mod cp;
mod exec;
mod mounts;

use anyhow::Result;
use clap::Parser;
use mounts::{reconcile_mounts, MountResultItem};
use nai_protocol::{AgentExecStreamParams, AgentMountDirective, AgentPathStat, ResumeContext};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser, Debug)]
#[command(name = "nai-agent", about = "Lightweight guest agent for nai macOS VMs")]
struct Args {
    /// TCP listen address inside the guest (reached via `nai-manager` DIAL / dynamic proxy).
    #[arg(long, default_value = "0.0.0.0:9900")]
    listen: SocketAddr,
}

fn default_tunnel_host() -> String {
    "127.0.0.1".to_string()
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
    /// Trigger graceful OS shutdown (`shutdown -h now` -> `PSCI_SYSTEM_OFF`).
    Poweroff {
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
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
}

impl AgentResp {
    pub(crate) fn ok_empty() -> Self {
        Self {
            ok: true,
            output: None,
            error: None,
            mounts: None,
            stat: None,
        }
    }

    pub(crate) fn ok_msg(msg: impl Into<String>) -> Self {
        Self {
            ok: true,
            output: Some(msg.into()),
            error: None,
            mounts: None,
            stat: None,
        }
    }

    pub(crate) fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            output: None,
            error: Some(msg.into()),
            mounts: None,
            stat: None,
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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let listener = TcpListener::bind(args.listen).await?;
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
        AgentReq::Tunnel { host, port } => {
            match TcpStream::connect((host.as_str(), port)).await {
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
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
                Err(e) => {
                    let _ = send_json_line(
                        &mut client,
                        &AgentResp::err(format!("tunnel connect {host}:{port} failed: {e}")),
                    )
                    .await;
                }
            }
        }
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
        AgentReq::Ping => AgentResp::ok_msg("pong"),
        AgentReq::ApplyResume { ctx } => apply_resume_context(&ctx),
        AgentReq::ApplyMounts {
            mounts,
            unmount_paths,
        } => apply_mounts_request(&mounts, &unmount_paths),
        AgentReq::ListMounts => run_exec("/sbin/mount", &[]),
        AgentReq::Exec { cmd, args } => run_exec(&cmd, &args),
        AgentReq::StatPath { path, follow_link } => {
            let mut resp = AgentResp::ok_empty();
            resp.stat = Some(cp::stat_guest_path(&path, follow_link));
            resp
        }
        _ => AgentResp::err("streaming op handled asynchronously"),
    }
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

    tracing::info!("executing guest shutdown -h now");
    let status = Command::new("/sbin/shutdown").args(["-h", "now"]).status();
    if !matches!(status, Ok(st) if st.success()) {
        let _ = Command::new("/sbin/halt").arg("-q").status();
    }
}

fn apply_resume_context(ctx: &ResumeContext) -> AgentResp {
    let mut notes = Vec::new();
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

    let (mounts_ok, mount_items, mount_err) = reconcile_mounts(&ctx.mounts, &ctx.unmount_paths);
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
    }
}

fn apply_mounts_request(
    mounts: &[AgentMountDirective],
    unmount_paths: &[PathBuf],
) -> AgentResp {
    let (ok, items, error) = reconcile_mounts(mounts, unmount_paths);
    AgentResp {
        ok,
        output: Some(format!("reconciled {} mount(s)", items.len())),
        error,
        mounts: Some(items),
        stat: None,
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
            .write_all(&encode_agent_frame_header(AgentStreamTag::Stdin, data.len()))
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
        assert!(text.contains("/dev/ttys") || text.contains("/dev/pts"), "tty output: {text}");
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
        assert!(stat.exists && stat.is_file && stat.size == 16);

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
}
