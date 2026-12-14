//! `nai-agent`: Lightweight guest-side daemon for post-fork `ResumeContext` application,
//! automatic `virtio-fs` & `virtio-blk` mounting, healthcheck, and command execution.
//! Runs inside any macOS or Darwin guest.

mod mounts;

use anyhow::Result;
use clap::Parser;
use mounts::{reconcile_mounts, MountResultItem};
use nai_protocol::{AgentMountDirective, ResumeContext};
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
    /// Upgrade this TCP connection into a raw bidirectional stream to `host:port` inside the guest
    /// (defaults to `127.0.0.1:<port>` so loopback-only services like Electron CDP are reachable).
    Tunnel {
        #[serde(default = "default_tunnel_host")]
        host: String,
        port: u16,
    },
}

#[derive(Debug, Serialize)]
struct AgentResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mounts: Option<Vec<MountResultItem>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let listener = TcpListener::bind(args.listen).await?;
    tracing::info!(listen = %args.listen, "nai-agent listening");

    loop {
        let (stream, _peer) = listener.accept().await?;
        tokio::spawn(async move {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let req_line = line.trim().to_string();
            // Handle `tunnel` asynchronously so we can upgrade the stream without blocking a worker thread.
            if let Ok(AgentReq::Tunnel { host, port }) = serde_json::from_str::<AgentReq>(&req_line)
            {
                let buffered = reader.buffer().to_vec();
                let mut client = reader.into_inner();
                match TcpStream::connect((host.as_str(), port)).await {
                    Ok(mut upstream) => {
                        let _ = upstream.set_nodelay(true);
                        let _ = client.set_nodelay(true);
                        let ok = AgentResp {
                            ok: true,
                            output: None,
                            error: None,
                            mounts: None,
                        };
                        if let Ok(mut out) = serde_json::to_vec(&ok) {
                            out.push(b'\n');
                            if client.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                        if !buffered.is_empty() && upstream.write_all(&buffered).await.is_err() {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                    Err(e) => {
                        let err = AgentResp {
                            ok: false,
                            output: None,
                            error: Some(format!("tunnel connect {host}:{port} failed: {e}")),
                            mounts: None,
                        };
                        if let Ok(mut out) = serde_json::to_vec(&err) {
                            out.push(b'\n');
                            let _ = client.write_all(&out).await;
                        }
                    }
                }
                return;
            }
            let resp = tokio::task::spawn_blocking(move || handle_req(&req_line))
                .await
                .unwrap_or_else(|e| AgentResp {
                    ok: false,
                    output: None,
                    error: Some(format!("agent worker panicked: {e}")),
                    mounts: None,
                });
            let mut s = reader.into_inner();
            if let Ok(mut out) = serde_json::to_vec(&resp) {
                out.push(b'\n');
                let _ = s.write_all(&out).await;
            }
        });
    }
}

fn handle_req(line: &str) -> AgentResp {
    match serde_json::from_str::<AgentReq>(line) {
        Ok(AgentReq::Ping) => AgentResp {
            ok: true,
            output: Some("pong".into()),
            error: None,
            mounts: None,
        },
        Ok(AgentReq::ApplyResume { ctx }) => apply_resume_context(&ctx),
        Ok(AgentReq::ApplyMounts {
            mounts,
            unmount_paths,
        }) => apply_mounts_request(&mounts, &unmount_paths),
        Ok(AgentReq::ListMounts) => run_exec("/sbin/mount", &[]),
        Ok(AgentReq::Exec { cmd, args }) => run_exec(&cmd, &args),
        Ok(AgentReq::Tunnel { .. }) => AgentResp {
            ok: false,
            output: None,
            error: Some("tunnel handled asynchronously".into()),
            mounts: None,
        },
        Err(e) => AgentResp {
            ok: false,
            output: None,
            error: Some(format!("bad request: {e}")),
            mounts: None,
        },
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
            }
        }
        Err(e) => AgentResp {
            ok: false,
            output: None,
            error: Some(e.to_string()),
            mounts: None,
        },
    }
}
