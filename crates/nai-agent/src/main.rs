//! `nai-agent`: Lightweight guest-side daemon for post-fork `ResumeContext` application,
//! healthcheck, and command execution. Runs inside any macOS or Darwin guest.

use anyhow::Result;
use clap::Parser;
use nai_protocol::ResumeContext;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::process::Command;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(name = "nai-agent", about = "Lightweight guest agent for nai macOS VMs")]
struct Args {
    /// TCP listen address inside the guest (reached via `nai-manager` DIAL / dynamic proxy).
    #[arg(long, default_value = "0.0.0.0:9900")]
    listen: SocketAddr,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum AgentReq {
    Ping,
    ApplyResume { ctx: ResumeContext },
    Exec { cmd: String, args: Vec<String> },
}

#[derive(Debug, Serialize)]
struct AgentResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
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
            let resp = match serde_json::from_str::<AgentReq>(line.trim()) {
                Ok(AgentReq::Ping) => AgentResp {
                    ok: true,
                    output: Some("pong".into()),
                    error: None,
                },
                Ok(AgentReq::ApplyResume { ctx }) => apply_resume_context(&ctx),
                Ok(AgentReq::Exec { cmd, args }) => run_exec(&cmd, &args),
                Err(e) => AgentResp {
                    ok: false,
                    output: None,
                    error: Some(format!("bad request: {e}")),
                },
            };
            let mut s = reader.into_inner();
            if let Ok(mut out) = serde_json::to_vec(&resp) {
                out.push(b'\n');
                let _ = s.write_all(&out).await;
            }
        });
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
    // Persist ResumeContext env & metadata for user shells/services
    let _ = std::fs::write(
        "/tmp/nai-resume-context.json",
        serde_json::to_vec_pretty(ctx).unwrap_or_default(),
    );
    notes.push(format!("sandbox_id={}", ctx.sandbox_id));
    notes.push(format!("epoch={}", ctx.epoch));
    notes.push(format!("host_time_ns={}", ctx.host_time_ns));
    AgentResp {
        ok: true,
        output: Some(notes.join(",")),
        error: None,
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
            }
        }
        Err(e) => AgentResp {
            ok: false,
            output: None,
            error: Some(e.to_string()),
        },
    }
}
