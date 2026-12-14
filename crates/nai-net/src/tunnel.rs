//! Local TCP port forwarder (`nai tunnel <vm_id> <guest_port>` and Docker `-p` style `VmConfig.ports`).
//! Bridges standard host/LAN TCP clients (`curl`, browsers, CDP, `ssh`, `psql`) into the guest via
//! either `nai-agent` (`op: "tunnel"`, reaching both `127.0.0.1` and `0.0.0.0` listeners) or direct
//! `smoltcp` (`vm-<id>.dial.sock`).

use crate::nat::dial_guest_tcp;
use anyhow::{bail, Context, Result};
use nai_protocol::PortMapping;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::net::UnixStream;

pub const NAI_AGENT_PORT: u16 = 9900;

/// Dial a guest TCP target (`guest_host:guest_port`, typically `127.0.0.1:<port>`) through
/// guest-side `nai-agent` (`op: "tunnel"`). Works for both loopback-only and `0.0.0.0` services.
///
/// Phase 2 note: when `virtio-vsock` transport is enabled, only this helper needs to switch
/// its underlying stream from `dial_guest_tcp(dial_sock, 9900)` to `vsock_connect(9900)`.
pub async fn dial_guest_via_agent(
    dial_sock_path: &Path,
    guest_host: &str,
    guest_port: u16,
) -> Result<(UnixStream, Vec<u8>)> {
    let mut stream = dial_guest_tcp(dial_sock_path, NAI_AGENT_PORT)
        .await
        .context("connect to guest nai-agent for tunnel")?;
    let req = serde_json::json!({
        "op": "tunnel",
        "host": guest_host,
        "port": guest_port,
    });
    let mut req_bytes = serde_json::to_vec(&req)?;
    req_bytes.push(b'\n');
    stream.write_all(&req_bytes).await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        bail!("nai-agent closed connection during tunnel handshake to {guest_host}:{guest_port}");
    }
    let resp: serde_json::Value = serde_json::from_str(line.trim())
        .with_context(|| format!("invalid nai-agent tunnel response: {}", line.trim()))?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        bail!("nai-agent tunnel to {guest_host}:{guest_port} refused: {err}");
    }
    let leftover = reader.buffer().to_vec();
    Ok((reader.into_inner(), leftover))
}

#[derive(Debug)]
pub struct ActivePortForward {
    pub local_addr: SocketAddr,
    pub mapping: PortMapping,
    pub handle: tokio::task::JoinHandle<()>,
}

/// Spawn Docker `-p` style TCP listeners for all configured `PortMapping` entries.
pub async fn spawn_port_forwards(
    dial_sock_path: PathBuf,
    mappings: &[PortMapping],
) -> Result<Vec<ActivePortForward>> {
    let mut active = Vec::with_capacity(mappings.len());
    for m in mappings {
        let ip: IpAddr = m
            .host_ip
            .parse()
            .with_context(|| format!("invalid port mapping host_ip '{}'", m.host_ip))?;
        let bind_addr = SocketAddr::new(ip, m.host_port);
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("bind port forward {bind_addr} -> :{}", m.guest_port))?;
        let local_addr = listener.local_addr()?;
        let sock = dial_sock_path.clone();
        let mapping = m.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut client, _peer)) = listener.accept().await else {
                    break;
                };
                let _ = client.set_nodelay(true);
                let sock = sock.clone();
                let mapping = mapping.clone();
                tokio::spawn(async move {
                    if mapping.via_agent {
                        match dial_guest_via_agent(&sock, &mapping.guest_host, mapping.guest_port)
                            .await
                        {
                            Ok((mut upstream, leftover)) => {
                                if !leftover.is_empty()
                                    && client.write_all(&leftover).await.is_err()
                                {
                                    return;
                                }
                                let _ =
                                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                            }
                            Err(e) => {
                                tracing::debug!(
                                    guest_port = mapping.guest_port,
                                    error = %e,
                                    "port forward via nai-agent failed"
                                );
                            }
                        }
                    } else if let Ok(mut upstream) =
                        dial_guest_tcp(&sock, mapping.guest_port).await
                    {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });
        active.push(ActivePortForward {
            local_addr,
            mapping: m.clone(),
            handle,
        });
    }
    Ok(active)
}

pub async fn run_local_tunnel(
    bind_addr: SocketAddr,
    dial_sock_path: PathBuf,
    guest_port: u16,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind tunnel at {bind_addr}"))?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let sock = dial_sock_path.clone();
            tokio::spawn(async move {
                if let Ok(mut upstream) = dial_guest_tcp(&sock, guest_port).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    Ok((local_addr, handle))
}

pub fn default_dial_sock_path(run_dir: &Path, vm_id: &str) -> PathBuf {
    run_dir.join(format!("vm-{vm_id}.dial.sock"))
}
