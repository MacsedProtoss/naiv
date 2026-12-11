//! `agentenv`-compatible dynamic reverse proxy (`Mode A`, rootless, zero-config).
//!
//! Supported routing forms on a single host TCP listener (default `127.0.0.1:8000`):
//! 1. Subdomain: `Host: <port>-<vm_id>.localhost:8000` (HTTP/1.1 + WebSocket `Upgrade`)
//! 2. Header/Path: `GET /proxy/<path>` with `x-agentenv-sandbox-id` (or `x-nai-vm-id`) +
//!    `x-agentenv-target-port` (or `x-nai-target-port`)
//! 3. HTTP CONNECT: `CONNECT <vm_id>:<port> HTTP/1.1` (arbitrary raw TCP: SSH, DB, gRPC, DevTools)

use crate::nat::dial_guest_tcp;
use anyhow::{bail, Context, Result};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Dynamic VM registry mapping `vm_id -> vm-<id>.dial.sock` path.
#[derive(Default)]
pub struct VmDialRegistry {
    entries: RwLock<HashMap<String, PathBuf>>,
}

impl VmDialRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register(&self, vm_id: impl Into<String>, dial_sock: PathBuf) {
        self.entries.write().insert(vm_id.into(), dial_sock);
    }

    pub fn unregister(&self, vm_id: &str) {
        self.entries.write().remove(vm_id);
    }

    pub fn lookup(&self, vm_id: &str) -> Option<PathBuf> {
        self.entries.read().get(vm_id).cloned()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProxyRoute {
    /// `CONNECT <vm_id>:<port> HTTP/1.1`
    Connect { vm_id: String, port: u16 },
    /// Standard HTTP / WebSocket request forwarded to `(vm_id, port)` with rewritten request bytes.
    Http {
        vm_id: String,
        port: u16,
        rewritten_head: Vec<u8>,
    },
}

/// Parse `<port>-<vm_id>.localhost[:proxy_port]` from a Host header.
pub fn parse_subdomain_host(host: &str) -> Option<(String, u16)> {
    let host_no_port = host.split(':').next()?.trim();
    let prefix = host_no_port.strip_suffix(".localhost")?;
    let (port_str, vm_id) = prefix.split_once('-')?;
    let port: u16 = port_str.parse().ok()?;
    if vm_id.is_empty() {
        return None;
    }
    Some((vm_id.to_string(), port))
}

/// Parse the initial HTTP/1.1 head bytes into a `ProxyRoute`.
pub fn parse_proxy_route(head_bytes: &[u8]) -> Result<ProxyRoute> {
    let head_str = std::str::from_utf8(head_bytes).context("non-UTF8 HTTP request head")?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().context("empty HTTP request")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?;
    let target = parts.next().context("missing HTTP target")?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    // Style 3: HTTP CONNECT <vm_id>:<port>
    if method.eq_ignore_ascii_case("CONNECT") {
        let (vm_id, port_str) = target
            .rsplit_once(':')
            .context("CONNECT target must be <vm_id>:<port>")?;
        let port: u16 = port_str.parse().context("invalid CONNECT port")?;
        return Ok(ProxyRoute::Connect {
            vm_id: vm_id.to_string(),
            port,
        });
    }

    let mut host_hdr: Option<String> = None;
    let mut header_vm_id: Option<String> = None;
    let mut header_port: Option<u16> = None;
    let mut other_headers: Vec<&str> = Vec::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match kl.as_str() {
                "host" => host_hdr = Some(val.to_string()),
                "x-agentenv-sandbox-id" | "x-nai-vm-id" => header_vm_id = Some(val.to_string()),
                "x-agentenv-target-port" | "x-nai-target-port" => {
                    header_port = val.parse().ok();
                }
                _ => other_headers.push(line),
            }
        }
    }

    // Style 1: Subdomain `Host: <port>-<vm_id>.localhost:8000`
    if let Some(ref h) = host_hdr {
        if let Some((vm_id, port)) = parse_subdomain_host(h) {
            let mut rewritten = format!("{method} {target} {version}\r\nHost: 127.0.0.1:{port}\r\n");
            for l in &other_headers {
                rewritten.push_str(l);
                rewritten.push_str("\r\n");
            }
            rewritten.push_str("\r\n");
            return Ok(ProxyRoute::Http {
                vm_id,
                port,
                rewritten_head: rewritten.into_bytes(),
            });
        }
    }

    // Style 2: `/proxy/...` + `x-agentenv-sandbox-id` & `x-agentenv-target-port`
    if let (Some(vm_id), Some(port)) = (header_vm_id, header_port) {
        let stripped = target
            .strip_prefix("/proxy")
            .map(|rest| if rest.is_empty() { "/" } else { rest })
            .unwrap_or(target);
        let mut rewritten = format!("{method} {stripped} {version}\r\nHost: 127.0.0.1:{port}\r\n");
        for l in &other_headers {
            rewritten.push_str(l);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");
        return Ok(ProxyRoute::Http {
            vm_id,
            port,
            rewritten_head: rewritten.into_bytes(),
        });
    }

    bail!("unable to determine target VM/port from Host={host_hdr:?} target={target:?}")
}

/// Dynamic TCP reverse proxy server accepting HTTP/WebSocket/CONNECT traffic and
/// dialing the target VM's internal `vm-<id>.dial.sock`.
pub struct DynamicProxyServer {
    bind_addr: SocketAddr,
    registry: Arc<VmDialRegistry>,
}

impl DynamicProxyServer {
    pub fn new(bind_addr: SocketAddr, registry: Arc<VmDialRegistry>) -> Self {
        Self {
            bind_addr,
            registry,
        }
    }

    pub async fn start(self) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(self.bind_addr)
            .await
            .with_context(|| format!("bind dynamic proxy at {}", self.bind_addr))?;
        let local_addr = listener.local_addr()?;
        let registry = self.registry;
        let handle = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let reg = Arc::clone(&registry);
                tokio::spawn(async move {
                    if let Err(e) = handle_proxy_conn(client, reg).await {
                        tracing::debug!(error = %e, "proxy connection closed");
                    }
                });
            }
        });
        Ok((local_addr, handle))
    }
}

async fn handle_proxy_conn(mut client: TcpStream, registry: Arc<VmDialRegistry>) -> Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            let _ = client
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let route = match parse_proxy_route(&buf[..head_end]) {
        Ok(r) => r,
        Err(e) => {
            let body = format!("nai proxy routing error: {e}\n");
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    };

    let (vm_id, port, initial_payload, send_connect_200) = match route {
        ProxyRoute::Connect { vm_id, port } => (vm_id, port, Vec::new(), true),
        ProxyRoute::Http {
            vm_id,
            port,
            mut rewritten_head,
        } => {
            // Preserve any body/WebSocket bytes already read past `\r\n\r\n`
            rewritten_head.extend_from_slice(&buf[head_end..]);
            (vm_id, port, rewritten_head, false)
        }
    };

    let Some(dial_sock) = registry.lookup(&vm_id) else {
        let body = format!("unknown or stopped VM: {vm_id}\n");
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    };

    let mut upstream = match dial_guest_tcp(&dial_sock, port).await {
        Ok(u) => u,
        Err(e) => {
            let body = format!("dial VM {vm_id}:{port} failed: {e}\n");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    };

    if send_connect_200 {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if buf.len() > head_end {
            upstream.write_all(&buf[head_end..]).await?;
        }
    } else if !initial_payload.is_empty() {
        upstream.write_all(&initial_payload).await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
