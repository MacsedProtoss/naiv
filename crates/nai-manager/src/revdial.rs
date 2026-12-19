//! Pure-tokio `revdial` client for `nai-manager` (direct-first auto-fallback for NAT/office Macs).
//!
//! Wire contract (aligned with `services/relay/relay.go`, auth-only, zero encryption, zero `yamux`):
//! 1. Control stream: `GET /v1/relay/control?node_id=<id>` with `Upgrade: nai-revctl` + `X-API-Key`.
//!    Reads `X-Nai-Relay-Internal-Addr` from the `101 Switching Protocols` response and triggers
//!    an immediate cluster heartbeat so `nai-gateway` replicas dial that exact relay instance.
//! 2. On-demand data pickup: upon receiving `DIAL <conn_id>\n`, opens a fresh outbound TCP socket
//!    `POST /v1/relay/pickup?node_id=<id>&conn_id=<hex>` (`Upgrade: nai-revconn`), connects locally
//!    to `127.0.0.1:<listen_port>` (loopback-only; never trusts network targets), flushes any
//!    buffered post-`101` bytes, and runs `tokio::io::copy_bidirectional`.

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const UPGRADE_REVCTL: &str = "nai-revctl";
const UPGRADE_REVCONN: &str = "nai-revconn";
const HEADER_RELAY_INTERNAL_ADDR: &str = "x-nai-relay-internal-addr";
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(45);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedRelayUrl {
    host: String,
    port: u16,
    host_header: String,
    dial_addr: String,
}

impl ParsedRelayUrl {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        let rest = if let Some(r) = trimmed.strip_prefix("http://") {
            r
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            r
        } else if !trimmed.contains("://") {
            trimmed
        } else {
            bail!("unsupported relay URL scheme: {raw}");
        };
        let authority = rest.split('/').next().unwrap_or("").trim();
        if authority.is_empty() {
            bail!("empty relay host in '{raw}'");
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (h, tail) = bracketed
                .split_once(']')
                .ok_or_else(|| anyhow!("invalid IPv6 relay authority '{authority}'"))?;
            let p = if let Some(ps) = tail.strip_prefix(':') {
                ps.parse::<u16>().context("parse relay port")?
            } else {
                8099
            };
            (h.to_string(), p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            let p = ps.parse::<u16>().context("parse relay port")?;
            (h.to_string(), p)
        } else {
            (authority.to_string(), 8099)
        };
        let dial_addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            host,
            port,
            host_header: dial_addr.clone(),
            dial_addr,
        })
    }
}

struct RunningState {
    relay_urls: Vec<String>,
    cancel: Arc<Notify>,
    handle: JoinHandle<()>,
}

/// Manages the optional background `revdial` control task on `nai-manager`.
/// Remains completely idle (0 background sockets) while the node is in `"direct"` mode.
pub(crate) struct RevDialController {
    node_id: String,
    api_token: String,
    local_target: SocketAddr,
    immediate_hb: Arc<Notify>,
    active_relay_endpoint: Arc<Mutex<Option<String>>>,
    running: Option<RunningState>,
}

impl RevDialController {
    pub(crate) fn new(
        node_id: String,
        api_token: String,
        listen_addr: SocketAddr,
        immediate_hb: Arc<Notify>,
    ) -> Self {
        // Security boundary: pickup connections ONLY connect to loopback on our own HTTP TCP port.
        let local_ip = match listen_addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            concrete => concrete,
        };
        Self {
            node_id,
            api_token,
            local_target: SocketAddr::new(local_ip, listen_addr.port()),
            immediate_hb,
            active_relay_endpoint: Arc::new(Mutex::new(None)),
            running: None,
        }
    }

    pub(crate) fn active_relay_endpoint(&self) -> Option<String> {
        self.active_relay_endpoint.lock().clone()
    }

    pub(crate) fn ensure_running(&mut self, relay_urls: Vec<String>) {
        let cleaned: Vec<String> = relay_urls
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if cleaned.is_empty() {
            return;
        }
        if let Some(ref cur) = self.running {
            if cur.relay_urls == cleaned && !cur.handle.is_finished() {
                return;
            }
        }
        self.stop();

        let parsed: Vec<ParsedRelayUrl> = cleaned
            .iter()
            .filter_map(|u| match ParsedRelayUrl::parse(u) {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!(url = %u, error = %e, "ignoring invalid nai-relay URL");
                    None
                }
            })
            .collect();
        if parsed.is_empty() {
            return;
        }

        let cancel = Arc::new(Notify::new());
        let cancel_bg = Arc::clone(&cancel);
        let node_id = self.node_id.clone();
        let api_token = self.api_token.clone();
        let local_target = self.local_target;
        let immediate_hb = Arc::clone(&self.immediate_hb);
        let active_ep = Arc::clone(&self.active_relay_endpoint);

        let handle = tokio::spawn(async move {
            run_revdial_supervisor(
                parsed,
                node_id,
                api_token,
                local_target,
                immediate_hb,
                active_ep,
                cancel_bg,
            )
            .await;
        });

        self.running = Some(RunningState {
            relay_urls: cleaned,
            cancel,
            handle,
        });
    }

    pub(crate) fn stop(&mut self) {
        if let Some(cur) = self.running.take() {
            cur.cancel.notify_waiters();
            cur.handle.abort();
        }
        *self.active_relay_endpoint.lock() = None;
    }
}

impl Drop for RevDialController {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn run_revdial_supervisor(
    relays: Vec<ParsedRelayUrl>,
    node_id: String,
    api_token: String,
    local_target: SocketAddr,
    immediate_hb: Arc<Notify>,
    active_ep: Arc<Mutex<Option<String>>>,
    cancel: Arc<Notify>,
) {
    let mut idx = 0usize;
    let mut backoff_secs = 1u64;

    loop {
        let relay = &relays[idx % relays.len()];
        idx = idx.wrapping_add(1);

        match run_single_control_session(
            relay,
            &node_id,
            &api_token,
            local_target,
            &immediate_hb,
            &active_ep,
            &cancel,
        )
        .await
        {
            Ok(SessionExit::Cancelled) => {
                *active_ep.lock() = None;
                break;
            }
            Ok(SessionExit::Disconnected) => {
                *active_ep.lock() = None;
                backoff_secs = 1;
                tracing::info!(relay = %relay.dial_addr, node_id = %node_id, "nai-relay control session disconnected; reconnecting");
            }
            Err(err) => {
                *active_ep.lock() = None;
                tracing::warn!(
                    relay = %relay.dial_addr,
                    node_id = %node_id,
                    retry_in_secs = backoff_secs,
                    error = %err,
                    "nai-relay control connection failed; retrying"
                );
                tokio::select! {
                    _ = cancel.notified() => break,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(10);
            }
        }
    }
}

enum SessionExit {
    Cancelled,
    Disconnected,
}

async fn run_single_control_session(
    relay: &ParsedRelayUrl,
    node_id: &str,
    api_token: &str,
    local_target: SocketAddr,
    immediate_hb: &Arc<Notify>,
    active_ep: &Arc<Mutex<Option<String>>>,
    cancel: &Arc<Notify>,
) -> Result<SessionExit> {
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&relay.dial_addr))
        .await
        .context("connect nai-relay control timed out")?
        .with_context(|| format!("connect nai-relay {}", relay.dial_addr))?;
    let _ = stream.set_nodelay(true);

    let mut req = format!(
        "GET /v1/relay/control?node_id={} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: {}\r\n",
        percent_encode_query(node_id),
        relay.host_header,
        UPGRADE_REVCTL,
    );
    if !api_token.is_empty() {
        req.push_str(&format!("X-API-Key: {api_token}\r\n"));
    }
    req.push_str("\r\n");

    let mut br = BufReader::new(stream);
    tokio::time::timeout(HANDSHAKE_TIMEOUT, br.get_mut().write_all(req.as_bytes()))
        .await
        .context("write control upgrade timed out")?
        .context("write control upgrade")?;

    let (status, headers) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_http_response_head(&mut br))
        .await
        .context("read control 101 timed out")??;
    if status != 101 {
        bail!("nai-relay control upgrade rejected with HTTP {status}");
    }

    let advertised_internal = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_RELAY_INTERNAL_ADDR))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| relay.dial_addr.clone());

    tracing::info!(
        relay = %relay.dial_addr,
        relay_endpoint = %advertised_internal,
        node_id = %node_id,
        "nai-relay reverse control session established"
    );

    *active_ep.lock() = Some(advertised_internal);
    // Wake cluster heartbeat loop immediately so scheduler learns relay_endpoint in <200ms.
    immediate_hb.notify_one();

    let mut line = String::new();
    loop {
        line.clear();
        let read_fut = tokio::time::timeout(CONTROL_READ_TIMEOUT, br.read_line(&mut line));
        let n = tokio::select! {
            _ = cancel.notified() => return Ok(SessionExit::Cancelled),
            res = read_fut => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e).context("read control line"),
                Err(_) => bail!("nai-relay control session keepalive timeout"),
            }
        };
        if n == 0 {
            return Ok(SessionExit::Disconnected);
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("PING") => {
                let ts = parts.next().unwrap_or("");
                let pong = if ts.is_empty() {
                    "PONG\n".to_string()
                } else {
                    format!("PONG {ts}\n")
                };
                if let Err(e) = br.get_mut().write_all(pong.as_bytes()).await {
                    return Err(e).context("write PONG");
                }
                let _ = br.get_mut().flush().await;
            }
            Some("DIAL") => {
                if let Some(conn_id) = parts.next() {
                    let relay_cp = relay.clone();
                    let node_cp = node_id.to_string();
                    let token_cp = api_token.to_string();
                    let conn_cp = conn_id.to_string();
                    tokio::spawn(async move {
                        if let Err(e) = handle_pickup(
                            &relay_cp,
                            &node_cp,
                            &conn_cp,
                            &token_cp,
                            local_target,
                        )
                        .await
                        {
                            tracing::debug!(
                                relay = %relay_cp.dial_addr,
                                conn_id = %conn_cp,
                                error = %e,
                                "revdial pickup tunnel ended with error"
                            );
                        }
                    });
                }
            }
            _ => {}
        }
    }
}

async fn handle_pickup(
    relay: &ParsedRelayUrl,
    node_id: &str,
    conn_id: &str,
    api_token: &str,
    local_target: SocketAddr,
) -> Result<()> {
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&relay.dial_addr))
        .await
        .context("connect nai-relay pickup timed out")?
        .with_context(|| format!("connect pickup {}", relay.dial_addr))?;
    let _ = stream.set_nodelay(true);

    let mut req = format!(
        "POST /v1/relay/pickup?node_id={}&conn_id={} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: {}\r\n",
        percent_encode_query(node_id),
        percent_encode_query(conn_id),
        relay.host_header,
        UPGRADE_REVCONN,
    );
    if !api_token.is_empty() {
        req.push_str(&format!("X-API-Key: {api_token}\r\n"));
    }
    req.push_str("\r\n");

    let mut br = BufReader::new(stream);
    tokio::time::timeout(HANDSHAKE_TIMEOUT, br.get_mut().write_all(req.as_bytes()))
        .await
        .context("write pickup upgrade timed out")?
        .context("write pickup upgrade")?;

    let (status, _) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_http_response_head(&mut br))
        .await
        .context("read pickup 101 timed out")??;
    if status != 101 {
        bail!("nai-relay pickup rejected with HTTP {status}");
    }

    // Preserve any post-101 bytes already read into BufReader before splicing to local TCP server.
    let buffered = br.buffer().to_vec();
    let mut relay_stream = br.into_inner();

    let mut local_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(local_target))
        .await
        .context("connect local nai-manager timed out")?
        .with_context(|| format!("connect local nai-manager {local_target}"))?;
    let _ = local_stream.set_nodelay(true);

    if !buffered.is_empty() {
        local_stream
            .write_all(&buffered)
            .await
            .context("flush buffered post-101 prefix to local nai-manager")?;
    }

    let _ = tokio::io::copy_bidirectional(&mut relay_stream, &mut local_stream).await;
    Ok(())
}

async fn read_http_response_head(
    br: &mut BufReader<TcpStream>,
) -> Result<(u16, Vec<(String, String)>)> {
    let mut status_line = String::new();
    let n = br
        .read_line(&mut status_line)
        .await
        .context("read HTTP status line")?;
    if n == 0 {
        bail!("unexpected EOF reading HTTP status line");
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("malformed HTTP status line: {status_line:?}"))?
        .parse()
        .context("parse HTTP status code")?;

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let m = br.read_line(&mut line).await.context("read HTTP header")?;
        if m == 0 {
            bail!("unexpected EOF inside HTTP response headers");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((status, headers))
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn parses_relay_url_variants() {
        let p = ParsedRelayUrl::parse("http://192.0.2.10:8099/").unwrap();
        assert_eq!(p.dial_addr, "192.0.2.10:8099");
        let p2 = ParsedRelayUrl::parse("192.0.2.10").unwrap();
        assert_eq!(p2.dial_addr, "192.0.2.10:8099");
        let p3 = ParsedRelayUrl::parse("http://[::1]:9099").unwrap();
        assert_eq!(p3.dial_addr, "[::1]:9099");
    }

    #[tokio::test]
    async fn revdial_client_bridges_control_ping_dial_and_buffered_post_101_payload() {
        // 1. Local mock nai-manager TCP server echoing request back.
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        let local_task = tokio::spawn(async move {
            let (mut s, _) = local_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            let msg = format!("local-got:{}", String::from_utf8_lossy(&buf[..n]));
            s.write_all(msg.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
        });

        // 2. Mock nai-relay TCP server speaking control + pickup.
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            // Accept control connection
            let (ctrl_sock, _) = relay_listener.accept().await.unwrap();
            let mut ctrl_br = BufReader::new(ctrl_sock);
            let mut first_line = String::new();
            ctrl_br.read_line(&mut first_line).await.unwrap();
            assert!(first_line.contains("/v1/relay/control?node_id=mac-test"));
            loop {
                let mut h = String::new();
                ctrl_br.read_line(&mut h).await.unwrap();
                if h == "\r\n" || h == "\n" {
                    break;
                }
            }
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: nai-revctl\r\nConnection: Upgrade\r\nX-Nai-Relay-Internal-Addr: {relay_addr}\r\n\r\nPING 123\nDIAL deadbeef\n"
            );
            ctrl_br.get_mut().write_all(reply.as_bytes()).await.unwrap();

            // Expect PONG 123
            let mut pong = String::new();
            ctrl_br.read_line(&mut pong).await.unwrap();
            assert_eq!(pong.trim(), "PONG 123");

            // Accept pickup connection and piggyback initial tunnel bytes right after 101 headers!
            let (pick_sock, _) = relay_listener.accept().await.unwrap();
            let mut pick_br = BufReader::new(pick_sock);
            let mut p_line = String::new();
            pick_br.read_line(&mut p_line).await.unwrap();
            assert!(p_line.contains("/v1/relay/pickup?node_id=mac-test&conn_id=deadbeef"));
            loop {
                let mut h = String::new();
                pick_br.read_line(&mut h).await.unwrap();
                if h == "\r\n" || h == "\n" {
                    break;
                }
            }
            pick_br
                .get_mut()
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: nai-revconn\r\nConnection: Upgrade\r\n\r\nhello-piggyback",
                )
                .await
                .unwrap();

            let mut resp = String::new();
            pick_br.into_inner().read_to_string(&mut resp).await.unwrap();
            assert_eq!(resp, "local-got:hello-piggyback");
        });

        let hb_notify = Arc::new(Notify::new());
        let mut ctrl = RevDialController::new(
            "mac-test".to_string(),
            "test-token".to_string(),
            local_addr,
            Arc::clone(&hb_notify),
        );
        ctrl.ensure_running(vec![format!("http://{relay_addr}")]);

        tokio::time::timeout(Duration::from_secs(3), hb_notify.notified())
            .await
            .expect("expected immediate heartbeat notify after control 101");
        assert_eq!(ctrl.active_relay_endpoint(), Some(relay_addr.to_string()));

        tokio::time::timeout(Duration::from_secs(3), relay_task)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), local_task)
            .await
            .unwrap()
            .unwrap();

        ctrl.stop();
        assert_eq!(ctrl.active_relay_endpoint(), None);
    }
}
