//! `agentenv`-compatible dynamic reverse proxy (`Mode A`, rootless, zero-config), built on
//! `hyper 1` + `hyper-util` (zero hand-rolled HTTP request line or header parsing).
//!
//! Supported routing forms on a single host TCP listener (default `127.0.0.1:8000`):
//! 1. Subdomain: `Host: <port>-<vm_id>.<domain>[:proxy_port]` (HTTP/1.1 + WebSocket `Upgrade`)
//! 2. Header/Path: `GET /proxy/<path>` with `x-agentenv-sandbox-id` / `e2b-sandbox-id` / `x-nai-vm-id`
//!    + `x-agentenv-target-port` / `e2b-sandbox-port` / `x-nai-target-port`
//! 3. HTTP CONNECT: `CONNECT <vm_id>:<port> HTTP/1.1` (arbitrary raw TCP: SSH, DB, gRPC, DevTools)
//!
//! Enforces `allowPublicTraffic: false` private ingress authentication via `e2b-traffic-access-token`
//! (or alias `x-nai-traffic-token`) verified against `AccessTokenManager` and stripped before
//! forwarding to the guest.

use crate::access::AccessTokenManager;
use crate::nat::dial_guest_tcp;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, HOST, UPGRADE};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nai_protocol::{NAI_TRAFFIC_TOKEN_HEADER, TRAFFIC_ACCESS_TOKEN_HEADER};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
pub struct VmDialEntry {
    pub dial_sock: PathBuf,
    pub allow_public_traffic: bool,
}

/// Dynamic VM registry mapping `vm_id -> VmDialEntry { dial_sock, allow_public_traffic }`.
#[derive(Default)]
pub struct VmDialRegistry {
    entries: RwLock<HashMap<String, VmDialEntry>>,
}

impl VmDialRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register(&self, vm_id: impl Into<String>, dial_sock: PathBuf) {
        self.register_with_access(vm_id, dial_sock, true);
    }

    pub fn register_with_access(
        &self,
        vm_id: impl Into<String>,
        dial_sock: PathBuf,
        allow_public_traffic: bool,
    ) {
        self.entries.write().insert(
            vm_id.into(),
            VmDialEntry {
                dial_sock,
                allow_public_traffic,
            },
        );
    }

    pub fn set_allow_public_traffic(&self, vm_id: &str, allow_public_traffic: bool) {
        if let Some(entry) = self.entries.write().get_mut(vm_id) {
            entry.allow_public_traffic = allow_public_traffic;
        }
    }

    pub fn unregister(&self, vm_id: &str) {
        self.entries.write().remove(vm_id);
    }

    pub fn lookup(&self, vm_id: &str) -> Option<PathBuf> {
        self.entries.read().get(vm_id).map(|e| e.dial_sock.clone())
    }

    pub fn lookup_entry(&self, vm_id: &str) -> Option<VmDialEntry> {
        self.entries.read().get(vm_id).cloned()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProxyRoute {
    /// `CONNECT <vm_id>:<port> HTTP/1.1`
    Connect {
        vm_id: String,
        port: u16,
        traffic_token: Option<String>,
    },
    /// Standard HTTP / WebSocket request forwarded to `(vm_id, port)`.
    Http {
        vm_id: String,
        port: u16,
        traffic_token: Option<String>,
        upstream_path_and_query: String,
    },
}

pub fn default_proxy_domains() -> Vec<String> {
    vec!["localhost".to_string(), "127.0.0.1.nip.io".to_string()]
}

pub fn normalize_proxy_domains(domains: &[String]) -> Vec<String> {
    let mut out: Vec<String> = domains
        .iter()
        .filter_map(|raw| {
            let d = raw
                .trim()
                .to_ascii_lowercase()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_string();
            (!d.is_empty()).then_some(d)
        })
        .collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    if out.is_empty() {
        default_proxy_domains()
    } else {
        out
    }
}

/// Parse `<port>-<vm_id>.localhost[:proxy_port]` from a Host header (using default domains).
pub fn parse_subdomain_host(host: &str) -> Option<(String, u16)> {
    parse_subdomain_host_with_domains(host, &default_proxy_domains())
}

/// Parse `<port>-<vm_id>.<domain>[:proxy_port]` against configured proxy domains (longest-first).
pub fn parse_subdomain_host_with_domains(host: &str, domains: &[String]) -> Option<(String, u16)> {
    let host_no_port = host
        .split(':')
        .next()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    for domain in domains {
        let suffix = format!(".{domain}");
        if let Some(prefix) = host_no_port.strip_suffix(&suffix) {
            if prefix.contains('.') {
                continue;
            }
            let (port_str, vm_id) = prefix.split_once('-')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 || vm_id.is_empty() {
                return None;
            }
            return Some((vm_id.to_string(), port));
        }
    }
    None
}

fn header_str(headers: &http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Extract routing target and traffic token from a `hyper` HTTP request.
pub fn resolve_http_proxy_route<B>(req: &Request<B>, domains: &[String]) -> Result<ProxyRoute> {
    let headers = req.headers();
    let traffic_token = header_str(headers, TRAFFIC_ACCESS_TOKEN_HEADER)
        .or_else(|| header_str(headers, NAI_TRAFFIC_TOKEN_HEADER));

    // Style 3: HTTP CONNECT <vm_id>:<port> (or CONNECT <port>-<vm_id>.<domain>:<port>)
    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| header_str(headers, "host"))
            .context("CONNECT missing authority target")?;
        if let Some((vm_id, port)) = parse_subdomain_host_with_domains(&authority, domains) {
            return Ok(ProxyRoute::Connect {
                vm_id,
                port,
                traffic_token,
            });
        }
        let (vm_id, port_str) = authority
            .rsplit_once(':')
            .context("CONNECT target must be <vm_id>:<port>")?;
        let port: u16 = port_str.parse().context("invalid CONNECT port")?;
        return Ok(ProxyRoute::Connect {
            vm_id: vm_id.to_string(),
            port,
            traffic_token,
        });
    }

    let host_hdr = header_str(headers, "host");
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    // Style 1: Subdomain `Host: <port>-<vm_id>.<domain>[:proxy_port]`
    if let Some(ref h) = host_hdr {
        if let Some((vm_id, port)) = parse_subdomain_host_with_domains(h, domains) {
            return Ok(ProxyRoute::Http {
                vm_id,
                port,
                traffic_token,
                upstream_path_and_query: pq,
            });
        }
    }

    // Style 2: Header-routed `/proxy/...` (`x-agentenv-sandbox-id` / `e2b-sandbox-id` / `x-nai-vm-id`)
    let header_vm_id = header_str(headers, "x-agentenv-sandbox-id")
        .or_else(|| header_str(headers, "e2b-sandbox-id"))
        .or_else(|| header_str(headers, "x-nai-vm-id"));
    let header_port = header_str(headers, "x-agentenv-target-port")
        .or_else(|| header_str(headers, "e2b-sandbox-port"))
        .or_else(|| header_str(headers, "x-nai-target-port"))
        .and_then(|s| s.parse::<u16>().ok());

    if let (Some(vm_id), Some(port)) = (header_vm_id, header_port) {
        let path = req.uri().path();
        let stripped = path
            .strip_prefix("/proxy")
            .map(|rest| if rest.is_empty() { "/" } else { rest })
            .unwrap_or(path);
        let upstream_pq = match req.uri().query() {
            Some(q) if !q.is_empty() => format!("{stripped}?{q}"),
            _ => stripped.to_string(),
        };
        return Ok(ProxyRoute::Http {
            vm_id,
            port,
            traffic_token,
            upstream_path_and_query: upstream_pq,
        });
    }

    bail!(
        "unable to determine target VM/port from Host={host_hdr:?} uri={:?}",
        req.uri()
    )
}

/// Convenience helper for parsing raw HTTP/1.1 head bytes using `httparse` (zero manual string splitting).
pub fn parse_proxy_route(head_bytes: &[u8]) -> Result<ProxyRoute> {
    parse_proxy_route_with_domains(head_bytes, &default_proxy_domains())
}

pub fn parse_proxy_route_with_domains(head_bytes: &[u8], domains: &[String]) -> Result<ProxyRoute> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(head_bytes)? {
        httparse::Status::Complete(_) => {}
        httparse::Status::Partial => bail!("incomplete HTTP request head"),
    }
    let method: Method = parsed
        .method
        .context("missing HTTP method")?
        .parse()
        .context("invalid HTTP method")?;
    let uri: Uri = parsed
        .path
        .context("missing HTTP target")?
        .parse()
        .context("invalid HTTP target")?;
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(map) = builder.headers_mut() {
        for h in parsed.headers.iter() {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(h.name.as_bytes()),
                HeaderValue::from_bytes(h.value),
            ) {
                map.append(name, val);
            }
        }
    }
    let req = builder.body(())?;
    resolve_http_proxy_route(&req, domains)
}

type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn text_resp(status: StatusCode, body: String) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn empty_resp(status: StatusCode) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn is_stripped_proxy_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-agentenv-sandbox-id")
        || name.eq_ignore_ascii_case("x-agentenv-target-port")
        || name.eq_ignore_ascii_case("e2b-sandbox-id")
        || name.eq_ignore_ascii_case("e2b-sandbox-port")
        || name.eq_ignore_ascii_case("x-nai-vm-id")
        || name.eq_ignore_ascii_case("x-nai-target-port")
        || name.eq_ignore_ascii_case(TRAFFIC_ACCESS_TOKEN_HEADER)
        || name.eq_ignore_ascii_case(NAI_TRAFFIC_TOKEN_HEADER)
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailers")
}

/// Dynamic TCP reverse proxy server built on `hyper 1` accepting HTTP/1.1, WebSocket Upgrade,
/// and `HTTP CONNECT` traffic and dialing the target VM's internal `vm-<id>.dial.sock`.
pub struct DynamicProxyServer {
    bind_addr: SocketAddr,
    registry: Arc<VmDialRegistry>,
    proxy_domains: Arc<Vec<String>>,
    access_tokens: Option<Arc<AccessTokenManager>>,
}

impl DynamicProxyServer {
    pub fn new(bind_addr: SocketAddr, registry: Arc<VmDialRegistry>) -> Self {
        Self {
            bind_addr,
            registry,
            proxy_domains: Arc::new(default_proxy_domains()),
            access_tokens: None,
        }
    }

    pub fn with_domains(mut self, domains: &[String]) -> Self {
        self.proxy_domains = Arc::new(normalize_proxy_domains(domains));
        self
    }

    pub fn with_access_tokens(mut self, tokens: Arc<AccessTokenManager>) -> Self {
        self.access_tokens = Some(tokens);
        self
    }

    pub async fn start(self) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = match TcpListener::bind(self.bind_addr).await {
            Ok(listener) => listener,
            Err(err)
                if err.kind() == std::io::ErrorKind::AddrInUse && self.bind_addr.port() != 0 =>
            {
                let fallback = SocketAddr::new(self.bind_addr.ip(), 0);
                let listener = TcpListener::bind(fallback).await.with_context(|| {
                    format!(
                        "bind dynamic proxy at {} failed (AddrInUse) and fallback {} failed",
                        self.bind_addr, fallback
                    )
                })?;
                let actual = listener.local_addr()?;
                tracing::warn!(
                    requested = %self.bind_addr,
                    actual = %actual,
                    "dynamic proxy port already in use; fell back to ephemeral port"
                );
                listener
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("bind dynamic proxy at {}", self.bind_addr));
            }
        };
        let local_addr = listener.local_addr()?;
        let registry = self.registry;
        let domains = self.proxy_domains;
        let access_tokens = self.access_tokens;
        let handle = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let _ = client.set_nodelay(true);
                let reg = Arc::clone(&registry);
                let doms = Arc::clone(&domains);
                let toks = access_tokens.clone();
                tokio::spawn(async move {
                    serve_proxy_connection(client, reg, doms, toks).await;
                });
            }
        });
        Ok((local_addr, handle))
    }
}

async fn serve_proxy_connection(
    client: TcpStream,
    registry: Arc<VmDialRegistry>,
    domains: Arc<Vec<String>>,
    access_tokens: Option<Arc<AccessTokenManager>>,
) {
    let svc = service_fn(move |req: Request<Incoming>| {
        let reg = Arc::clone(&registry);
        let doms = Arc::clone(&domains);
        let toks = access_tokens.clone();
        async move { Ok::<_, Infallible>(handle_hyper_proxy_req(req, reg, doms, toks).await) }
    });

    if let Err(e) = server_http1::Builder::new()
        .preserve_header_case(true)
        .keep_alive(true)
        .serve_connection(TokioIo::new(client), svc)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %e, "dynamic proxy connection ended");
    }
}

async fn handle_hyper_proxy_req(
    mut req: Request<Incoming>,
    registry: Arc<VmDialRegistry>,
    domains: Arc<Vec<String>>,
    access_tokens: Option<Arc<AccessTokenManager>>,
) -> Response<ProxyBody> {
    let route = match resolve_http_proxy_route(&req, &domains) {
        Ok(r) => r,
        Err(e) => {
            return text_resp(
                StatusCode::BAD_REQUEST,
                format!("naiv proxy routing error: {e}\n"),
            );
        }
    };

    let (vm_id, port, traffic_token, connect_mode, upstream_pq) = match route {
        ProxyRoute::Connect {
            vm_id,
            port,
            traffic_token,
        } => (vm_id, port, traffic_token, true, String::new()),
        ProxyRoute::Http {
            vm_id,
            port,
            traffic_token,
            upstream_path_and_query,
        } => (vm_id, port, traffic_token, false, upstream_path_and_query),
    };

    let Some(entry) = registry.lookup_entry(&vm_id) else {
        return text_resp(
            StatusCode::BAD_GATEWAY,
            format!("unknown or stopped VM: {vm_id}\n"),
        );
    };

    if !entry.allow_public_traffic {
        let valid = match (&access_tokens, traffic_token.as_deref()) {
            (Some(mgr), Some(tok)) => mgr.verify_traffic_token(&vm_id, tok),
            _ => false,
        };
        if !valid {
            return text_resp(
                StatusCode::FORBIDDEN,
                format!(
                    "forbidden: valid {TRAFFIC_ACCESS_TOKEN_HEADER} header required for private VM '{vm_id}'\n"
                ),
            );
        }
    }

    let mut guest_stream = match dial_guest_tcp(&entry.dial_sock, port).await {
        Ok(u) => u,
        Err(e) => {
            return text_resp(
                StatusCode::BAD_GATEWAY,
                format!("dial VM {vm_id}:{port} failed: {e}\n"),
            );
        }
    };

    // HTTP CONNECT: upgrade connection and splice raw TCP bytes bidirectionally (256 KiB buffers).
    if connect_mode {
        tokio::spawn(async move {
            match hyper::upgrade::on(&mut req).await {
                Ok(upgraded) => {
                    let mut io = TokioIo::new(upgraded);
                    let _ = tokio::io::copy_bidirectional_with_sizes(
                        &mut io,
                        &mut guest_stream,
                        256 * 1024,
                        256 * 1024,
                    )
                    .await;
                }
                Err(e) => tracing::debug!(error = %e, "CONNECT upgrade error"),
            }
        });
        return empty_resp(StatusCode::OK);
    }

    // Standard HTTP/1.1 + WebSocket Upgrade forwarding via `hyper::client::conn::http1`.
    let wants_upgrade = req.headers().contains_key(UPGRADE);
    let client_upgrade = if wants_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let upstream_uri: Uri = match upstream_pq.parse() {
        Ok(u) => u,
        Err(e) => {
            return text_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid proxy URI '{upstream_pq}': {e}\n"),
            );
        }
    };

    let (parts, body) = req.into_parts();
    let mut out_builder = Request::builder().method(parts.method).uri(upstream_uri);
    if let Some(hdrs) = out_builder.headers_mut() {
        for (name, val) in &parts.headers {
            if name == HOST || is_stripped_proxy_header(name.as_str()) {
                continue;
            }
            hdrs.append(name.clone(), val.clone());
        }
        if let Ok(hv) = HeaderValue::from_str(&format!("127.0.0.1:{port}")) {
            hdrs.insert(HOST, hv);
        }
    }
    let out_req = match out_builder.body(body) {
        Ok(r) => r,
        Err(e) => {
            return text_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("build upstream request failed: {e}\n"),
            );
        }
    };

    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake(TokioIo::new(guest_stream)).await {
            Ok(pair) => pair,
            Err(e) => {
                return text_resp(
                    StatusCode::BAD_GATEWAY,
                    format!("guest HTTP/1.1 handshake failed for {vm_id}:{port}: {e}\n"),
                );
            }
        };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    match sender.send_request(out_req).await {
        Ok(mut resp) => {
            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                if let Some(client_on_up) = client_upgrade {
                    let upstream_on_up = hyper::upgrade::on(&mut resp);
                    tokio::spawn(async move {
                        if let (Ok(c_up), Ok(u_up)) = (client_on_up.await, upstream_on_up.await) {
                            let mut c_io = TokioIo::new(c_up);
                            let mut u_io = TokioIo::new(u_up);
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut c_io,
                                &mut u_io,
                                256 * 1024,
                                256 * 1024,
                            )
                            .await;
                        }
                    });
                }
            }
            resp.map(|b| b.boxed())
        }
        Err(e) => text_resp(
            StatusCode::BAD_GATEWAY,
            format!("upstream HTTP/1.1 error for {vm_id}:{port}: {e}\n"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dynamic_proxy_falls_back_to_ephemeral_port_on_addr_in_use() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        let proxy = DynamicProxyServer::new(occupied_addr, VmDialRegistry::new());
        let (actual_addr, handle) = proxy.start().await.expect("fallback bind should succeed");
        assert_eq!(actual_addr.ip(), occupied_addr.ip());
        assert_ne!(actual_addr.port(), 0);
        assert_ne!(actual_addr.port(), occupied_addr.port());
        handle.abort();
        drop(occupied);
    }
}
