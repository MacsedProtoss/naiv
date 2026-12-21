//! Transparent domain-allowlist egress mediation:
//! - Plaintext HTTP (port 80): `hyper 1` per-request HTTP/1.1 reverse proxy validating `Host:`
//!   independently on EVERY request (including HTTP/1.1 Keep-Alive connections, preventing Host
//!   switching across requests on shared CDNs!).
//! - HTTPS (port 443): `tls-parser` ClientHello SNI extraction across fragmented TLS records +
//!   explicit RFC 9849 TLS ECH (`0xfe0d`) fail-closed rejection + transparent TLS stream forwarding.
//! - Shared host-side trusted DNS resolution via `hickory-resolver` with secondary
//!   `always_denied_cidrs` filtering (anti-DNS-rebinding & anti-SNI-spoofing).

use crate::policy::CompiledNetworkPolicy;
use bytes::Bytes;
use hickory_resolver::config::{LookupIpStrategy, ResolverConfig, GOOGLE};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;
use http::{Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tls_parser::{
    parse_tls_extensions, parse_tls_handshake_msg_client_hello, parse_tls_raw_record,
    TlsExtension, TlsExtensionType, TlsMessageHandshake, TlsRecordType,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub const MAX_PREFACE_BYTES: usize = 64 * 1024;
pub const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// RFC 9849 Encrypted ClientHello TLS extension ID (`0xfe0d`).
const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

static HOST_RESOLVER: OnceLock<TokioResolver> = OnceLock::new();
static IPV6_PROBE_CACHE: OnceLock<parking_lot::Mutex<(Instant, bool)>> = OnceLock::new();

/// Detect whether the host Mac has any active non-loopback, non-link-local IPv6 interface
/// (explicitly including corporate ULA prefixes such as `fc00::/7` / `fd12::/16`), cached for 30s
/// and overridable via `NAI_NET_IPV6=auto|on|off`.
pub fn host_has_ipv6() -> bool {
    if let Ok(raw) = std::env::var("NAI_NET_IPV6") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "on" | "true" | "yes" => return true,
            "0" | "off" | "false" | "no" => return false,
            _ => {}
        }
    }
    let cache = IPV6_PROBE_CACHE.get_or_init(|| {
        parking_lot::Mutex::new((Instant::now() - Duration::from_secs(60), false))
    });
    let mut guard = cache.lock();
    if guard.0.elapsed() < Duration::from_secs(30) {
        return guard.1;
    }
    let detected = probe_host_ipv6_interfaces();
    *guard = (Instant::now(), detected);
    detected
}

fn probe_host_ipv6_interfaces() -> bool {
    unsafe {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) != 0 || addrs.is_null() {
            return false;
        }
        let mut found = false;
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let up = (flags & libc::IFF_UP) != 0;
            let loopback = (flags & libc::IFF_LOOPBACK) != 0;
            if up && !loopback && !ifa.ifa_addr.is_null() {
                let sa_family = (*ifa.ifa_addr).sa_family as i32;
                if sa_family == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let v6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !v6.is_loopback()
                        && !v6.is_unspecified()
                        && !v6.is_unicast_link_local()
                        && !v6.is_multicast()
                    {
                        found = true;
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(addrs);
        found
    }
}

/// Return the process-wide host-side dual-stack DNS resolver configured from the host OS settings
/// (supporting macOS VPN / scoped resolvers via `system-configuration` / `/etc/resolv.conf`),
/// falling back to public Google DNS if system configuration cannot be loaded.
pub fn host_resolver() -> &'static TokioResolver {
    HOST_RESOLVER.get_or_init(|| {
        let mut builder = TokioResolver::builder_tokio().unwrap_or_else(|_| {
            TokioResolver::builder_with_config(
                ResolverConfig::udp_and_tcp(&GOOGLE),
                TokioRuntimeProvider::default(),
            )
        });
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        builder.options_mut().timeout = Duration::from_secs(5);
        builder.options_mut().attempts = 2;
        builder.build().expect("build host DNS resolver")
    })
}

/// Resolve dual-stack IP addresses (`A` + `AAAA`, filtering out IPv6 when host has no IPv6 route)
/// for `hostname` using the trusted host-side resolver.
pub async fn resolve_host_ips(hostname: &str) -> Vec<IpAddr> {
    let allow_v6 = host_has_ipv6();
    let resolver = host_resolver();
    match tokio::time::timeout(Duration::from_secs(5), resolver.lookup_ip(hostname)).await {
        Ok(Ok(lookup)) => lookup
            .iter()
            .filter(|ip| allow_v6 || ip.is_ipv4())
            .collect(),
        _ => Vec::new(),
    }
}

/// Resolve IPv4 addresses for `hostname` using the trusted host-side resolver.
pub async fn resolve_host_ipv4(hostname: &str) -> Vec<Ipv4Addr> {
    resolve_host_ips(hostname)
        .await
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// Resolve `hostname` on the host (dual-stack `A` + `AAAA`) and select the first IP permitted by
/// `policy` (filtering out every address in `always_denied_cidrs` to block V4/V6 DNS rebinding).
pub async fn resolve_allowed_domain_target(
    policy: &CompiledNetworkPolicy,
    hostname: &str,
    port: u16,
) -> Option<SocketAddr> {
    if !policy.is_domain_allowed(hostname, None) {
        return None;
    }
    let ips = resolve_host_ips(hostname).await;
    for ip in ips {
        if policy.is_domain_allowed(hostname, Some(ip)) {
            return Some(SocketAddr::new(ip, port));
        }
    }
    None
}

/// Validate and normalize the `Host` header of a parsed `hyper` HTTP/1.1 request targeting port 80.
/// Rejects missing, duplicate/conflicting, malformed, or non-80 port `Host` headers.
pub fn extract_validated_http_host<B>(req: &Request<B>, expected_port: u16) -> Option<String> {
    let mut host_values = req.headers().get_all(http::header::HOST).iter();
    let first = host_values.next()?;
    // Reject duplicate Host headers to prevent request smuggling.
    if host_values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?.trim();
    let hostname = if let Some((h, port_str)) = raw.rsplit_once(':') {
        let port: u16 = port_str.parse().ok()?;
        if port != expected_port {
            return None;
        }
        h.trim()
    } else {
        raw
    };
    if hostname.is_empty() || hostname.contains(':') || hostname.contains('/') {
        return None;
    }
    Some(hostname.to_ascii_lowercase())
}

type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn text_response(status: StatusCode, msg: String) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(msg))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

/// Serve a guest plaintext HTTP/1.1 stream using `hyper 1` so EVERY request on a persistent
/// Keep-Alive connection is independently validated against `policy` and resolved via trusted DNS
/// (or an injected custom `dial_override` in tests).
pub async fn serve_http_domain_proxy<IO, F, Fut>(
    io: IO,
    policy: Arc<CompiledNetworkPolicy>,
    denied_counter: Arc<AtomicU64>,
    upstream_port: u16,
    resolve_and_dial: F,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Arc<CompiledNetworkPolicy>, String, u16) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::result::Result<TcpStream, StatusCode>> + Send + 'static,
{
    let dialer = Arc::new(resolve_and_dial);
    let svc = service_fn(move |req: Request<Incoming>| {
        let policy = Arc::clone(&policy);
        let denied_counter = Arc::clone(&denied_counter);
        let dialer = Arc::clone(&dialer);
        async move {
            let Some(hostname) = extract_validated_http_host(&req, upstream_port) else {
                denied_counter.fetch_add(1, Ordering::Relaxed);
                return Ok::<_, Infallible>(text_response(
                    StatusCode::BAD_REQUEST,
                    "invalid or missing Host header\n".to_string(),
                ));
            };
            if !policy.is_domain_allowed(&hostname, None) {
                denied_counter.fetch_add(1, Ordering::Relaxed);
                return Ok(text_response(
                    StatusCode::FORBIDDEN,
                    format!("egress domain '{hostname}' denied by network policy\n"),
                ));
            }
            let upstream = match dialer(Arc::clone(&policy), hostname.clone(), upstream_port).await {
                Ok(s) => s,
                Err(status) => {
                    if status == StatusCode::FORBIDDEN {
                        denied_counter.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(text_response(
                        status,
                        format!("egress request to '{hostname}:{upstream_port}' blocked or unreachable\n"),
                    ));
                }
            };

            let Ok((mut sender, conn)) =
                hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await
            else {
                return Ok(text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream HTTP/1.1 handshake failed for '{hostname}'\n"),
                ));
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });

            match sender.send_request(req).await {
                Ok(resp) => Ok(resp.map(|b| b.boxed())),
                Err(e) => Ok(text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream HTTP/1.1 error for '{hostname}': {e}\n"),
                )),
            }
        }
    });

    let _ = server_http1::Builder::new()
        .keep_alive(true)
        .serve_connection(TokioIo::new(io), svc)
        .await;
}

/// Default production dialer for `serve_http_domain_proxy`: resolves trusted IPv4 on host, checks
/// `always_denied_cidrs`, and connects upstream with bounded timeout.
pub async fn default_domain_tcp_dial(
    policy: Arc<CompiledNetworkPolicy>,
    hostname: String,
    port: u16,
) -> std::result::Result<TcpStream, StatusCode> {
    let Some(target) = resolve_allowed_domain_target(&policy, &hostname, port).await else {
        return Err(StatusCode::FORBIDDEN);
    };
    let stream = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

#[derive(Debug, PartialEq, Eq)]
pub enum InspectSniResult {
    NeedMore,
    Found(String),
    /// Rejects malformed ClientHello, missing SNI, or RFC 9849 Encrypted ClientHello (`0xfe0d`).
    Invalid,
}

/// Extract plaintext TLS ClientHello SNI from buffered bytes, reassembling handshake payload
/// across multiple TLS records up to `MAX_PREFACE_BYTES`.
///
/// Explicitly rejects TLS Encrypted ClientHello (RFC 9849, extension `0xfe0d`) fail-closed because
/// the inner destination SNI is encrypted and cannot be verified against `allowed_domains`.
pub fn extract_tls_sni(buf: &[u8]) -> InspectSniResult {
    if buf.is_empty() {
        return InspectSniResult::NeedMore;
    }
    let mut handshake_bytes = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        match parse_tls_raw_record(rest) {
            Ok((remaining, record)) => {
                if record.hdr.record_type != TlsRecordType::Handshake {
                    return InspectSniResult::Invalid;
                }
                handshake_bytes.extend_from_slice(record.data);
                rest = remaining;
                if handshake_bytes.len() >= 4 {
                    if handshake_bytes[0] != 0x01 {
                        return InspectSniResult::Invalid;
                    }
                    let msg_len = ((handshake_bytes[1] as usize) << 16)
                        | ((handshake_bytes[2] as usize) << 8)
                        | (handshake_bytes[3] as usize);
                    if handshake_bytes.len() >= 4 + msg_len {
                        let body = &handshake_bytes[4..4 + msg_len];
                        return parse_client_hello_sni(body);
                    }
                }
            }
            Err(tls_parser::Err::Incomplete(_)) => {
                if buf.len() >= MAX_PREFACE_BYTES {
                    return InspectSniResult::Invalid;
                }
                return InspectSniResult::NeedMore;
            }
            Err(_) => return InspectSniResult::Invalid,
        }
    }
    if buf.len() >= MAX_PREFACE_BYTES {
        InspectSniResult::Invalid
    } else {
        InspectSniResult::NeedMore
    }
}

fn parse_client_hello_sni(hello_body: &[u8]) -> InspectSniResult {
    let Ok((_, TlsMessageHandshake::ClientHello(ch))) =
        parse_tls_handshake_msg_client_hello(hello_body)
    else {
        return InspectSniResult::Invalid;
    };
    let Some(ext_bytes) = ch.ext else {
        return InspectSniResult::Invalid;
    };
    let Ok((_, exts)) = parse_tls_extensions(ext_bytes) else {
        return InspectSniResult::Invalid;
    };
    let mut found_sni: Option<String> = None;
    for ext in exts {
        match ext {
            TlsExtension::Unknown(TlsExtensionType(TLS_EXT_ENCRYPTED_CLIENT_HELLO), _) => {
                // Fail-closed on RFC 9849 Encrypted ClientHello (inner target SNI is hidden).
                return InspectSniResult::Invalid;
            }
            TlsExtension::SNI(list) => {
                for (sni_type, name_bytes) in list {
                    if sni_type == tls_parser::SNIType::HostName {
                        if let Ok(name) = std::str::from_utf8(name_bytes) {
                            let trimmed = name.trim();
                            if !trimmed.is_empty() {
                                found_sni = Some(trimmed.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    match found_sni {
        Some(host) => InspectSniResult::Found(host),
        None => InspectSniResult::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{VmNetworkPolicy, VmNetworkRoutingSnapshot};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn build_client_hello(host: &str, include_ech: bool) -> Vec<u8> {
        let mut sni_ext_data = Vec::new();
        let host_bytes = host.as_bytes();
        let list_len = (1 + 2 + host_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(host_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);
        if include_ech {
            exts.extend_from_slice(&TLS_EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
            exts.extend_from_slice(&4u16.to_be_bytes());
            exts.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
        }

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0u8; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let len = ch.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&ch);
        hs
    }

    fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    #[test]
    fn extracts_tls_sni_across_fragmented_records_and_rejects_ech() {
        let hs = build_client_hello("Api.Example.COM", false);
        let mid = hs.len() / 2;
        let mut fragmented = wrap_tls_record(&hs[..mid]);
        assert_eq!(extract_tls_sni(&fragmented), InspectSniResult::NeedMore);

        fragmented.extend_from_slice(&wrap_tls_record(&hs[mid..]));
        assert_eq!(
            extract_tls_sni(&fragmented),
            InspectSniResult::Found("api.example.com".to_string())
        );

        let ech_rec = wrap_tls_record(&build_client_hello("cloudflare-ech.com", true));
        assert_eq!(extract_tls_sni(&ech_rec), InspectSniResult::Invalid);
    }

    #[tokio::test]
    async fn hyper_http_proxy_authorizes_each_keepalive_request_independently() {
        // Spin up a local mock upstream HTTP/1.1 server
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });

        let snap = VmNetworkRoutingSnapshot {
            policy: VmNetworkPolicy {
                allow_out: vec!["*.allowed.example".to_string()],
                deny_out: vec!["0.0.0.0/0".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let policy = Arc::new(CompiledNetworkPolicy::compile(&snap).unwrap());
        let denied = Arc::new(AtomicU64::new(0));

        let (mut guest_side, proxy_side) = tokio::io::duplex(16 * 1024);
        let denied_clone = Arc::clone(&denied);
        let proxy_task = tokio::spawn(async move {
            serve_http_domain_proxy(proxy_side, policy, denied_clone, 80, move |_pol, _host, _p| async move {
                TcpStream::connect(upstream_addr)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)
            })
            .await;
        });

        // Request #1 on Keep-Alive connection: allowed domain -> 200 OK
        guest_side
            .write_all(
                b"GET /one HTTP/1.1\r\nHost: api.allowed.example:80\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp1 = vec![0u8; 512];
        let n1 = guest_side.read(&mut resp1).await.unwrap();
        let r1 = String::from_utf8_lossy(&resp1[..n1]);
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "req 1 should pass: {r1}");

        // Request #2 on the EXACT SAME Keep-Alive connection switches Host to evil.example -> 403 Forbidden!
        guest_side
            .write_all(
                b"GET /two HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp2 = vec![0u8; 512];
        let n2 = guest_side.read(&mut resp2).await.unwrap();
        let r2 = String::from_utf8_lossy(&resp2[..n2]);
        assert!(
            r2.starts_with("HTTP/1.1 403 Forbidden"),
            "req 2 switching Host on Keep-Alive MUST be rejected: {r2}"
        );
        assert_eq!(denied.load(Ordering::Relaxed), 1);

        drop(guest_side);
        let _ = proxy_task.await;
    }
}
