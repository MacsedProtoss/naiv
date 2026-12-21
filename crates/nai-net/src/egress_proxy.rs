//! Transparent domain-allowlist egress mediation:
//! - Plaintext HTTP (port 80): `hyper 1` per-request HTTP/1.1 reverse proxy validating `Host:`
//!   independently on EVERY request (including HTTP/1.1 Keep-Alive connections).
//! - HTTPS (port 443): `tls-parser` ClientHello SNI extraction across fragmented TLS records +
//!   explicit RFC 9849 TLS ECH (`0xfe0d`) fail-closed rejection + transparent TLS stream forwarding.
//! - Shared dual-stack RFC 8305 Happy-Eyeballs upstream dialer (`connect_allowed_domain`) filtering
//!   every resolved IPv4 & IPv6 address against `always_denied_cidrs` and racing across families.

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
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub const MAX_PREFACE_BYTES: usize = 64 * 1024;
pub const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(150);
/// RFC 8305 §3 resolution delay: once one address family (`A` or `AAAA`) succeeds with >= 1 IP,
/// wait at most this grace window for the sibling family before returning immediately so a
/// stalled `AAAA` (or `A`) upstream never blocks or discards valid results.
const DNS_SIBLING_GRACE: Duration = Duration::from_millis(300);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DIAL_CANDIDATES: usize = 8;

/// RFC 9849 Encrypted ClientHello TLS extension ID (`0xfe0d`).
const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

static HOST_RESOLVER: OnceLock<TokioResolver> = OnceLock::new();
static IPV6_PROBE_CACHE: OnceLock<parking_lot::Mutex<(Instant, bool)>> = OnceLock::new();

/// Detect whether the host Mac has any active `IFF_UP | IFF_RUNNING` non-loopback, non-link-local
/// IPv6 interface (explicitly including corporate ULA prefixes such as `fc00::/7` / `fd12::/16`),
/// cached for 30s and overridable via `NAI_NET_IPV6=auto|on|off`.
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
        let active_mask = libc::IFF_UP | libc::IFF_RUNNING;
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let active = (flags & active_mask) == active_mask;
            let loopback = (flags & libc::IFF_LOOPBACK) != 0;
            if active && !loopback && !ifa.ifa_addr.is_null() {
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

/// Return the process-wide host-side dual-stack DNS resolver configured from the host OS settings.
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

/// Resolve dual-stack IP addresses (`A` and `AAAA`) independently without letting a slow/timed-out
/// `AAAA` query discard a fast `A` result (or vice versa):
/// - When `ipv6_enabled == false`, ONLY queries `A` (zero wasted `AAAA` DNS traffic).
/// - When `ipv6_enabled == true`, runs `ipv4_lookup` and `ipv6_lookup` concurrently with an
///   RFC 8305 §3 sibling grace window (`DNS_SIBLING_GRACE`) once either family returns non-empty IPs.
pub async fn resolve_host_ips(hostname: &str) -> Vec<IpAddr> {
    resolve_host_ips_with_ipv6(hostname, host_has_ipv6()).await
}

pub async fn resolve_host_ips_with_ipv6(hostname: &str, ipv6_enabled: bool) -> Vec<IpAddr> {
    use hickory_proto::rr::RData;
    let resolver = host_resolver();
    if !ipv6_enabled {
        return match tokio::time::timeout(DNS_LOOKUP_TIMEOUT, resolver.ipv4_lookup(hostname)).await
        {
            Ok(Ok(lookup)) => lookup
                .answers()
                .iter()
                .filter_map(|r| match r.data {
                    RData::A(a) => Some(IpAddr::V4(a.0)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
    }

    let v4_fut = async {
        match resolver.ipv4_lookup(hostname).await {
            Ok(lookup) => lookup
                .answers()
                .iter()
                .filter_map(|r| match r.data {
                    RData::A(a) => Some(IpAddr::V4(a.0)),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            Err(_) => Vec::new(),
        }
    };
    let v6_fut = async {
        match resolver.ipv6_lookup(hostname).await {
            Ok(lookup) => lookup
                .answers()
                .iter()
                .filter_map(|r| match r.data {
                    RData::AAAA(a6) => Some(IpAddr::V6(a6.0)),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            Err(_) => Vec::new(),
        }
    };
    resolve_dual_stack_with_grace(v4_fut, v6_fut, DNS_LOOKUP_TIMEOUT, DNS_SIBLING_GRACE).await
}

/// Concurrently race `A` and `AAAA` lookup futures with a bounded total timeout and an RFC 8305 §3
/// sibling grace window: once one family returns non-empty IPs, wait at most `sibling_grace` for
/// the other family so a hung `AAAA` query NEVER causes a valid `A` lookup to fail or stall 5s.
async fn resolve_dual_stack_with_grace<F4, F6>(
    v4_fut: F4,
    v6_fut: F6,
    total_timeout: Duration,
    sibling_grace: Duration,
) -> Vec<IpAddr>
where
    F4: std::future::Future<Output = Vec<IpAddr>>,
    F6: std::future::Future<Output = Vec<IpAddr>>,
{
    let deadline = tokio::time::Instant::now() + total_timeout;
    tokio::pin!(v4_fut);
    tokio::pin!(v6_fut);

    let mut v4_done: Option<Vec<IpAddr>> = None;
    let mut v6_done: Option<Vec<IpAddr>> = None;

    tokio::select! {
        ips4 = &mut v4_fut => { v4_done = Some(ips4); }
        ips6 = &mut v6_fut => { v6_done = Some(ips6); }
        _ = tokio::time::sleep_until(deadline) => { return Vec::new(); }
    }

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if let Some(ref ips4) = v4_done {
        let wait = if !ips4.is_empty() {
            remaining.min(sibling_grace)
        } else {
            remaining
        };
        if !wait.is_zero() {
            if let Ok(ips6) = tokio::time::timeout(wait, v6_fut).await {
                v6_done = Some(ips6);
            }
        }
    } else if let Some(ref ips6) = v6_done {
        let wait = if !ips6.is_empty() {
            remaining.min(sibling_grace)
        } else {
            remaining
        };
        if !wait.is_zero() {
            if let Ok(ips4) = tokio::time::timeout(wait, v4_fut).await {
                v4_done = Some(ips4);
            }
        }
    }

    let mut out = v4_done.unwrap_or_default();
    out.extend(v6_done.unwrap_or_default());
    out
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

/// Resolve ALL policy-permitted dual-stack candidate `SocketAddr`s for `hostname:port`, interleaved
/// across address families (`V4, V6, V4, V6, ...`) for RFC 8305 Happy Eyeballs dialing.
pub async fn resolve_allowed_domain_targets(
    policy: &CompiledNetworkPolicy,
    hostname: &str,
    port: u16,
) -> Vec<SocketAddr> {
    if !policy.is_domain_allowed(hostname, None) {
        return Vec::new();
    }
    let ips = resolve_host_ips(hostname).await;
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for ip in ips {
        if policy.is_domain_allowed(hostname, Some(ip)) {
            match ip {
                IpAddr::V4(_) => v4s.push(SocketAddr::new(ip, port)),
                IpAddr::V6(_) => v6s.push(SocketAddr::new(ip, port)),
            }
        }
    }
    interleave_families(v4s, v6s, MAX_DIAL_CANDIDATES)
}

fn interleave_families(
    v4s: Vec<SocketAddr>,
    v6s: Vec<SocketAddr>,
    limit: usize,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity((v4s.len() + v6s.len()).min(limit));
    let mut i4 = v4s.into_iter();
    let mut i6 = v6s.into_iter();
    while out.len() < limit {
        let a = i4.next();
        let b = i6.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            if out.len() < limit {
                out.push(addr);
            }
        }
        if let Some(addr) = b {
            if out.len() < limit {
                out.push(addr);
            }
        }
    }
    out
}

/// RFC 8305 Happy-Eyeballs dual-stack TCP connector: races candidate addresses with a bounded
/// stagger (150ms), immediately launching the next candidate on fast errors (`ENETUNREACH` /
/// `ECONNREFUSED`), cancelling losers as soon as the first socket connects, and respecting `cancel`.
pub async fn connect_happy_eyeballs(
    candidates: Vec<SocketAddr>,
    total_timeout: Duration,
    cancel: CancellationToken,
) -> std::result::Result<TcpStream, StatusCode> {
    if candidates.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut iter = candidates.into_iter();
    let mut set: JoinSet<std::io::Result<TcpStream>> = JoinSet::new();

    if let Some(first) = iter.next() {
        set.spawn(async move { TcpStream::connect(first).await });
    }

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            return Err(StatusCode::GATEWAY_TIMEOUT);
        }
        let has_more = iter.len() > 0;
        let wait_dur = if has_more {
            remaining.min(HAPPY_EYEBALLS_STAGGER)
        } else {
            remaining
        };

        tokio::select! {
            _ = cancel.cancelled() => {
                set.abort_all();
                return Err(StatusCode::FORBIDDEN);
            }
            joined = tokio::time::timeout(wait_dur, set.join_next()) => {
                match joined {
                    Ok(Some(Ok(Ok(stream)))) => {
                        let _ = stream.set_nodelay(true);
                        set.abort_all();
                        return Ok(stream);
                    }
                    Ok(Some(_err)) => {
                        // Fast failure (e.g. ENETUNREACH / ECONNREFUSED): launch next candidate right away!
                        if let Some(next_addr) = iter.next() {
                            set.spawn(async move { TcpStream::connect(next_addr).await });
                        } else if set.is_empty() {
                            return Err(StatusCode::BAD_GATEWAY);
                        }
                    }
                    Ok(None) => {
                        if let Some(next_addr) = iter.next() {
                            set.spawn(async move { TcpStream::connect(next_addr).await });
                        } else {
                            return Err(StatusCode::BAD_GATEWAY);
                        }
                    }
                    Err(_stagger_or_timeout) => {
                        if let Some(next_addr) = iter.next() {
                            set.spawn(async move { TcpStream::connect(next_addr).await });
                        } else {
                            set.abort_all();
                            return Err(StatusCode::GATEWAY_TIMEOUT);
                        }
                    }
                }
            }
        }
    }
}

/// Unified dual-stack domain allowlist connector shared by HTTP (port 80) and TLS (port 443) proxies.
pub async fn connect_allowed_domain(
    policy: &CompiledNetworkPolicy,
    hostname: &str,
    port: u16,
    cancel: CancellationToken,
) -> std::result::Result<TcpStream, StatusCode> {
    let candidates = tokio::select! {
        _ = cancel.cancelled() => return Err(StatusCode::FORBIDDEN),
        c = resolve_allowed_domain_targets(policy, hostname, port) => c,
    };
    connect_happy_eyeballs(candidates, UPSTREAM_CONNECT_TIMEOUT, cancel).await
}

/// Validate and normalize the `Host` header of a parsed `hyper` HTTP/1.1 request targeting port 80.
pub fn extract_validated_http_host<B>(req: &Request<B>, expected_port: u16) -> Option<String> {
    let mut host_values = req.headers().get_all(http::header::HOST).iter();
    let first = host_values.next()?;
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
/// Keep-Alive connection is independently validated against `policy` and connected via Happy Eyeballs.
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
            let upstream = match dialer(Arc::clone(&policy), hostname.clone(), upstream_port).await
            {
                Ok(s) => s,
                Err(status) => {
                    if status == StatusCode::FORBIDDEN {
                        denied_counter.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(text_response(
                        status,
                        format!(
                            "egress request to '{hostname}:{upstream_port}' blocked or unreachable\n"
                        ),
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

/// Default production dialer for `serve_http_domain_proxy`.
pub async fn default_domain_tcp_dial(
    policy: Arc<CompiledNetworkPolicy>,
    hostname: String,
    port: u16,
    cancel: CancellationToken,
) -> std::result::Result<TcpStream, StatusCode> {
    connect_allowed_domain(&policy, &hostname, port, cancel).await
}

#[derive(Debug, PartialEq, Eq)]
pub enum InspectSniResult {
    NeedMore,
    Found(String),
    /// Rejects malformed ClientHello, missing SNI, or RFC 9849 Encrypted ClientHello (`0xfe0d`).
    Invalid,
}

/// Extract plaintext TLS ClientHello SNI from buffered bytes, reassembling handshake payload
/// across multiple TLS records up to `MAX_PREFACE_BYTES`. Rejects RFC 9849 ECH (`0xfe0d`).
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
    async fn happy_eyeballs_falls_back_both_v4_to_v6_and_v6_to_v4() {
        // Reserve guaranteed-closed ephemeral ports on both V4 and V6
        let dead_v4 = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let dead_v6 = {
            let l = TcpListener::bind("[::1]:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let live_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_v4_addr = live_v4.local_addr().unwrap();
        let live_v6 = TcpListener::bind("[::1]:0").await.unwrap();
        let live_v6_addr = live_v6.local_addr().unwrap();

        // Case 1: IPv4 unreachable, IPv6 reachable -> connects via IPv6!
        let s1 = connect_happy_eyeballs(
            vec![dead_v4, live_v6_addr],
            Duration::from_secs(3),
            CancellationToken::new(),
        )
        .await
        .expect("must fall back from dead IPv4 to live IPv6");
        assert_eq!(s1.peer_addr().unwrap(), live_v6_addr);

        // Case 2: IPv6 unreachable, IPv4 reachable -> connects via IPv4!
        let s2 = connect_happy_eyeballs(
            vec![dead_v6, live_v4_addr],
            Duration::from_secs(3),
            CancellationToken::new(),
        )
        .await
        .expect("must fall back from dead IPv6 to live IPv4");
        assert_eq!(s2.peer_addr().unwrap(), live_v4_addr);
    }

    #[tokio::test]
    async fn dual_stack_dns_preserves_fast_a_when_aaaa_stalls_and_supports_ipv6_only() {
        let v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let v6 = IpAddr::V6("fd12:3456:789a::42".parse().unwrap());

        // Case 1: Fast A (5ms) + stalled AAAA (never finishes) -> returns A within ~50ms grace,
        // NEVER drops A or waits 5s!
        let t0 = Instant::now();
        let res1 = resolve_dual_stack_with_grace(
            async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                vec![v4]
            },
            async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                vec![v6]
            },
            Duration::from_secs(5),
            Duration::from_millis(40),
        )
        .await;
        assert_eq!(res1, vec![v4]);
        assert!(t0.elapsed() < Duration::from_millis(500));

        // Case 2: IPv6-only service (A returns empty in 5ms, AAAA returns in 60ms) -> waits full
        // total_timeout (not just 40ms grace) and returns AAAA!
        let res2 = resolve_dual_stack_with_grace(
            async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                Vec::new()
            },
            async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                vec![v6]
            },
            Duration::from_secs(2),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(res2, vec![v6]);
    }

    #[tokio::test]
    async fn hyper_http_proxy_authorizes_each_keepalive_request_independently() {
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
            serve_http_domain_proxy(
                proxy_side,
                policy,
                denied_clone,
                80,
                move |_pol, _host, _p| async move {
                    TcpStream::connect(upstream_addr)
                        .await
                        .map_err(|_| StatusCode::BAD_GATEWAY)
                },
            )
            .await;
        });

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

        guest_side
            .write_all(b"GET /two HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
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
