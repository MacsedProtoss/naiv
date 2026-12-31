//! Unified HTTP/1.1 + SSE + RFC 6455 WebSocket + streaming tar client for `~/.nai/nai.sock`,
//! backed by `hyper`, `http-body-util`, `eventsource-stream`, `tokio-tungstenite`, and `percent-encoding`.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use bytes::Bytes;
use eventsource_stream::{EventStream, Eventsource};
use futures_util::{StreamExt, TryStreamExt};
use http::header::{ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST};
use http::{HeaderMap, Method, Request};
use http_body_util::{BodyDataStream, BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::TokioIo;
use nai_protocol::api::{ApiError, TaskInfo, TaskStatus};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(target_os = "macos")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::WebSocketStream;
use tokio_util::io::ReaderStream;

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) pass through unescaped.
const RFC3986_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Parsed HTTP(S) remote gateway endpoint (`--endpoint http(s)://host[:port][/prefix]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEndpoint {
    pub raw: String,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub insecure_tls: bool,
    pub default_region: Option<String>,
    pub default_dc: Option<String>,
}

impl RemoteEndpoint {
    pub fn parse(raw: &str, token: Option<String>) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, 443u16, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, 80u16, r)
        } else {
            bail!("endpoint URL must start with http:// or https:// (got '{raw}')");
        };

        let (authority, base_path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            bail!("empty host in endpoint URL '{raw}'");
        }

        let (host, port) = if let Some(after_lbracket) = authority.strip_prefix('[') {
            let (ipv6, tail) = after_lbracket
                .split_once(']')
                .ok_or_else(|| anyhow!("invalid IPv6 host in '{raw}'"))?;
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .with_context(|| format!("invalid port in '{raw}'"))?
            } else if tail.is_empty() {
                default_port
            } else {
                bail!("invalid authority '{authority}' in '{raw}'");
            };
            (ipv6.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .with_context(|| format!("invalid port in '{raw}'"))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), default_port)
        };

        let host_header = if host.contains(':') {
            if port == default_port {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let cleaned_token = token.filter(|t| !t.trim().is_empty());
        Ok(Self {
            raw: trimmed.to_string(),
            tls,
            host,
            port,
            host_header,
            base_path,
            token: cleaned_token,
            ca_cert: None,
            insecure_tls: false,
            default_region: None,
            default_dc: None,
        })
    }

    pub fn with_tls_options(mut self, ca_cert: Option<PathBuf>, insecure_tls: bool) -> Self {
        self.ca_cert = ca_cert;
        self.insecure_tls = insecure_tls;
        self
    }

    pub fn with_placement_defaults(mut self, region: Option<String>, dc: Option<String>) -> Self {
        self.default_region = region.filter(|s| !s.trim().is_empty());
        self.default_dc = dc.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn resolve_uri(&self, path_and_query: &str) -> String {
        if self.base_path.is_empty() {
            path_and_query.to_string()
        } else {
            format!("{}{}", self.base_path, path_and_query)
        }
    }
}

/// Transport stream supporting local UNIX domain socket (`nai.sock`), remote plain TCP,
/// or remote TLS (`https://` / `wss://` cluster `nai-gateway`).
pub enum ClientStream {
    Unix(UnixStream),
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ClientStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            ClientStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            ClientStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ClientStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
            ClientStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            ClientStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ClientStream::Unix(s) => Pin::new(s).poll_flush(cx),
            ClientStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            ClientStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ClientStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            ClientStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            ClientStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[allow(deprecated)]
fn tls_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[derive(Debug)]
struct InsecureSkipVerify;

impl ServerCertVerifier for InsecureSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        tls_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Parse one or more PEM-encoded `CERTIFICATE` blocks into DER bytes without external PEM crates.
fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read CA certificate bundle '{}'", path.display()))?;
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if t == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            let der = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .with_context(|| format!("decode PEM certificate in '{}'", path.display()))?;
            certs.push(CertificateDer::from(der));
            b64.clear();
        } else if in_block {
            b64.push_str(t);
        }
    }
    if certs.is_empty() {
        bail!("no PEM CERTIFICATE blocks found in '{}'", path.display());
    }
    Ok(certs)
}

fn build_tls_client_config(
    ca_cert: Option<&Path>,
    insecure_tls: bool,
) -> Result<Arc<ClientConfig>> {
    let _ = tls_crypto_provider().install_default();
    let mut cfg = if insecure_tls {
        ClientConfig::builder_with_provider(Arc::new(tls_crypto_provider()))
            .with_safe_default_protocol_versions()
            .context("configure rustls protocol versions")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerify))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if let Some(ca_path) = ca_cert {
            for cert in load_pem_certs(ca_path)? {
                roots
                    .add(cert)
                    .with_context(|| format!("add custom CA cert from '{}'", ca_path.display()))?;
            }
        }
        ClientConfig::builder_with_provider(Arc::new(tls_crypto_provider()))
            .with_safe_default_protocol_versions()
            .context("configure rustls protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    // Advertise HTTP/1.1 ALPN so hyper HTTP/1.1 + SSE + RFC 6455 WebSocket 101 Upgrade work
    // reliably behind TLS-terminating LBs/Ingress proxies.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

async fn connect_remote_endpoint(
    ep: &RemoteEndpoint,
    tls_cache: &OnceLock<Arc<ClientConfig>>,
) -> Result<ClientStream> {
    let addr = ep.connect_addr();
    let stream = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connect to cluster gateway {} ({addr})", ep.raw))?;
    let _ = stream.set_nodelay(true);
    if !ep.tls {
        return Ok(ClientStream::Tcp(stream));
    }

    let tls_cfg = match tls_cache.get() {
        Some(cached) => Arc::clone(cached),
        None => {
            let built = build_tls_client_config(ep.ca_cert.as_deref(), ep.insecure_tls)?;
            let _ = tls_cache.set(Arc::clone(&built));
            built
        }
    };
    let server_name: ServerName<'static> = if let Ok(ip) = ep.host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(ep.host.clone())
            .map_err(|_| anyhow!("invalid TLS SNI hostname '{}' in '{}'", ep.host, ep.raw))?
    };
    let tls_stream = TlsConnector::from(tls_cfg)
        .connect(server_name, stream)
        .await
        .with_context(|| format!("TLS handshake with cluster gateway {} ({addr})", ep.raw))?;
    Ok(ClientStream::Tls(Box::new(tls_stream)))
}

/// Unified control-plane client speaking OpenAPI v1 (HTTP/1.1, SSE, RFC 6455 WebSocket,
/// and streaming chunked tar) over `~/.nai/nai.sock` or a remote `nai-gateway` HTTP(S) endpoint.
#[derive(Clone, Debug)]
pub struct NaiClient {
    data_dir: PathBuf,
    api_sock: PathBuf,
    #[allow(dead_code)]
    explicit_socket: bool,
    endpoint: Option<RemoteEndpoint>,
    tls_config_cache: Arc<OnceLock<Arc<ClientConfig>>>,
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

/// Streaming HTTP/1.1 response body reader backed by `hyper::body::Incoming`.
pub struct HttpBodyReader {
    body: Incoming,
}

impl HttpBodyReader {
    /// Read the next chunk of decoded body bytes, returning `Ok(None)` at EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>> {
        loop {
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                }
                Some(Err(e)) => return Err(anyhow!("read HTTP response body chunk: {e}")),
                None => return Ok(None),
            }
        }
    }

    /// Read the entire response body into memory.
    pub async fn read_all(self) -> Result<Vec<u8>> {
        let collected = self
            .body
            .collect()
            .await
            .context("collect HTTP response body")?;
        Ok(collected.to_bytes().to_vec())
    }

    /// Stream the entire body directly into `dst` without full-body buffering.
    #[allow(dead_code)]
    pub async fn copy_to<W: AsyncWrite + Unpin>(mut self, dst: &mut W) -> Result<u64> {
        let mut total = 0u64;
        while let Some(chunk) = self.next_chunk().await? {
            dst.write_all(&chunk).await?;
            total += chunk.len() as u64;
        }
        dst.flush().await?;
        Ok(total)
    }

    /// Stream the entire body directly into a regular file on disk via a pipelined blocking writer
    /// (8-slot channel overlapping network reads and APFS disk writes with zero `tar`/pipe overhead).
    /// Stream this body to `target_path`, reporting cumulative bytes received
    /// (`on_bytes`) throttled to ~10 Hz so the caller can render a transfer bar.
    pub async fn copy_to_file_pipelined_with_progress(
        mut self,
        target_path: &Path,
        mode: Option<u32>,
        on_bytes: Option<std::sync::Arc<dyn Fn(u64) + Send + Sync>>,
    ) -> Result<u64> {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let target = target_path.to_path_buf();
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&target)
            .with_context(|| format!("create host file '{}'", target.display()))?;
        if let Some(m) = mode {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777));
        }

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(8);
        let writer_task = tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
            let mut f = file;
            let mut total = 0u64;
            while let Some(chunk) = rx.blocking_recv() {
                f.write_all(&chunk)?;
                total += chunk.len() as u64;
            }
            Ok(total)
        });

        let mut read_err = None;
        let mut received: u64 = 0;
        let mut last_report = std::time::Instant::now();
        if let Some(report) = on_bytes.as_ref() {
            report(0);
        }
        loop {
            match self.next_chunk().await {
                Ok(Some(chunk)) => {
                    received = received.saturating_add(chunk.len() as u64);
                    if let Some(report) = on_bytes.as_ref() {
                        if last_report.elapsed() >= std::time::Duration::from_millis(100) {
                            report(received);
                            last_report = std::time::Instant::now();
                        }
                    }
                    if tx.send(chunk).await.is_err() {
                        read_err = Some(anyhow!("host file writer stopped early"));
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    read_err = Some(e);
                    break;
                }
            }
        }
        drop(tx);

        let write_res = writer_task
            .await
            .context("host file writer join")?
            .with_context(|| format!("write host file '{}'", target.display()));
        if let Some(err) = read_err {
            return Err(err);
        }
        if let Some(report) = on_bytes.as_ref() {
            report(received);
        }
        write_res
    }
}

/// Server-Sent Events (SSE) stream reader backed by `eventsource-stream` over `hyper`.
pub struct SseReader {
    stream: EventStream<BodyDataStream<Incoming>>,
}

impl SseReader {
    fn new(body: Incoming) -> Self {
        Self {
            stream: BodyDataStream::new(body).eventsource(),
        }
    }

    /// Read the next SSE event (comments/keepalives are skipped automatically by `eventsource-stream`).
    pub async fn next_event(&mut self) -> Result<Option<SseEvent>> {
        match self.stream.next().await {
            Some(Ok(ev)) => Ok(Some(SseEvent {
                id: if ev.id.is_empty() { None } else { Some(ev.id) },
                event: ev.event,
                data: ev.data,
            })),
            Some(Err(e)) => Err(anyhow!("SSE stream error: {e}")),
            None => Ok(None),
        }
    }
}

impl NaiClient {
    pub fn new(data_dir: PathBuf) -> Self {
        let env_sock = std::env::var_os("NAI_SOCKET").filter(|v| !v.is_empty());
        let explicit_socket = env_sock.is_some();
        let api_sock = env_sock
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("nai.sock"));
        Self {
            data_dir,
            api_sock,
            explicit_socket,
            endpoint: None,
            tls_config_cache: Arc::new(OnceLock::new()),
        }
    }

    pub fn with_socket(data_dir: PathBuf, api_sock: PathBuf) -> Self {
        Self {
            data_dir,
            api_sock,
            explicit_socket: true,
            endpoint: None,
            tls_config_cache: Arc::new(OnceLock::new()),
        }
    }

    #[allow(dead_code)]
    pub fn with_endpoint(data_dir: PathBuf, endpoint: &str, token: Option<String>) -> Result<Self> {
        let parsed = RemoteEndpoint::parse(endpoint, token)?;
        Ok(Self::with_remote_endpoint(data_dir, parsed))
    }

    pub fn with_remote_endpoint(data_dir: PathBuf, endpoint: RemoteEndpoint) -> Self {
        let api_sock = data_dir.join("nai.sock");
        Self {
            data_dir,
            api_sock,
            explicit_socket: false,
            endpoint: Some(endpoint),
            tls_config_cache: Arc::new(OnceLock::new()),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn api_sock(&self) -> &Path {
        &self.api_sock
    }

    pub fn is_remote(&self) -> bool {
        self.endpoint.is_some()
    }

    pub fn is_tls(&self) -> bool {
        self.endpoint.as_ref().is_some_and(|e| e.tls)
    }

    pub fn endpoint_url(&self) -> Option<&str> {
        self.endpoint.as_ref().map(|e| e.raw.as_str())
    }

    pub fn default_region(&self) -> Option<&str> {
        self.endpoint
            .as_ref()
            .and_then(|e| e.default_region.as_deref())
    }

    pub fn default_dc(&self) -> Option<&str> {
        self.endpoint.as_ref().and_then(|e| e.default_dc.as_deref())
    }

    fn resolve_uri(&self, path_and_query: &str) -> String {
        match &self.endpoint {
            Some(ep) => ep.resolve_uri(path_and_query),
            None => path_and_query.to_string(),
        }
    }

    fn host_header(&self) -> &str {
        match &self.endpoint {
            Some(ep) => &ep.host_header,
            None => "localhost",
        }
    }

    fn auth_header(&self) -> Option<String> {
        self.endpoint
            .as_ref()
            .and_then(|ep| ep.token.as_deref())
            .map(|tok| format!("Bearer {tok}"))
    }

    /// Connect to `nai.sock` (auto-starting local `nai-manager` on macOS unless `NAI_NO_AUTOSTART=1`),
    /// or open a TCP/TLS connection to the configured remote cluster `nai-gateway`.
    async fn connect(&self) -> Result<ClientStream> {
        if let Some(ep) = &self.endpoint {
            return connect_remote_endpoint(ep, &self.tls_config_cache).await;
        }

        #[cfg(not(target_os = "macos"))]
        if !self.explicit_socket && !self.api_sock.exists() {
            bail!(
                "no remote cluster endpoint configured (local `nai-manager` host is macOS-only); pass `--endpoint http(s)://<gateway>`, set `NAI_ENDPOINT`, or run `naiv context set <name> <url> --use`"
            );
        }

        #[cfg(target_os = "macos")]
        {
            let autostart_disabled = std::env::var("NAI_NO_AUTOSTART").as_deref() == Ok("1");
            if !autostart_disabled && UnixStream::connect(&self.api_sock).await.is_err() {
                self.ensure_manager_running().await?;
            }
        }
        let stream = UnixStream::connect(&self.api_sock).await.with_context(|| {
            format!(
                "connect to {} (is `nai-manager` running?)",
                self.api_sock.display()
            )
        })?;
        Ok(ClientStream::Unix(stream))
    }

    /// Probe `GET /v1/system/info` directly without auto-starting `nai-manager`.
    pub async fn ping_direct(&self) -> Result<Value> {
        let stream = if let Some(ep) = &self.endpoint {
            connect_remote_endpoint(ep, &self.tls_config_cache).await?
        } else {
            let s = UnixStream::connect(&self.api_sock).await.with_context(|| {
                format!(
                    "connect to {} (is `nai-manager` running?)",
                    self.api_sock.display()
                )
            })?;
            ClientStream::Unix(s)
        };
        let uri = self.resolve_uri("/v1/system/info");
        let resp = send_http_request(
            stream,
            self.host_header(),
            self.auth_header().as_deref(),
            &[],
            "GET",
            &uri,
            None,
        )
        .await?;
        decode_json_response(resp)
    }

    /// Send a buffered HTTP/1.1 request over `nai.sock` or the configured cluster endpoint.
    pub async fn request_raw(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<(&str, &[u8])>,
    ) -> Result<HttpResponse> {
        self.request_raw_with_headers(method, path_and_query, &[], body)
            .await
    }

    pub async fn request_raw_with_headers(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Result<HttpResponse> {
        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        send_http_request(
            stream,
            self.host_header(),
            self.auth_header().as_deref(),
            extra_headers,
            method,
            &uri,
            body,
        )
        .await
    }

    pub async fn request_json(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        self.request_json_with_headers(method, path_and_query, &[], body)
            .await
    }

    pub async fn request_json_with_headers(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Value> {
        let encoded = match body {
            Some(v) => Some(serde_json::to_vec(v)?),
            None => None,
        };
        let body_arg = encoded.as_deref().map(|b| ("application/json", b));
        let resp = self
            .request_raw_with_headers(method, path_and_query, extra_headers, body_arg)
            .await?;
        decode_json_response(resp)
    }

    pub async fn request_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        self.request_typed_with_headers(method, path_and_query, &[], body)
            .await
    }

    pub async fn request_typed_with_headers<T: DeserializeOwned>(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<T> {
        let val = self
            .request_json_with_headers(method, path_and_query, extra_headers, body)
            .await?;
        serde_json::from_value(val)
            .with_context(|| format!("decode response payload for {method} {path_and_query}"))
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        self.request_json("GET", path, None).await
    }

    pub async fn get_typed<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.request_typed("GET", path, None).await
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> Result<Value> {
        self.request_json("POST", path, Some(body)).await
    }

    pub async fn post_json_with_headers(
        &self,
        path: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        self.request_json_with_headers("POST", path, extra_headers, Some(body))
            .await
    }

    pub async fn post_typed<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T> {
        self.request_typed("POST", path, Some(body)).await
    }

    pub async fn post_typed_with_headers<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<T> {
        self.request_typed_with_headers("POST", path, extra_headers, Some(body))
            .await
    }

    pub async fn patch_json(&self, path: &str, body: &Value) -> Result<Value> {
        self.request_json("PATCH", path, Some(body)).await
    }

    pub async fn put_json(&self, path: &str, body: &Value) -> Result<Value> {
        self.request_json("PUT", path, Some(body)).await
    }

    pub async fn delete_json(&self, path: &str) -> Result<Value> {
        self.request_json("DELETE", path, None).await
    }

    /// Perform a GET returning raw response headers + bytes (e.g., PNG screenshot or plain logs).
    pub async fn get_bytes(&self, path: &str) -> Result<(HashMap<String, String>, Vec<u8>)> {
        let resp = self.request_raw("GET", path, None).await?;
        if !(200..300).contains(&resp.status) {
            return Err(format_http_error(resp.status, &resp.body));
        }
        Ok((resp.headers, resp.body))
    }

    /// Open a streaming GET download (e.g. `GET /v1/vms/{id}/cp?...`) without buffering in RAM.
    pub async fn open_download_stream(
        &self,
        path_and_query: &str,
    ) -> Result<(HashMap<String, String>, HttpBodyReader)> {
        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header(HOST, self.host_header())
            .header(CONNECTION, "close");
        if let Some(auth) = self.auth_header() {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder.body(Full::new(Bytes::new()))?;
        let resp = send_hyper_request(stream, req).await?;
        let status = resp.status().as_u16();
        let headers = headers_to_map(resp.headers());
        let reader = HttpBodyReader {
            body: resp.into_body(),
        };
        if !(200..300).contains(&status) {
            let body = reader.read_all().await.unwrap_or_default();
            return Err(format_http_error(status, &body));
        }
        Ok((headers, reader))
    }

    /// Stream an arbitrary `AsyncRead` body via HTTP/1.1 chunked `PUT` using `hyper` + 256 KiB `ReaderStream`.
    pub async fn upload_stream<R: AsyncRead + Send + Unpin + 'static>(
        &self,
        path_and_query: &str,
        content_type: &str,
        reader: R,
    ) -> Result<Value> {
        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        let body_stream = ReaderStream::with_capacity(reader, 256 * 1024).map_ok(Frame::data);
        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri(&uri)
            .header(HOST, self.host_header())
            .header(CONTENT_TYPE, content_type)
            .header(CONNECTION, "close");
        if let Some(auth) = self.auth_header() {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder.body(StreamBody::new(body_stream))?;

        let resp = send_hyper_request(stream, req).await?;
        let status = resp.status().as_u16();
        let headers = headers_to_map(resp.headers());
        let body = resp
            .into_body()
            .collect()
            .await
            .context("collect PUT response body")?
            .to_bytes()
            .to_vec();
        decode_json_response(HttpResponse {
            status,
            headers,
            body,
        })
    }

    /// Stream a regular host file via HTTP/1.1 `PUT` with fixed `Content-Length` (zero chunked
    /// encoding) using a pipelined 256 KiB blocking reader overlapping APFS reads & UDS writes.
    /// Stream a host file to the guest, reporting cumulative uploaded bytes through
    /// `on_bytes` (throttled to ~10 Hz) so `naiv cp` can render a transfer bar.
    pub async fn upload_file_fast_with_progress(
        &self,
        path_and_query: &str,
        file: std::fs::File,
        content_length: u64,
        on_bytes: Option<std::sync::Arc<dyn Fn(u64) + Send + Sync>>,
    ) -> Result<Value> {
        use std::io::Read as _;

        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Frame<Bytes>>>(8);
        tokio::task::spawn_blocking(move || {
            let mut f = file;
            let mut sent: u64 = 0;
            let mut last_report = std::time::Instant::now();
            loop {
                let mut buf = vec![0u8; 256 * 1024];
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.truncate(n);
                        sent = sent.saturating_add(n as u64);
                        if let Some(report) = on_bytes.as_ref() {
                            if last_report.elapsed() >= std::time::Duration::from_millis(100) {
                                report(sent);
                                last_report = std::time::Instant::now();
                            }
                        }
                        if tx.blocking_send(Ok(Frame::data(Bytes::from(buf)))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(e));
                        break;
                    }
                }
            }
            if let Some(report) = on_bytes.as_ref() {
                report(sent);
            }
        });
        let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });

        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri(&uri)
            .header(HOST, self.host_header())
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(http::header::CONTENT_LENGTH, content_length.to_string())
            .header(CONNECTION, "close");
        if let Some(auth) = self.auth_header() {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder.body(StreamBody::new(body_stream))?;

        let resp = send_hyper_request(stream, req).await?;
        let status = resp.status().as_u16();
        let headers = headers_to_map(resp.headers());
        let body = resp
            .into_body()
            .collect()
            .await
            .context("collect PUT response body")?
            .to_bytes()
            .to_vec();
        decode_json_response(HttpResponse {
            status,
            headers,
            body,
        })
    }

    /// Open a Server-Sent Events stream (`GET <path>` with `Accept: text/event-stream`).
    pub async fn open_sse(&self, path_and_query: &str) -> Result<SseReader> {
        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header(HOST, self.host_header())
            .header(ACCEPT, "text/event-stream")
            .header(CONNECTION, "close");
        if let Some(auth) = self.auth_header() {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder.body(Full::new(Bytes::new()))?;

        let resp = send_hyper_request(stream, req).await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let raw = resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes().to_vec())
                .unwrap_or_default();
            return Err(format_http_error(status, &raw));
        }
        Ok(SseReader::new(resp.into_body()))
    }

    /// Stream an arbitrary `AsyncRead` body via HTTP/1.1 chunked `POST` with optional custom headers
    /// (used by `POST /v1/build/contexts`).
    pub async fn post_upload_stream<R: AsyncRead + Send + Unpin + 'static>(
        &self,
        path_and_query: &str,
        content_type: &str,
        extra_headers: &[(&str, &str)],
        reader: R,
    ) -> Result<(HashMap<String, String>, Value)> {
        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        let body_stream = ReaderStream::with_capacity(reader, 64 * 1024).map_ok(Frame::data);
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header(HOST, self.host_header())
            .header(CONTENT_TYPE, content_type)
            .header(CONNECTION, "close");
        if let Some(auth) = self.auth_header() {
            builder = builder.header(AUTHORIZATION, auth);
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req = builder.body(StreamBody::new(body_stream))?;

        let resp = send_hyper_request(stream, req).await?;
        let status = resp.status().as_u16();
        let headers = headers_to_map(resp.headers());
        let body = resp
            .into_body()
            .collect()
            .await
            .context("collect POST upload response body")?
            .to_bytes()
            .to_vec();
        let val = decode_json_response(HttpResponse {
            status,
            headers: headers.clone(),
            body,
        })?;
        Ok((headers, val))
    }

    /// Send a JSON `POST` and open a Server-Sent Events stream (`Accept: text/event-stream`),
    /// returning `(response_headers, SseReader)` (used by `POST /v1/build`).
    pub async fn post_sse(
        &self,
        path_and_query: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<(HashMap<String, String>, SseReader)> {
        let stream = self.connect().await?;
        let uri = self.resolve_uri(path_and_query);
        let encoded = serde_json::to_vec(body)?;
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header(HOST, self.host_header())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "text/event-stream")
            .header(CONNECTION, "close");
        if let Some(auth) = self.auth_header() {
            builder = builder.header(AUTHORIZATION, auth);
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req = builder.body(Full::new(Bytes::from(encoded)))?;

        let resp = send_hyper_request(stream, req).await?;
        let status = resp.status().as_u16();
        let headers = headers_to_map(resp.headers());
        if !(200..300).contains(&status) {
            let raw = resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes().to_vec())
                .unwrap_or_default();
            return Err(format_http_error(status, &raw));
        }
        Ok((headers, SseReader::new(resp.into_body())))
    }

    /// Perform an RFC 6455 WebSocket upgrade over `nai.sock` or a remote HTTP/HTTPS cluster gateway
    /// using `tokio-tungstenite`.
    pub async fn open_ws(&self, path_and_query: &str) -> Result<WebSocketStream<ClientStream>> {
        let stream = self.connect().await?;
        let scheme = if self.is_tls() { "wss" } else { "ws" };
        let url = format!(
            "{scheme}://{}{}",
            self.host_header(),
            self.resolve_uri(path_and_query)
        );
        let mut ws_req = url
            .into_client_request()
            .with_context(|| format!("build WebSocket request for {path_and_query}"))?;
        if let Some(auth) = self.auth_header() {
            ws_req.headers_mut().insert(AUTHORIZATION, auth.parse()?);
        }
        match tokio_tungstenite::client_async(ws_req, stream).await {
            Ok((ws, _resp)) => Ok(ws),
            Err(tungstenite::Error::Http(resp)) => Err(format_http_error(
                resp.status().as_u16(),
                resp.body().as_deref().unwrap_or(&[]),
            )),
            Err(e) => Err(anyhow!(
                "WebSocket handshake failed for {path_and_query}: {e}"
            )),
        }
    }

    /// Subscribe to `GET /v1/tasks/{task_id}/events` until the task reaches a terminal state.
    ///
    /// When `show_progress` is set and stderr is a TTY, per-layer transfers render as a
    /// Docker-style multi-line progress view driven by `TaskInfo.layers`.
    pub async fn wait_for_task(&self, task_id: &str, show_progress: bool) -> Result<TaskInfo> {
        let path = format!("/v1/tasks/{}/events", percent_encode(task_id));
        let mut sse = self.open_sse(&path).await?;
        let mut last_info: Option<TaskInfo> = None;
        let mut progress = crate::progress::TaskProgress::new(show_progress);

        while let Some(ev) = sse.next_event().await? {
            if ev.event != "task" {
                continue;
            }
            let info: TaskInfo = serde_json::from_str(&ev.data)
                .with_context(|| format!("parse task SSE event: {}", ev.data))?;
            progress.update(&info);
            let terminal = info.status.is_terminal();
            last_info = Some(info);
            if terminal {
                break;
            }
        }

        let info = match last_info {
            Some(i) => i,
            None => {
                self.get_typed(&format!("/v1/tasks/{}", percent_encode(task_id)))
                    .await?
            }
        };

        progress.finish(info.message.as_deref());
        drop(progress);

        match info.status {
            TaskStatus::Completed => Ok(info),
            TaskStatus::Failed => {
                let err = info
                    .error
                    .unwrap_or_else(|| format!("task '{}' failed", info.task_id));
                bail!("{err}")
            }
            TaskStatus::Cancelled => bail!("task '{}' was cancelled", info.task_id),
            _ => bail!("task '{}' stream ended before completion", info.task_id),
        }
    }

    /// Start `nai-manager` detached if `api_sock` is not yet listening (macOS host only).
    #[cfg(target_os = "macos")]
    pub async fn ensure_manager_running(&self) -> Result<()> {
        if UnixStream::connect(&self.api_sock).await.is_ok() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("create data dir {}", self.data_dir.display()))?;
        let manager_bin = find_internal_bin("nai-manager");
        let log_path = self.data_dir.join("manager.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("open {}", log_path.display()))?;
        let log_err = log_file.try_clone()?;

        let mut cmd = Command::new(&manager_bin);
        cmd.arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--api-sock")
            .arg(&self.api_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd.spawn()
            .with_context(|| format!("auto-start `nai-manager` ({})", manager_bin.display()))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.ping_direct().await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!(
            "auto-started `nai-manager` but {} did not become ready within 5s (check {})",
            self.api_sock.display(),
            log_path.display()
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[allow(dead_code)]
    pub async fn ensure_manager_running(&self) -> Result<()> {
        bail!(
            "local `nai-manager` host is only supported on Apple Silicon macOS; pass `--endpoint http://<gateway>:8080` or set `NAI_ENDPOINT`"
        )
    }
}

async fn send_hyper_request<B>(
    stream: ClientStream,
    req: Request<B>,
) -> Result<http::Response<Incoming>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(512 * 1024)
        .handshake(io)
        .await
        .context("HTTP/1.1 handshake")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .context("send HTTP/1.1 request")
}

async fn send_http_request(
    stream: ClientStream,
    host_header: &str,
    auth_header: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path_and_query: &str,
    body: Option<(&str, &[u8])>,
) -> Result<HttpResponse> {
    let method: Method = method
        .parse()
        .with_context(|| format!("invalid HTTP method '{method}'"))?;
    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(HOST, host_header)
        .header(CONNECTION, "close");
    if let Some(auth) = auth_header {
        builder = builder.header(AUTHORIZATION, auth);
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let body_bytes = match body {
        Some((ct, bytes)) => {
            builder = builder.header(CONTENT_TYPE, ct);
            Bytes::copy_from_slice(bytes)
        }
        None => Bytes::new(),
    };
    let req = builder.body(Full::new(body_bytes))?;
    let resp = send_hyper_request(stream, req).await?;
    let status = resp.status().as_u16();
    let headers = headers_to_map(resp.headers());
    let body = resp
        .into_body()
        .collect()
        .await
        .context("collect HTTP response body")?
        .to_bytes()
        .to_vec();
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn headers_to_map(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in headers {
        map.insert(
            k.as_str().to_ascii_lowercase(),
            String::from_utf8_lossy(v.as_bytes()).trim().to_string(),
        );
    }
    map
}

fn decode_json_response(resp: HttpResponse) -> Result<Value> {
    if !(200..300).contains(&resp.status) {
        return Err(format_http_error(resp.status, &resp.body));
    }
    if resp.body.is_empty() {
        return Ok(serde_json::json!({ "ok": true }));
    }
    serde_json::from_slice(&resp.body).with_context(|| {
        format!(
            "invalid JSON response from daemon (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        )
    })
}

fn format_http_error(status: u16, body: &[u8]) -> anyhow::Error {
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(body) {
        return anyhow!("{}", api_err.message);
    }
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        if let Some(msg) = val.get("message").and_then(|v| v.as_str()) {
            return anyhow!("{msg}");
        }
        if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
            return anyhow!("{err}");
        }
    }
    let text = String::from_utf8_lossy(body).trim().to_string();
    if text.is_empty() {
        anyhow!("daemon returned HTTP {status}")
    } else {
        anyhow!("daemon returned HTTP {status}: {text}")
    }
}

/// Percent-encode a single URL path segment or query value (RFC 3986 unreserved chars pass through).
pub fn percent_encode(input: &str) -> String {
    utf8_percent_encode(input, RFC3986_SEGMENT).to_string()
}

/// Resolve a per-VM control socket only for native macOS local Metal rendering (`naiv view`
/// and foreground `naiv gui record`). All control RPCs route through `~/.nai/nai.sock`.
#[cfg(target_os = "macos")]
pub fn resolve_ctrl_sock(data_dir: &Path, vm_id: &str, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if vm_id.ends_with(".sock") || vm_id.contains('/') {
        return PathBuf::from(vm_id);
    }
    if let Ok(env_sock) = std::env::var("NAI_CTRL_SOCK") {
        if !env_sock.is_empty() {
            return PathBuf::from(env_sock);
        }
    }
    let default = data_dir
        .join("run")
        .join(vm_id)
        .join(format!("vm-{vm_id}.ctrl.sock"));
    if default.exists() {
        return default;
    }
    let tmp = PathBuf::from(format!("/tmp/nai-{vm_id}.ctrl.sock"));
    if tmp.exists() {
        return tmp;
    }
    default
}

/// Resolve the current executable to its real path.
///
/// Homebrew and Nix expose `naiv` through a symlink in their profile bin
/// directory. `current_exe()` keeps that symlink path, which would make the
/// peer `../libexec/nai` lookup miss the real installation prefix.
pub fn current_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(std::fs::canonicalize(&exe).unwrap_or(exe))
}

/// Locate an internal runtime binary (`nai-manager`, `nai-vmm`):
/// sibling of `naiv` -> `../libexec/nai/<name>` -> `$PATH`.
#[allow(dead_code)]
pub fn find_internal_bin(name: &str) -> PathBuf {
    if let Some(exe) = current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
            if let Some(prefix) = dir.parent() {
                let libexec = prefix.join("libexec").join("nai").join(name);
                if libexec.is_file() {
                    return libexec;
                }
            }
        }
    }
    PathBuf::from(name)
}

pub fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join(".nai")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_preserves_unreserved_and_escapes_oci_refs() {
        assert_eq!(
            percent_encode("registry.example.com/nai/macos:26.5-gui"),
            "registry.example.com%2Fnai%2Fmacos%3A26.5-gui"
        );
        assert_eq!(percent_encode("vm_1-a.b~"), "vm_1-a.b~");
        assert_eq!(percent_encode("/tmp/a b?x=1"), "%2Ftmp%2Fa%20b%3Fx%3D1");
    }

    #[test]
    fn format_http_error_extracts_api_error_message() {
        let body = serde_json::to_vec(&ApiError {
            code: "not_found".to_string(),
            message: "unknown vm 'ghost'".to_string(),
        })
        .unwrap();
        let err = format_http_error(404, &body);
        assert_eq!(err.to_string(), "unknown vm 'ghost'");
    }

    #[test]
    fn format_http_error_extracts_gateway_error_field() {
        let body = br#"{"error":"no schedulable Mac node found"}"#;
        let err = format_http_error(503, body);
        assert_eq!(err.to_string(), "no schedulable Mac node found");
    }

    #[test]
    fn remote_endpoint_parses_host_port_and_base_path() {
        let ep = RemoteEndpoint::parse("http://127.0.0.1:8080/", Some("tok-1".into())).unwrap();
        assert_eq!(ep.connect_addr(), "127.0.0.1:8080");
        assert_eq!(ep.host_header, "127.0.0.1:8080");
        assert_eq!(ep.resolve_uri("/v1/nodes"), "/v1/nodes");
        assert_eq!(ep.token.as_deref(), Some("tok-1"));

        let ep2 = RemoteEndpoint::parse("http://gw.example.com/cluster", None).unwrap();
        assert_eq!(ep2.port, 80);
        assert_eq!(ep2.host_header, "gw.example.com");
        assert_eq!(ep2.resolve_uri("/v1/vms"), "/cluster/v1/vms");

        let ep3 = RemoteEndpoint::parse("http://[::1]:9090", None).unwrap();
        assert_eq!(ep3.connect_addr(), "[::1]:9090");
        assert!(!ep3.tls);

        let ep4 =
            RemoteEndpoint::parse("https://gw.example.com/api/", Some("tok-tls".into())).unwrap();
        assert!(ep4.tls);
        assert_eq!(ep4.port, 443);
        assert_eq!(ep4.connect_addr(), "gw.example.com:443");
        assert_eq!(ep4.host_header, "gw.example.com");
        assert_eq!(ep4.resolve_uri("/v1/vms"), "/api/v1/vms");

        let ep5 = RemoteEndpoint::parse("https://10.0.0.1:8443", None).unwrap();
        assert!(ep5.tls);
        assert_eq!(ep5.port, 8443);
        assert_eq!(ep5.host_header, "10.0.0.1:8443");

        let ep6 = RemoteEndpoint::parse("https://[::1]", None).unwrap();
        assert!(ep6.tls);
        assert_eq!(ep6.port, 443);
        assert_eq!(ep6.host_header, "[::1]");

        assert!(RemoteEndpoint::parse("ftp://gw.example.com", None).is_err());
    }
}
