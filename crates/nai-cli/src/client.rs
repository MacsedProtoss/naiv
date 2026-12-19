//! Unified HTTP/1.1 + SSE + WebSocket + streaming tar client for `~/.nai/nai.sock`.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use bytes::Bytes;
use nai_protocol::api::{ApiError, TaskInfo, TaskStatus};
use nai_protocol::ws::{compute_ws_accept_key, WsConn};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;

/// Unified control-plane client speaking OpenAPI v1 (HTTP/1.1, SSE, RFC 6455 WebSocket,
/// and streaming chunked tar) over `~/.nai/nai.sock`.
#[derive(Clone, Debug)]
pub struct NaiClient {
    data_dir: PathBuf,
    api_sock: PathBuf,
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

enum BodyFraming {
    ContentLength(usize),
    Chunked { remaining: usize, done: bool },
    UntilEof,
}

/// Streaming HTTP/1.1 response body reader over a Unix socket (zero full-body buffering).
pub struct HttpBodyReader {
    io: BufReader<UnixStream>,
    framing: BodyFraming,
}

impl HttpBodyReader {
    fn from_head(io: BufReader<UnixStream>, headers: &HashMap<String, String>) -> Self {
        let chunked = headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        let framing = if chunked {
            BodyFraming::Chunked {
                remaining: 0,
                done: false,
            }
        } else if let Some(len) = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
        {
            BodyFraming::ContentLength(len)
        } else {
            BodyFraming::UntilEof
        };
        Self { io, framing }
    }

    /// Read the next chunk of decoded body bytes, returning `Ok(None)` at EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>> {
        match &mut self.framing {
            BodyFraming::ContentLength(rem) => {
                if *rem == 0 {
                    return Ok(None);
                }
                let to_read = (*rem).min(64 * 1024);
                let mut buf = vec![0u8; to_read];
                let n = self.io.read(&mut buf).await?;
                if n == 0 {
                    bail!("unexpected EOF while reading HTTP response body");
                }
                buf.truncate(n);
                *rem -= n;
                Ok(Some(Bytes::from(buf)))
            }
            BodyFraming::Chunked { remaining, done } => {
                if *done {
                    return Ok(None);
                }
                loop {
                    if *remaining == 0 {
                        let mut line = String::new();
                        let n = self.io.read_line(&mut line).await?;
                        if n == 0 {
                            *done = true;
                            return Ok(None);
                        }
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let size_hex = trimmed.split(';').next().unwrap_or(trimmed).trim();
                        let size = usize::from_str_radix(size_hex, 16)
                            .with_context(|| format!("invalid HTTP chunk size '{trimmed}'"))?;
                        if size == 0 {
                            // Consume optional trailer lines until CRLF.
                            loop {
                                let mut tr = String::new();
                                if self.io.read_line(&mut tr).await? == 0 || tr.trim().is_empty() {
                                    break;
                                }
                            }
                            *done = true;
                            return Ok(None);
                        }
                        *remaining = size;
                    }
                    let to_read = (*remaining).min(64 * 1024);
                    let mut buf = vec![0u8; to_read];
                    let n = self.io.read(&mut buf).await?;
                    if n == 0 {
                        bail!("unexpected EOF inside HTTP chunked response");
                    }
                    buf.truncate(n);
                    *remaining -= n;
                    if *remaining == 0 {
                        let mut crlf = [0u8; 2];
                        self.io.read_exact(&mut crlf).await?;
                    }
                    return Ok(Some(Bytes::from(buf)));
                }
            }
            BodyFraming::UntilEof => {
                let mut buf = vec![0u8; 64 * 1024];
                let n = self.io.read(&mut buf).await?;
                if n == 0 {
                    return Ok(None);
                }
                buf.truncate(n);
                Ok(Some(Bytes::from(buf)))
            }
        }
    }

    /// Read the entire response body into memory.
    pub async fn read_all(mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Stream the entire body directly into `dst` without full-body buffering.
    pub async fn copy_to<W: AsyncWrite + Unpin>(mut self, dst: &mut W) -> Result<u64> {
        let mut total = 0u64;
        while let Some(chunk) = self.next_chunk().await? {
            dst.write_all(&chunk).await?;
            total += chunk.len() as u64;
        }
        dst.flush().await?;
        Ok(total)
    }
}

/// Server-Sent Events (SSE) stream reader over an HTTP/1.1 Unix socket response.
pub struct SseReader {
    body: HttpBodyReader,
    buf: Vec<u8>,
    eof: bool,
}

impl SseReader {
    fn new(body: HttpBodyReader) -> Self {
        Self {
            body,
            buf: Vec::new(),
            eof: false,
        }
    }

    /// Read the next SSE event, skipping `: keepalive` comment frames.
    pub async fn next_event(&mut self) -> Result<Option<SseEvent>> {
        let mut id: Option<String> = None;
        let mut event_name: Option<String> = None;
        let mut data_lines: Vec<String> = Vec::new();

        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
                if line_bytes.ends_with(b"\n") {
                    line_bytes.pop();
                }
                if line_bytes.ends_with(b"\r") {
                    line_bytes.pop();
                }
                let line = String::from_utf8_lossy(&line_bytes).into_owned();
                if line.is_empty() {
                    if !data_lines.is_empty() || event_name.is_some() {
                        return Ok(Some(SseEvent {
                            id: id.take(),
                            event: event_name.take().unwrap_or_else(|| "message".to_string()),
                            data: data_lines.join("\n"),
                        }));
                    }
                    continue;
                }
                if line.starts_with(':') {
                    continue;
                }
                let (field, val) = match line.split_once(':') {
                    Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
                    None => (line.as_str(), ""),
                };
                match field {
                    "id" => id = Some(val.to_string()),
                    "event" => event_name = Some(val.to_string()),
                    "data" => data_lines.push(val.to_string()),
                    _ => {}
                }
                continue;
            }

            if self.eof {
                if !data_lines.is_empty() || event_name.is_some() {
                    return Ok(Some(SseEvent {
                        id: id.take(),
                        event: event_name.take().unwrap_or_else(|| "message".to_string()),
                        data: data_lines.join("\n"),
                    }));
                }
                return Ok(None);
            }

            match self.body.next_chunk().await? {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => self.eof = true,
            }
        }
    }
}

impl NaiClient {
    pub fn new(data_dir: PathBuf) -> Self {
        let api_sock = std::env::var_os("NAI_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("nai.sock"));
        Self { data_dir, api_sock }
    }

    pub fn with_socket(data_dir: PathBuf, api_sock: PathBuf) -> Self {
        Self { data_dir, api_sock }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn api_sock(&self) -> &Path {
        &self.api_sock
    }

    /// Connect to `nai.sock`, auto-starting `nai-manager` unless `NAI_NO_AUTOSTART=1`.
    async fn connect(&self) -> Result<UnixStream> {
        let autostart_disabled = std::env::var("NAI_NO_AUTOSTART").as_deref() == Ok("1");
        if !autostart_disabled && UnixStream::connect(&self.api_sock).await.is_err() {
            self.ensure_manager_running().await?;
        }
        UnixStream::connect(&self.api_sock).await.with_context(|| {
            format!(
                "connect to {} (is `nai-manager` running?)",
                self.api_sock.display()
            )
        })
    }

    /// Probe `GET /v1/system/info` directly without auto-starting `nai-manager`.
    pub async fn ping_direct(&self) -> Result<Value> {
        let stream = UnixStream::connect(&self.api_sock).await.with_context(|| {
            format!(
                "connect to {} (is `nai-manager` running?)",
                self.api_sock.display()
            )
        })?;
        let resp = send_http_request(stream, "GET", "/v1/system/info", None).await?;
        decode_json_response(resp)
    }

    /// Send a buffered HTTP/1.1 request over `nai.sock`.
    pub async fn request_raw(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<(&str, &[u8])>,
    ) -> Result<HttpResponse> {
        let stream = self.connect().await?;
        send_http_request(stream, method, path_and_query, body).await
    }

    pub async fn request_json(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let encoded = match body {
            Some(v) => Some(serde_json::to_vec(v)?),
            None => None,
        };
        let body_arg = encoded
            .as_deref()
            .map(|b| ("application/json", b));
        let resp = self.request_raw(method, path_and_query, body_arg).await?;
        decode_json_response(resp)
    }

    pub async fn request_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        let val = self.request_json(method, path_and_query, body).await?;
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

    pub async fn post_typed<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T> {
        self.request_typed("POST", path, Some(body)).await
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
        let mut stream = self.connect().await?;
        let req_head = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req_head.as_bytes()).await?;
        stream.flush().await?;

        let mut io = BufReader::new(stream);
        let (status, headers) = read_http_response_head(&mut io).await?;
        let reader = HttpBodyReader::from_head(io, &headers);
        if !(200..300).contains(&status) {
            let body = reader.read_all().await.unwrap_or_default();
            return Err(format_http_error(status, &body));
        }
        Ok((headers, reader))
    }

    /// Stream an arbitrary `AsyncRead` body via HTTP/1.1 `Transfer-Encoding: chunked` `PUT`.
    pub async fn upload_stream<R: AsyncRead + Unpin>(
        &self,
        path_and_query: &str,
        content_type: &str,
        mut reader: R,
    ) -> Result<Value> {
        let mut stream = self.connect().await?;
        let req_head = format!(
            "PUT {path_and_query} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req_head.as_bytes()).await?;

        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let chunk_hdr = format!("{:x}\r\n", n);
            stream.write_all(chunk_hdr.as_bytes()).await?;
            stream.write_all(&buf[..n]).await?;
            stream.write_all(b"\r\n").await?;
        }
        stream.write_all(b"0\r\n\r\n").await?;
        stream.flush().await?;

        let mut io = BufReader::new(stream);
        let (status, headers) = read_http_response_head(&mut io).await?;
        let body = HttpBodyReader::from_head(io, &headers).read_all().await?;
        decode_json_response(HttpResponse {
            status,
            headers,
            body,
        })
    }

    /// Open a Server-Sent Events stream (`GET <path>` with `Accept: text/event-stream`).
    pub async fn open_sse(&self, path_and_query: &str) -> Result<SseReader> {
        let mut stream = self.connect().await?;
        let req_head = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req_head.as_bytes()).await?;
        stream.flush().await?;

        let mut io = BufReader::new(stream);
        let (status, headers) = read_http_response_head(&mut io).await?;
        let body = HttpBodyReader::from_head(io, &headers);
        if !(200..300).contains(&status) {
            let raw = body.read_all().await.unwrap_or_default();
            return Err(format_http_error(status, &raw));
        }
        Ok(SseReader::new(body))
    }

    /// Perform an RFC 6455 WebSocket upgrade over `nai.sock`.
    pub async fn open_ws(&self, path_and_query: &str) -> Result<WsConn<BufReader<UnixStream>>> {
        let mut stream = self.connect().await?;
        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let req_head = format!(
            "GET {path_and_query} HTTP/1.1\r\n\
             Host: localhost\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req_head.as_bytes()).await?;
        stream.flush().await?;

        let mut io = BufReader::new(stream);
        let (status, headers) = read_http_response_head(&mut io).await?;
        if status != 101 {
            let body = HttpBodyReader::from_head(io, &headers)
                .read_all()
                .await
                .unwrap_or_default();
            return Err(format_http_error(status, &body));
        }
        let expected_accept = compute_ws_accept_key(&key);
        let actual_accept = headers
            .get("sec-websocket-accept")
            .map(String::as_str)
            .unwrap_or("");
        if actual_accept != expected_accept {
            bail!(
                "invalid Sec-WebSocket-Accept header from daemon (expected '{expected_accept}', got '{actual_accept}')"
            );
        }
        Ok(WsConn::client(io))
    }

    /// Subscribe to `GET /v1/tasks/{task_id}/events` until the task reaches a terminal state.
    pub async fn wait_for_task(&self, task_id: &str, show_progress: bool) -> Result<TaskInfo> {
        let path = format!("/v1/tasks/{}/events", percent_encode(task_id));
        let mut sse = self.open_sse(&path).await?;
        let mut last_info: Option<TaskInfo> = None;

        while let Some(ev) = sse.next_event().await? {
            if ev.event != "task" {
                continue;
            }
            let info: TaskInfo = serde_json::from_str(&ev.data)
                .with_context(|| format!("parse task SSE event: {}", ev.data))?;
            if show_progress {
                if let Some(msg) = &info.message {
                    eprintln!("[{}] {:.0}% {}", info.task_id, info.progress * 100.0, msg);
                }
            }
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

    /// Start `nai-manager` detached if `api_sock` is not yet listening.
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
}

async fn send_http_request(
    mut stream: UnixStream,
    method: &str,
    path_and_query: &str,
    body: Option<(&str, &[u8])>,
) -> Result<HttpResponse> {
    let mut head = format!("{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\n");
    if let Some((ct, bytes)) = body {
        head.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            bytes.len()
        ));
    } else if method == "POST" || method == "PUT" || method == "PATCH" {
        head.push_str("Content-Length: 0\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    if let Some((_, bytes)) = body {
        if !bytes.is_empty() {
            stream.write_all(bytes).await?;
        }
    }
    stream.flush().await?;

    let mut io = BufReader::new(stream);
    let (status, headers) = read_http_response_head(&mut io).await?;
    let body = HttpBodyReader::from_head(io, &headers).read_all().await?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn read_http_response_head<R: AsyncRead + Unpin>(
    io: &mut BufReader<R>,
) -> Result<(u16, HashMap<String, String>)> {
    let mut raw = Vec::with_capacity(512);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = io.read_until(b'\n', &mut line).await?;
        if n == 0 {
            bail!("daemon closed socket before HTTP response headers");
        }
        raw.extend_from_slice(&line);
        if raw.len() > MAX_RESPONSE_HEAD_BYTES {
            bail!("HTTP response header too large");
        }
        if raw.ends_with(b"\r\n\r\n") || raw.ends_with(b"\n\n") {
            break;
        }
    }

    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut hdrs);
    match parsed.parse(&raw)? {
        httparse::Status::Complete(_) => {}
        httparse::Status::Partial => bail!("incomplete HTTP response headers"),
    }
    let status = parsed
        .code
        .ok_or_else(|| anyhow!("missing HTTP response status code"))?;
    let mut map = HashMap::new();
    for h in parsed.headers.iter() {
        map.insert(
            h.name.to_ascii_lowercase(),
            String::from_utf8_lossy(h.value).trim().to_string(),
        );
    }
    Ok((status, map))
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
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Resolve a per-VM control socket only for native macOS local Metal rendering (`nai view`
/// and foreground `nai gui record`). All control RPCs route through `~/.nai/nai.sock`.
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

/// Locate an internal runtime binary (`nai-manager`, `nai-vmm`):
/// sibling of `nai` -> `../libexec/nai/<name>` -> `$PATH`.
pub fn find_internal_bin(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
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
}
