//! Unified HTTP/1.1 + SSE + RFC 6455 WebSocket + streaming tar client for `~/.nai/nai.sock`,
//! backed by `hyper`, `http-body-util`, `eventsource-stream`, `tokio-tungstenite`, and `percent-encoding`.

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use eventsource_stream::{EventStream, Eventsource};
use futures_util::{StreamExt, TryStreamExt};
use http::header::{ACCEPT, CONNECTION, CONTENT_TYPE, HOST};
use http::{HeaderMap, Method, Request};
use http_body_util::{BodyDataStream, BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::TokioIo;
use nai_protocol::api::{ApiError, TaskInfo, TaskStatus};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::WebSocketStream;
use tokio_util::io::ReaderStream;

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) pass through unescaped.
const RFC3986_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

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
        let body_arg = encoded.as_deref().map(|b| ("application/json", b));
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
        let stream = self.connect().await?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .header(HOST, "localhost")
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::new()))?;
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

    /// Stream an arbitrary `AsyncRead` body via HTTP/1.1 chunked `PUT` using `hyper` + `ReaderStream`.
    pub async fn upload_stream<R: AsyncRead + Send + Unpin + 'static>(
        &self,
        path_and_query: &str,
        content_type: &str,
        reader: R,
    ) -> Result<Value> {
        let stream = self.connect().await?;
        let body_stream = ReaderStream::with_capacity(reader, 64 * 1024).map_ok(Frame::data);
        let req = Request::builder()
            .method(Method::PUT)
            .uri(path_and_query)
            .header(HOST, "localhost")
            .header(CONTENT_TYPE, content_type)
            .header(CONNECTION, "close")
            .body(StreamBody::new(body_stream))?;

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
        let req = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .header(HOST, "localhost")
            .header(ACCEPT, "text/event-stream")
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::new()))?;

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

    /// Perform an RFC 6455 WebSocket upgrade over `nai.sock` using `tokio-tungstenite`.
    pub async fn open_ws(&self, path_and_query: &str) -> Result<WebSocketStream<UnixStream>> {
        let stream = self.connect().await?;
        let url = format!("ws://localhost{path_and_query}");
        match tokio_tungstenite::client_async(url, stream).await {
            Ok((ws, _resp)) => Ok(ws),
            Err(tungstenite::Error::Http(resp)) => Err(format_http_error(
                resp.status().as_u16(),
                resp.body().as_deref().unwrap_or(&[]),
            )),
            Err(e) => Err(anyhow!("WebSocket handshake failed for {path_and_query}: {e}")),
        }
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

async fn send_hyper_request<B>(
    stream: UnixStream,
    req: Request<B>,
) -> Result<http::Response<Incoming>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .context("HTTP/1.1 handshake over nai.sock")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .context("send HTTP/1.1 request over nai.sock")
}

async fn send_http_request(
    stream: UnixStream,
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
        .header(HOST, "localhost")
        .header(CONNECTION, "close");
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
