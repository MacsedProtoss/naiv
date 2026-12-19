//! Unified HTTP/1.1 + SSE + RFC 6455 WebSocket + Streaming Tar control-plane API server
//! listening on `<data_dir>/nai.sock` (mode `0600`).

use crate::state::ManagerState;
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::{Method, StatusCode};
use nai_net::dial_guest_tcp;
use nai_protocol::ws::async_io::WsConn;
use nai_protocol::ws::{compute_ws_accept_key, WsMessage};
use nai_protocol::{
    decode_agent_frame_header, encode_agent_frame_header, AgentExecStreamParams, AgentStreamTag,
    ApiError, ImagePullRequest, AGENT_FRAME_HEADER_LEN, NAI_AGENT_GUEST_PORT,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;

struct ParsedHead {
    method: Method,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    content_length: Option<usize>,
    chunked: bool,
    keep_alive: bool,
}

enum ApiReply {
    Fixed {
        status: StatusCode,
        content_type: &'static str,
        body: Vec<u8>,
    },
    Stream {
        status: StatusCode,
        content_type: &'static str,
        extra_headers: Vec<(String, String)>,
        rx: mpsc::Receiver<Bytes>,
    },
}

impl ApiReply {
    fn json<T: Serialize>(status: StatusCode, val: &T) -> Self {
        let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
        Self::Fixed {
            status,
            content_type: "application/json",
            body,
        }
    }

    fn api_err(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &ApiError {
                code: code.to_string(),
                message: message.into(),
            },
        )
    }

    fn from_anyhow(err: anyhow::Error) -> Self {
        let msg = format!("{err:#}");
        let lower = msg.to_ascii_lowercase();
        let (status, code) = if lower.contains("unknown variant")
            || lower.contains("unknown field")
            || lower.contains("missing field")
            || lower.contains("missing ")
            || lower.contains("invalid ")
            || lower.contains("bad json")
            || lower.contains("unsupported ")
            || lower.contains("expected ")
        {
            (StatusCode::BAD_REQUEST, "bad_request")
        } else if lower.contains("unknown ")
            || lower.contains("not found")
            || lower.contains("no such file")
        {
            (StatusCode::NOT_FOUND, "not_found")
        } else if lower.contains("already exists")
            || lower.contains("is running")
            || lower.contains("is not running")
            || lower.contains("is not paused")
            || lower.contains("in use")
            || lower.contains("referenced by")
            || lower.contains("active lease")
            || lower.contains("child snapshot")
        {
            (StatusCode::CONFLICT, "conflict")
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        };
        Self::api_err(status, code, msg)
    }

    fn sse(rx: mpsc::Receiver<Bytes>) -> Self {
        Self::Stream {
            status: StatusCode::OK,
            content_type: "text/event-stream; charset=utf-8",
            extra_headers: vec![
                ("Cache-Control".to_string(), "no-cache".to_string()),
                ("X-Accel-Buffering".to_string(), "no".to_string()),
            ],
            rx,
        }
    }
}

fn format_sse(event: &str, id: Option<u64>, data: &str) -> Bytes {
    let mut s = String::with_capacity(data.len() + 64);
    if let Some(seq) = id {
        s.push_str(&format!("id: {seq}\n"));
    }
    s.push_str(&format!("event: {event}\n"));
    for line in data.split('\n') {
        s.push_str("data: ");
        s.push_str(line);
        s.push('\n');
    }
    s.push('\n');
    Bytes::from(s)
}

/// Bind `<data_dir>/nai.sock` with mode `0600` and return the `UnixListener`.
pub(crate) fn bind_api_socket(sock_path: &Path) -> Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("bind nai.sock at {}", sock_path.display()))?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", sock_path.display()))?;
    Ok(listener)
}

/// Serve HTTP/1.1 + SSE + WebSocket connections over an already-bound `UnixListener`
/// until `state.shutdown` fires.
pub(crate) async fn serve_http_listener(listener: UnixListener, state: Arc<ManagerState>) {
    loop {
        tokio::select! {
            _ = state.shutdown.notified() => break,
            accept_res = listener.accept() => {
                let Ok((stream, _)) = accept_res else {
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Err(e) = serve_http_connection(stream, st).await {
                        tracing::debug!(error = %e, "nai.sock HTTP connection closed");
                    }
                });
            }
        }
    }
}

pub(crate) async fn serve_http_connection(stream: UnixStream, state: Arc<ManagerState>) -> Result<()> {
    let mut io = BufReader::new(stream);
    loop {
        let Some(head) = read_http_head(&mut io).await? else {
            return Ok(());
        };

        let segments: Vec<String> = head
            .path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(percent_decode)
            .collect();
        let segs: Vec<&str> = segments.iter().map(|s| s.as_str()).collect();

        // Special-case 1: WebSocket Upgrades take full ownership of the upgraded socket.
        if head.method == Method::GET {
            match segs.as_slice() {
                ["v1", "vms", id, "exec"] => {
                    return handle_ws_exec_upgrade(state, (*id).to_string(), &head, io).await;
                }
                ["v1", "vms", id, "console"] => {
                    return handle_ws_console_upgrade(state, (*id).to_string(), &head, io).await;
                }
                ["v1", "vms", id, "tunnel"] => {
                    return handle_ws_tunnel_upgrade(state, (*id).to_string(), &head, io).await;
                }
                _ => {}
            }
        }

        // Special-case 2: Streaming tar upload `PUT /v1/vms/{id}/cp` streams straight to nai-agent!
        if head.method == Method::PUT {
            if let ["v1", "vms", id, "cp"] = segs.as_slice() {
                let reply = handle_cp_upload_streaming(Arc::clone(&state), id, &head, &mut io).await;
                write_reply(&mut io, reply, head.keep_alive).await?;
                if !head.keep_alive {
                    return Ok(());
                }
                continue;
            }
        }

        // Normal buffered JSON/empty body request
        let body_bytes = read_request_body_buffered(&mut io, &head).await?;
        let reply = route_buffered_request(Arc::clone(&state), &head, &segs, &body_bytes).await;
        let is_stream = matches!(reply, ApiReply::Stream { .. });
        write_reply(&mut io, reply, head.keep_alive && !is_stream).await?;
        if is_stream || !head.keep_alive {
            return Ok(());
        }
    }
}

async fn read_http_head<R: AsyncRead + Unpin>(io: &mut BufReader<R>) -> Result<Option<ParsedHead>> {
    let mut raw = Vec::with_capacity(1024);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = io.read_until(b'\n', &mut line).await?;
        if n == 0 {
            if raw.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF while reading HTTP headers");
        }
        raw.extend_from_slice(&line);
        if raw.len() > MAX_HEADER_BYTES {
            bail!("HTTP request headers exceed {} bytes", MAX_HEADER_BYTES);
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }

    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut hdrs);
    match req.parse(&raw) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => bail!("incomplete HTTP request headers"),
        Err(e) => bail!("malformed HTTP request: {e}"),
    }

    let method = Method::from_bytes(req.method.unwrap_or("GET").as_bytes())
        .context("invalid HTTP method")?;
    let target = req.path.unwrap_or("/");
    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q)),
        None => (target.to_string(), None),
    };
    let query = parse_query(query_str);

    let mut headers = HashMap::new();
    for h in req.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        headers.insert(name, val);
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    let chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let version = req.version.unwrap_or(1);
    let conn_hdr = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if version == 0 {
        conn_hdr.contains("keep-alive")
    } else {
        !conn_hdr.contains("close")
    };

    Ok(Some(ParsedHead {
        method,
        path,
        query,
        headers,
        content_length,
        chunked,
        keep_alive,
    }))
}

async fn read_request_body_buffered<R: AsyncRead + Unpin>(
    io: &mut BufReader<R>,
    head: &ParsedHead,
) -> Result<Vec<u8>> {
    if head.chunked {
        let mut out = Vec::new();
        stream_chunked_body(io, |chunk| {
            if out.len().saturating_add(chunk.len()) > MAX_JSON_BODY_BYTES {
                return Err(anyhow!("request body exceeds limit"));
            }
            out.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        return Ok(out);
    }
    let len = head.content_length.unwrap_or(0);
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_JSON_BODY_BYTES {
        bail!("request body exceeds {} bytes", MAX_JSON_BODY_BYTES);
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn stream_chunked_body<R, F>(io: &mut BufReader<R>, mut on_chunk: F) -> Result<()>
where
    R: AsyncRead + Unpin,
    F: FnMut(&[u8]) -> Result<()>,
{
    let mut size_line = String::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        size_line.clear();
        if io.read_line(&mut size_line).await? == 0 {
            bail!("unexpected EOF in chunked body");
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("");
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid chunk size '{hex_part}'"))?;
        if chunk_size == 0 {
            // Drain trailer lines up to terminating empty CRLF
            loop {
                size_line.clear();
                let n = io.read_line(&mut size_line).await?;
                if n == 0 || size_line == "\r\n" || size_line == "\n" {
                    break;
                }
            }
            return Ok(());
        }
        let mut remaining = chunk_size;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            io.read_exact(&mut buf[..to_read]).await?;
            on_chunk(&buf[..to_read])?;
            remaining -= to_read;
        }
        // Consume trailing CRLF after chunk data
        let mut crlf = [0u8; 2];
        io.read_exact(&mut crlf).await?;
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    w: &mut W,
    reply: ApiReply,
    keep_alive: bool,
) -> Result<()> {
    match reply {
        ApiReply::Fixed {
            status,
            content_type,
            body,
        } => {
            let reason = status.canonical_reason().unwrap_or("OK");
            let conn = if keep_alive { "keep-alive" } else { "close" };
            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
                status.as_u16(),
                reason,
                content_type,
                body.len(),
                conn
            );
            w.write_all(head.as_bytes()).await?;
            if !body.is_empty() {
                w.write_all(&body).await?;
            }
            w.flush().await?;
        }
        ApiReply::Stream {
            status,
            content_type,
            extra_headers,
            mut rx,
        } => {
            let reason = status.canonical_reason().unwrap_or("OK");
            let mut head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
                status.as_u16(),
                reason,
                content_type
            );
            for (k, v) in extra_headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            w.write_all(head.as_bytes()).await?;
            w.flush().await?;

            while let Some(chunk) = rx.recv().await {
                if chunk.is_empty() {
                    continue;
                }
                let size_hdr = format!("{:x}\r\n", chunk.len());
                if w.write_all(size_hdr.as_bytes()).await.is_err() {
                    return Ok(());
                }
                if w.write_all(&chunk).await.is_err() {
                    return Ok(());
                }
                if w.write_all(b"\r\n").await.is_err() {
                    return Ok(());
                }
                if w.flush().await.is_err() {
                    return Ok(());
                }
            }
            let _ = w.write_all(b"0\r\n\r\n").await;
            let _ = w.flush().await;
        }
    }
    Ok(())
}

fn parse_json_slice(bytes: &[u8]) -> Result<Value> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes).map_err(|e| anyhow!("bad json body: {e}"))
}

fn parse_query(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else { return map };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn query_bool(q: &HashMap<String, String>, key: &str, default: bool) -> bool {
    q.get(key)
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(default)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn route_buffered_request(
    state: Arc<ManagerState>,
    head: &ParsedHead,
    segs: &[&str],
    body_bytes: &[u8],
) -> ApiReply {
    let query = &head.query;
    match (head.method.clone(), segs) {
        // =====================================================================
        // System & Daemon
        // =====================================================================
        (Method::GET, ["v1", "system", "info"]) => ApiReply::json(StatusCode::OK, &state.system_info()),
        (Method::GET, ["v1", "system", "doctor"]) => {
            ApiReply::json(StatusCode::OK, &state.system_doctor())
        }
        (Method::GET, ["v1", "system", "df"]) => {
            match state.dispatch_rpc("system_df", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::GET, ["v1", "events"]) => handle_sse_events(state, query),
        (Method::POST, ["v1", "daemon", "shutdown"]) => {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                st.shutdown.notify_waiters();
            });
            ApiReply::json(StatusCode::ACCEPTED, &json!({ "shutting_down": true }))
        }

        // =====================================================================
        // Images & Lazy Cache
        // =====================================================================
        (Method::GET, ["v1", "images"]) => {
            ApiReply::json(StatusCode::OK, &state.list_images_detailed())
        }
        (Method::POST, ["v1", "images", "pull"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match serde_json::from_value::<ImagePullRequest>(body) {
                Ok(pull_req) => {
                    let accepted = state.start_pull_image_task(pull_req);
                    ApiReply::json(StatusCode::ACCEPTED, &accepted)
                }
                Err(e) => ApiReply::api_err(StatusCode::BAD_REQUEST, "bad_request", format!("{e}")),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "images", "tag"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.dispatch_rpc("tag_image", body).await {
                Ok(val) => {
                    if let Ok(rec) = serde_json::from_value::<nai_protocol::ImageRecord>(val.clone()) {
                        ApiReply::json(StatusCode::OK, &state.image_detail(&rec))
                    } else {
                        ApiReply::json(StatusCode::OK, &val)
                    }
                }
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "images", "register"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let params = if body.get("record").is_some() {
                    body
                } else {
                    json!({ "record": body })
                };
                match state.dispatch_rpc("register_image", params).await {
                    Ok(val) => {
                        if let Ok(rec) =
                            serde_json::from_value::<nai_protocol::ImageRecord>(val.clone())
                        {
                            ApiReply::json(StatusCode::CREATED, &state.image_detail(&rec))
                        } else {
                            ApiReply::json(StatusCode::CREATED, &val)
                        }
                    }
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "images", "import-raw"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let Some(image_id) = body.get("image_id").and_then(|v| v.as_str()) else {
                    return ApiReply::api_err(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "missing string parameter `image_id`",
                    );
                };
                let Some(raw_path) = body.get("raw_path").and_then(|v| v.as_str()) else {
                    return ApiReply::api_err(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "missing string parameter `raw_path`",
                    );
                };
                let compression = body
                    .get("compression")
                    .and_then(|v| v.as_str())
                    .unwrap_or("zstd")
                    .to_string();
                let accepted = state.start_import_raw_task(
                    image_id.to_string(),
                    std::path::PathBuf::from(raw_path),
                    compression,
                );
                ApiReply::json(StatusCode::ACCEPTED, &accepted)
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "images", "import-ipsw"]) => ApiReply::api_err(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            "IPSW import runs via `nai image import-ipsw` and registers via POST /v1/images/register",
        ),
        (Method::GET, ["v1", "images", id]) => match state.get_image_detailed(id) {
            Ok(detail) => ApiReply::json(StatusCode::OK, &detail),
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::DELETE, ["v1", "images", id]) => {
            let force = query_bool(query, "force", false);
            match state
                .dispatch_rpc("delete_image", json!({ "image_id": id, "force": force }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "images", id, "materialize"]) => {
            match state.start_materialize_image_task((*id).to_string()) {
                Ok(accepted) => ApiReply::json(StatusCode::ACCEPTED, &accepted),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::GET, ["v1", "images", id, "layers", digest, "bitmap"]) => {
            let buckets = query
                .get("buckets")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(256);
            match state.get_image_layer_bitmap(id, digest, buckets) {
                Ok(bm) => ApiReply::json(StatusCode::OK, &bm),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "storage", "cache", "prune"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let max_bytes = body.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                match state.prune_lazy_cache(max_bytes) {
                    Ok(val) => ApiReply::json(StatusCode::OK, &val),
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },

        // =====================================================================
        // VMs: Lifecycle, Fork, Metrics, Logs, Ports, Mounts
        // =====================================================================
        (Method::GET, ["v1", "vms"]) => match state.dispatch_rpc("list_vms", json!({})).await {
            Ok(val) => ApiReply::json(StatusCode::OK, &val),
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "vms"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let start_after = body.get("start").and_then(|v| v.as_bool()).unwrap_or(false);
                let config_val = body.get("config").cloned().unwrap_or(body);
                match state
                    .dispatch_rpc("create_vm", json!({ "config": config_val }))
                    .await
                {
                    Ok(created) => {
                        if start_after {
                            let vm_id = created
                                .get("vm_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            match state
                                .dispatch_rpc("start_vm", json!({ "vm_id": vm_id }))
                                .await
                            {
                                Ok(started) => ApiReply::json(StatusCode::CREATED, &started),
                                Err(e) => ApiReply::from_anyhow(e),
                            }
                        } else {
                            ApiReply::json(StatusCode::CREATED, &created)
                        }
                    }
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "vms", id]) => {
            match state
                .dispatch_rpc("inspect_vm", json!({ "vm_id": id }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::DELETE, ["v1", "vms", id]) => {
            let force = query_bool(query, "force", false);
            match state
                .dispatch_rpc("delete_vm", json!({ "vm_id": id, "force": force }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "vms", id, "start"]) => {
            match state.dispatch_rpc("start_vm", json!({ "vm_id": id })).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "vms", id, "stop"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let timeout_secs = body
                    .get("timeout_secs")
                    .or_else(|| body.get("timeout"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15);
                let force = body.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                match state
                    .dispatch_rpc(
                        "stop_vm",
                        json!({ "vm_id": id, "timeout_secs": timeout_secs, "force": force }),
                    )
                    .await
                {
                    Ok(val) => ApiReply::json(StatusCode::OK, &val),
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "vms", id, "pause"]) => {
            match state.dispatch_rpc("pause_vm", json!({ "vm_id": id })).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "vms", id, "resume"]) => {
            match state
                .dispatch_rpc("resume_vm", json!({ "vm_id": id }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "vms", id, "fork"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.fork_running_vm(id, body).await {
                Ok(val) => ApiReply::json(StatusCode::CREATED, &val),
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "vms", id, "snapshots"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.create_vm_snapshot(id, body).await {
                Ok(val) => ApiReply::json(StatusCode::CREATED, &val),
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "vms", id, "metrics"]) => {
            if !state.vms.lock().contains_key(*id) {
                return ApiReply::api_err(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("unknown vm '{id}'"),
                );
            }
            let start_ms = query.get("start_ms").and_then(|s| s.parse::<u64>().ok());
            let end_ms = query.get("end_ms").and_then(|s| s.parse::<u64>().ok());
            ApiReply::json(StatusCode::OK, &state.metrics.history(id, start_ms, end_ms))
        }
        (Method::GET, ["v1", "vms", id, "stats"]) => {
            if !state.vms.lock().contains_key(*id) {
                return ApiReply::api_err(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("unknown vm '{id}'"),
                );
            }
            handle_sse_vm_stats(state, (*id).to_string())
        }
        (Method::GET, ["v1", "vms", id, "ports"]) => match state.vm_ports(id) {
            Ok(ports) => ApiReply::json(StatusCode::OK, &ports),
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "vms", id, "mounts"]) => {
            match state
                .dispatch_rpc("list_mounts", json!({ "vm_id": id }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "vms", id, "mounts", "sync"]) => {
            match state
                .dispatch_rpc("sync_mounts", json!({ "vm_id": id }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::GET, ["v1", "vms", id, "logs"]) => handle_vm_logs(state, id, query),

        // =====================================================================
        // VMs: GUI / Display / Recording / HID Input / Virtual Camera (`ctrl.sock` proxy)
        // =====================================================================
        (Method::GET, ["v1", "vms", id, "display"]) => {
            match state.proxy_vmm_rpc(id, "display_info", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::PATCH | Method::PUT, ["v1", "vms", id, "display"]) => {
            match parse_json_slice(body_bytes) {
            Ok(body) => match state.proxy_vmm_rpc(id, "display_resize", body).await {
                Ok(val) => {
                    state.events.emit("display.resized", "vm", *id, val.clone());
                    ApiReply::json(StatusCode::OK, &val)
                }
                Err(e) => ApiReply::from_anyhow(e),
            },
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::GET, ["v1", "vms", id, "display", "events"]) => {
            handle_sse_vm_display_events(state, (*id).to_string())
        }
        (Method::GET, ["v1", "vms", id, "screenshot"]) => match state.screenshot_png(id).await {
            Ok(png) => ApiReply::Fixed {
                status: StatusCode::OK,
                content_type: "image/png",
                body: png,
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "vms", id, "input"]) => match parse_json_slice(body_bytes) {
            Ok(mut body) => {
                let rpc_method = if let Some(m) = body
                    .as_object_mut()
                    .and_then(|o| o.remove("method"))
                    .and_then(|v| v.as_str().map(str::to_string))
                {
                    if let Some(inner) = body.get("params").cloned() {
                        body = inner;
                    }
                    m
                } else if let Some(k) = body
                    .as_object_mut()
                    .and_then(|o| o.remove("kind"))
                    .and_then(|v| v.as_str().map(str::to_string))
                {
                    if k.starts_with("input_") {
                        k
                    } else {
                        format!("input_{k}")
                    }
                } else {
                    "input".to_string()
                };
                match state.proxy_vmm_rpc(id, &rpc_method, body).await {
                    Ok(val) => ApiReply::json(StatusCode::OK, &val),
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "vms", id, "recording"]) => {
            match state.proxy_vmm_rpc(id, "record_status", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "vms", id, "recording"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.proxy_vmm_rpc(id, "record_start", body).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::DELETE, ["v1", "vms", id, "recording"]) => {
            match state.proxy_vmm_rpc(id, "record_stop", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::GET, ["v1", "vms", id, "camera"]) => {
            match state.proxy_vmm_rpc(id, "camera_status", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::PUT, ["v1", "vms", id, "camera"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let rpc_method = if body.get("source").is_some() {
                    "camera_attach"
                } else {
                    "camera_set_label"
                };
                match state.proxy_vmm_rpc(id, rpc_method, body).await {
                    Ok(val) => ApiReply::json(StatusCode::OK, &val),
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::DELETE, ["v1", "vms", id, "camera"]) => {
            match state.proxy_vmm_rpc(id, "camera_detach", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }

        // =====================================================================
        // VMs: `/cp/stat` and streaming tar download `GET /cp`
        // =====================================================================
        (Method::GET, ["v1", "vms", id, "cp", "stat"]) => handle_cp_stat(state, id, query).await,
        (Method::GET, ["v1", "vms", id, "cp"]) => handle_cp_download(state, id, query).await,

        // =====================================================================
        // Snapshots (DAG, Promote, Fork, Prune)
        // =====================================================================
        (Method::GET, ["v1", "snapshots"]) => match state.list_snapshots_detailed() {
            Ok(list) => ApiReply::json(StatusCode::OK, &list),
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "snapshots", "tree"]) => match state.get_snapshot_tree() {
            Ok(tree) => ApiReply::json(StatusCode::OK, &tree),
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::POST, ["v1", "snapshots", "prune"]) => match parse_json_slice(body_bytes) {
            Ok(body) => {
                let dry_run = body.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
                match state
                    .dispatch_rpc("gc_snapshots", json!({ "dry_run": dry_run }))
                    .await
                {
                    Ok(val) => ApiReply::json(StatusCode::OK, &val),
                    Err(e) => ApiReply::from_anyhow(e),
                }
            }
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "snapshots", id]) => {
            match state
                .dispatch_rpc("inspect_snapshot", json!({ "snapshot_id": id }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::DELETE, ["v1", "snapshots", id]) => {
            let force = query_bool(query, "force", false);
            match state
                .dispatch_rpc(
                    "delete_snapshot",
                    json!({ "snapshot_id": id, "force": force }),
                )
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "snapshots", id, "promote"]) => {
            match state.start_promote_snapshot_task((*id).to_string()) {
                Ok(accepted) => ApiReply::json(StatusCode::ACCEPTED, &accepted),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "snapshots", id, "fork"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.fork_from_snapshot(id, body).await {
                Ok(val) => ApiReply::json(StatusCode::CREATED, &val),
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },

        // =====================================================================
        // Volumes & Host Disks
        // =====================================================================
        (Method::GET, ["v1", "volumes"]) => {
            match state.dispatch_rpc("list_volumes", json!({})).await {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "volumes"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.dispatch_rpc("create_volume", body).await {
                Ok(val) => ApiReply::json(StatusCode::CREATED, &val),
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "volumes", id]) => {
            match state
                .dispatch_rpc("inspect_volume", json!({ "name": id }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::DELETE, ["v1", "volumes", id]) => {
            let force = query_bool(query, "force", false);
            match state
                .dispatch_rpc("delete_volume", json!({ "name": id, "force": force }))
                .await
            {
                Ok(val) => ApiReply::json(StatusCode::OK, &val),
                Err(e) => ApiReply::from_anyhow(e),
            }
        }
        (Method::POST, ["v1", "disks"]) => match parse_json_slice(body_bytes) {
            Ok(body) => match state.dispatch_rpc("create_disk", body).await {
                Ok(val) => ApiReply::json(StatusCode::CREATED, &val),
                Err(e) => ApiReply::from_anyhow(e),
            },
            Err(e) => ApiReply::from_anyhow(e),
        },

        // =====================================================================
        // Async Managed Tasks
        // =====================================================================
        (Method::GET, ["v1", "tasks"]) => ApiReply::json(StatusCode::OK, &state.tasks.list_tasks()),
        (Method::GET, ["v1", "tasks", id]) => match state.tasks.get_task(id) {
            Some(info) => ApiReply::json(StatusCode::OK, &info),
            None => ApiReply::api_err(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("unknown task '{id}'"),
            ),
        },
        (Method::DELETE, ["v1", "tasks", id]) => match state.tasks.cancel_task(id) {
            Ok(info) => ApiReply::json(StatusCode::OK, &info),
            Err(e) => ApiReply::from_anyhow(e),
        },
        (Method::GET, ["v1", "tasks", id, "events"]) => handle_sse_task_events(state, id),

        _ => ApiReply::api_err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no route for {} {}", head.method, head.path),
        ),
    }
}

// =============================================================================
// SSE Handlers
// =============================================================================

fn handle_sse_events(state: Arc<ManagerState>, query: &HashMap<String, String>) -> ApiReply {
    let since_seq = query.get("since_seq").and_then(|s| s.parse::<u64>().ok());
    let resource_type = query.get("resource_type").cloned();
    let (backlog, mut rx) = state.events.subscribe(since_seq, resource_type.as_deref());
    let (tx, body_rx) = mpsc::channel::<Bytes>(64);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let mut last_seq = since_seq.unwrap_or(0);
        for env in backlog {
            last_seq = last_seq.max(env.seq);
            let data = serde_json::to_string(&env).unwrap_or_default();
            if tx
                .send(format_sse(&env.event_type, Some(env.seq), &data))
                .await
                .is_err()
            {
                return;
            }
        }
        let mut keepalive = tokio::time::interval(Duration::from_secs(15));
        keepalive.tick().await;
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(env) => {
                            if env.seq <= last_seq {
                                continue;
                            }
                            if let Some(ref rt) = resource_type {
                                if &env.resource_type != rt {
                                    continue;
                                }
                            }
                            last_seq = env.seq;
                            let data = serde_json::to_string(&env).unwrap_or_default();
                            if tx.send(format_sse(&env.event_type, Some(env.seq), &data)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    ApiReply::sse(body_rx)
}

fn handle_sse_task_events(state: Arc<ManagerState>, task_id: &str) -> ApiReply {
    let Some((initial, mut rx)) = state.tasks.subscribe(task_id) else {
        return ApiReply::api_err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown task '{task_id}'"),
        );
    };
    let (tx, body_rx) = mpsc::channel::<Bytes>(32);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let data = serde_json::to_string(&initial).unwrap_or_default();
        if tx.send(format_sse("task", None, &data)).await.is_err() {
            return;
        }
        if initial.status.is_terminal() {
            return;
        }
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(info) => {
                            let terminal = info.status.is_terminal();
                            let data = serde_json::to_string(&info).unwrap_or_default();
                            if tx.send(format_sse("task", None, &data)).await.is_err() {
                                break;
                            }
                            if terminal {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    ApiReply::sse(body_rx)
}

fn handle_sse_vm_stats(state: Arc<ManagerState>, vm_id: String) -> ApiReply {
    let (latest, mut rx) = state.metrics.subscribe(&vm_id);
    let (tx, body_rx) = mpsc::channel::<Bytes>(32);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        if let Some(sample) = latest {
            let data = serde_json::to_string(&sample).unwrap_or_default();
            if tx.send(format_sse("stats", None, &data)).await.is_err() {
                return;
            }
        }
        let mut keepalive = tokio::time::interval(Duration::from_secs(15));
        keepalive.tick().await;
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(sample) => {
                            let data = serde_json::to_string(&sample).unwrap_or_default();
                            if tx.send(format_sse("stats", None, &data)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    ApiReply::sse(body_rx)
}

fn handle_sse_vm_display_events(state: Arc<ManagerState>, vm_id: String) -> ApiReply {
    let (_, mut rx) = state.events.subscribe(None, Some("vm"));
    let (tx, body_rx) = mpsc::channel::<Bytes>(32);
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(Duration::from_secs(15));
        keepalive.tick().await;
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(env) if env.resource_id == vm_id => {
                            let data = serde_json::to_string(&env).unwrap_or_default();
                            if tx.send(format_sse(&env.event_type, Some(env.seq), &data)).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    ApiReply::sse(body_rx)
}

fn handle_vm_logs(
    state: Arc<ManagerState>,
    vm_id: &str,
    query: &HashMap<String, String>,
) -> ApiReply {
    let log_path = match state.vm_serial_log_path(vm_id) {
        Ok(p) => p,
        Err(e) => return ApiReply::from_anyhow(e),
    };
    let tail = query.get("tail").and_then(|s| s.parse::<usize>().ok());
    let follow = query_bool(query, "follow", false);

    if !follow {
        if !log_path.exists() {
            return ApiReply::api_err(
                StatusCode::NOT_FOUND,
                "not_found",
                format!(
                    "serial log for VM '{vm_id}' not found at {}",
                    log_path.display()
                ),
            );
        }
        let text = match std::fs::read_to_string(&log_path) {
            Ok(t) => t,
            Err(e) => return ApiReply::from_anyhow(e.into()),
        };
        let out = if let Some(n) = tail {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(n);
            let mut joined = lines[start..].join("\n");
            if text.ends_with('\n') && !joined.is_empty() {
                joined.push('\n');
            }
            joined
        } else {
            text
        };
        return ApiReply::Fixed {
            status: StatusCode::OK,
            content_type: "text/plain; charset=utf-8",
            body: out.into_bytes(),
        };
    }

    let (tx, body_rx) = mpsc::channel::<Bytes>(64);
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        let mut offset: u64 = 0;
        if let Ok(mut f) = std::fs::File::open(&log_path) {
            let mut content = String::new();
            if f.read_to_string(&mut content).is_ok() {
                offset = content.len() as u64;
                let lines: Vec<&str> = content.lines().collect();
                let start = match tail {
                    Some(n) => lines.len().saturating_sub(n),
                    None => 0,
                };
                for line in &lines[start..] {
                    if tx.send(format_sse("log", None, line)).await.is_err() {
                        return;
                    }
                }
            }
        }
        let mut poll_tick = tokio::time::interval(Duration::from_millis(150));
        loop {
            tokio::select! {
                _ = st.shutdown.notified() => break,
                _ = poll_tick.tick() => {
                    if let Ok(mut f) = std::fs::File::open(&log_path) {
                        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                        if len < offset {
                            offset = 0;
                        }
                        if len > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                            let mut chunk = String::new();
                            if f.read_to_string(&mut chunk).is_ok() && !chunk.is_empty() {
                                offset += chunk.len() as u64;
                                for line in chunk.lines() {
                                    if tx.send(format_sse("log", None, line)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    ApiReply::sse(body_rx)
}

// =============================================================================
// WebSocket Upgrade Handlers (`/v1/vms/{id}/exec` and `/v1/vms/{id}/console`)
// =============================================================================

fn extract_ws_key(head: &ParsedHead) -> Result<String, ApiReply> {
    let is_upgrade = head
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(key) = head.headers.get("sec-websocket-key").cloned() else {
        return Err(ApiReply::api_err(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing Sec-WebSocket-Key header (WebSocket upgrade required)",
        ));
    };
    if !is_upgrade {
        return Err(ApiReply::api_err(
            StatusCode::UPGRADE_REQUIRED,
            "upgrade_required",
            "Upgrade: websocket header required",
        ));
    }
    Ok(key)
}

async fn write_ws_101<W: AsyncWrite + Unpin>(w: &mut W, client_key: &str) -> Result<()> {
    let accept = compute_ws_accept_key(client_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    w.write_all(resp.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn handle_ws_exec_upgrade(
    state: Arc<ManagerState>,
    vm_id: String,
    head: &ParsedHead,
    mut io: BufReader<UnixStream>,
) -> Result<()> {
    let dial_sock = match state.running_vm_dial_sock(&vm_id) {
        Ok(p) => p,
        Err(e) => {
            write_reply(&mut io, ApiReply::from_anyhow(e), false).await?;
            return Ok(());
        }
    };
    let key = match extract_ws_key(head) {
        Ok(k) => k,
        Err(reply) => {
            write_reply(&mut io, reply, false).await?;
            return Ok(());
        }
    };
    write_ws_101(&mut io, &key).await?;
    let mut ws = WsConn::server(io);
    if let Err(e) = bridge_ws_exec(&mut ws, &dial_sock).await {
        tracing::debug!(vm_id = %vm_id, error = %e, "ws /exec ended with error");
        let mut err_frame = vec![AgentStreamTag::Error as u8];
        err_frame.extend_from_slice(format!("{e:#}").as_bytes());
        let _ = ws.write_binary(&err_frame).await;
        let _ = ws.write_close(1011, "exec error").await;
    }
    Ok(())
}

async fn dial_agent_with_retry(dial_sock: &Path) -> Result<UnixStream> {
    let mut last_err = None;
    for attempt in 0..10 {
        match dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                last_err = Some(e);
                if attempt < 9 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to dial nai-agent")))
}

async fn bridge_ws_exec<S>(ws: &mut WsConn<S>, dial_sock: &Path) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let params: AgentExecStreamParams = loop {
        match ws.read_message().await? {
            Some(WsMessage::Text(text)) => {
                break serde_json::from_str(&text)
                    .context("invalid initial AgentExecStreamParams JSON frame")?;
            }
            Some(WsMessage::Ping(p)) => {
                ws.write_message(&WsMessage::Pong(p)).await?;
            }
            Some(WsMessage::Close(_)) | None => return Ok(()),
            Some(other) => bail!("expected initial JSON text frame for /exec, got {other:?}"),
        }
    };

    let agent_stream = dial_agent_with_retry(dial_sock)
        .await
        .with_context(|| format!("connect nai-agent via {}", dial_sock.display()))?;
    let (agent_r, mut agent_w) = agent_stream.into_split();
    let mut req_line = serde_json::to_vec(&json!({
        "op": "exec_stream",
        "cmd": params.cmd,
        "args": params.args,
        "env": params.env,
        "workdir": params.workdir,
        "user": params.user,
        "stdin": params.stdin,
        "tty": params.tty,
        "cols": params.cols,
        "rows": params.rows,
        "detach": params.detach,
    }))?;
    req_line.push(b'\n');
    agent_w.write_all(&req_line).await?;
    agent_w.flush().await?;

    let mut agent_br = BufReader::new(agent_r);
    let mut resp_line = String::new();
    if agent_br.read_line(&mut resp_line).await? == 0 {
        bail!("nai-agent closed connection before exec_stream ack");
    }
    let ack: Value = serde_json::from_str(resp_line.trim())
        .with_context(|| format!("invalid nai-agent ack: {}", resp_line.trim()))?;
    if !ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = ack
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown nai-agent exec_stream error");
        bail!("{msg}");
    }

    if params.detach {
        ws.write_text(&serde_json::to_string(&ack)?).await?;
        let _ = ws.write_close(1000, "detached").await;
        return Ok(());
    }

    let (agent_tx, mut agent_rx) = mpsc::channel::<Result<Vec<u8>>>(64);
    let reader_task = tokio::spawn(async move {
        let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
        loop {
            match agent_br.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    let _ = agent_tx.send(Err(e.into())).await;
                    break;
                }
            }
            let Some((tag, len)) = decode_agent_frame_header(hdr) else {
                let _ = agent_tx.send(Err(anyhow!("invalid agent stream frame tag"))).await;
                break;
            };
            let mut frame = vec![0u8; 1 + len];
            frame[0] = tag as u8;
            if len > 0 {
                if let Err(e) = agent_br.read_exact(&mut frame[1..]).await {
                    let _ = agent_tx.send(Err(e.into())).await;
                    break;
                }
            }
            let is_terminal = matches!(tag, AgentStreamTag::Exit | AgentStreamTag::Error);
            if agent_tx.send(Ok(frame)).await.is_err() || is_terminal {
                break;
            }
        }
    });

    let mut client_closed = false;
    loop {
        tokio::select! {
            biased;
            agent_msg = agent_rx.recv() => {
                match agent_msg {
                    Some(Ok(frame)) => {
                        let is_terminal = matches!(
                            frame.first().copied().and_then(AgentStreamTag::from_u8),
                            Some(AgentStreamTag::Exit | AgentStreamTag::Error)
                        );
                        ws.write_binary(&frame).await?;
                        if is_terminal {
                            let _ = ws.write_close(1000, "exec finished").await;
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        reader_task.abort();
                        return Err(e);
                    }
                    None => {
                        let _ = ws.write_close(1000, "eof").await;
                        break;
                    }
                }
            }
            ws_msg = ws.read_message(), if !client_closed => {
                match ws_msg {
                    Ok(Some(WsMessage::Binary(buf))) if !buf.is_empty() => {
                        let Some(tag) = AgentStreamTag::from_u8(buf[0]) else {
                            continue;
                        };
                        let payload = &buf[1..];
                        let hdr = encode_agent_frame_header(tag, payload.len());
                        if agent_w.write_all(&hdr).await.is_err() {
                            break;
                        }
                        if !payload.is_empty() && agent_w.write_all(payload).await.is_err() {
                            break;
                        }
                        let _ = agent_w.flush().await;
                    }
                    Ok(Some(WsMessage::Ping(p))) => {
                        let _ = ws.write_message(&WsMessage::Pong(p)).await;
                    }
                    Ok(Some(WsMessage::Close(_))) | Ok(None) | Err(_) => {
                        client_closed = true;
                        let hdr = encode_agent_frame_header(AgentStreamTag::StdinEof, 0);
                        let _ = agent_w.write_all(&hdr).await;
                        let _ = agent_w.flush().await;
                    }
                    Ok(Some(_)) => {}
                }
            }
        }
    }

    reader_task.abort();
    Ok(())
}

async fn handle_ws_console_upgrade(
    state: Arc<ManagerState>,
    vm_id: String,
    head: &ParsedHead,
    mut io: BufReader<UnixStream>,
) -> Result<()> {
    let log_path = match state.vm_serial_log_path(&vm_id) {
        Ok(p) => p,
        Err(e) => {
            write_reply(&mut io, ApiReply::from_anyhow(e), false).await?;
            return Ok(());
        }
    };
    let key = match extract_ws_key(head) {
        Ok(k) => k,
        Err(reply) => {
            write_reply(&mut io, reply, false).await?;
            return Ok(());
        }
    };
    let tail_bytes = head
        .query
        .get("tail_bytes")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(64 * 1024);

    write_ws_101(&mut io, &key).await?;
    let mut ws = WsConn::server(io);

    let mut offset = 0u64;
    if let Ok(mut f) = std::fs::File::open(&log_path) {
        if let Ok(len) = f.metadata().map(|m| m.len()) {
            let start = len.saturating_sub(tail_bytes);
            if f.seek(SeekFrom::Start(start)).is_ok() {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    offset = start + buf.len() as u64;
                    if !buf.is_empty() && ws.write_binary(&buf).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }

    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
        tokio::select! {
            _ = state.shutdown.notified() => break,
            _ = tick.tick() => {
                if let Ok(mut f) = std::fs::File::open(&log_path) {
                    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    if len < offset {
                        offset = 0;
                    }
                    if len > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                        let mut buf = Vec::new();
                        if f.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                            offset += buf.len() as u64;
                            if ws.write_binary(&buf).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            msg = ws.read_message() => {
                match msg {
                    Ok(Some(WsMessage::Ping(p))) => {
                        if ws.write_message(&WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(WsMessage::Close(_))) | Ok(None) | Err(_) => break,
                    Ok(Some(_)) => {}
                }
            }
        }
    }
    Ok(())
}

// =============================================================================
// Streaming `/v1/vms/{id}/cp` & `/cp/stat`
// =============================================================================

async fn handle_cp_stat(
    state: Arc<ManagerState>,
    vm_id: &str,
    query: &HashMap<String, String>,
) -> ApiReply {
    let dial_sock = match state.running_vm_dial_sock(vm_id) {
        Ok(p) => p,
        Err(e) => return ApiReply::from_anyhow(e),
    };
    let Some(path) = query.get("path") else {
        return ApiReply::api_err(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing query parameter `path`",
        );
    };
    let follow_link = query_bool(query, "follow_link", false);
    match agent_stat_path(&dial_sock, path, follow_link).await {
        Ok(val) => ApiReply::json(StatusCode::OK, &val),
        Err(e) => ApiReply::from_anyhow(e),
    }
}

async fn agent_stat_path(dial_sock: &Path, path: &str, follow_link: bool) -> Result<Value> {
    let stream = dial_agent_with_retry(dial_sock).await?;
    let (r, mut w) = stream.into_split();
    let mut req = serde_json::to_vec(&json!({
        "op": "stat_path",
        "path": path,
        "follow_link": follow_link,
    }))?;
    req.push(b'\n');
    w.write_all(&req).await?;
    w.flush().await?;
    let mut br = BufReader::new(r);
    let mut line = String::new();
    if br.read_line(&mut line).await? == 0 {
        bail!("nai-agent closed connection during stat_path");
    }
    let val: Value = serde_json::from_str(line.trim())?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        bail!(
            "{}",
            val.get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("stat_path failed")
        );
    }
    Ok(val.get("stat").cloned().unwrap_or(val))
}

async fn handle_cp_download(
    state: Arc<ManagerState>,
    vm_id: &str,
    query: &HashMap<String, String>,
) -> ApiReply {
    let dial_sock = match state.running_vm_dial_sock(vm_id) {
        Ok(p) => p,
        Err(e) => return ApiReply::from_anyhow(e),
    };
    let Some(path) = query.get("path").cloned() else {
        return ApiReply::api_err(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing query parameter `path`",
        );
    };
    let archive = query_bool(query, "archive", false);
    let follow_link = query_bool(query, "follow_link", false);
    let user = query.get("user").cloned();

    let stream = match dial_agent_with_retry(&dial_sock).await {
        Ok(s) => s,
        Err(e) => return ApiReply::from_anyhow(e),
    };
    let (r, mut w) = stream.into_split();
    let mut req = match serde_json::to_vec(&json!({
        "op": "cp_download",
        "path": path,
        "archive": archive,
        "follow_link": follow_link,
        "user": user,
    })) {
        Ok(v) => v,
        Err(e) => return ApiReply::from_anyhow(e.into()),
    };
    req.push(b'\n');
    if let Err(e) = w.write_all(&req).await {
        return ApiReply::from_anyhow(e.into());
    }
    let _ = w.flush().await;

    let mut br = BufReader::new(r);
    let mut ack_line = String::new();
    match br.read_line(&mut ack_line).await {
        Ok(0) => {
            return ApiReply::api_err(
                StatusCode::BAD_GATEWAY,
                "agent_eof",
                "nai-agent closed connection before cp_download ack",
            );
        }
        Err(e) => return ApiReply::from_anyhow(e.into()),
        Ok(_) => {}
    }
    let ack: Value = match serde_json::from_str(ack_line.trim()) {
        Ok(v) => v,
        Err(e) => return ApiReply::from_anyhow(e.into()),
    };
    if !ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = ack
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_download failed");
        return ApiReply::from_anyhow(anyhow!("{msg}"));
    }

    let (tx, body_rx) = mpsc::channel::<Bytes>(32);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match br.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut extra_headers = Vec::new();
    if let Some(stat) = ack.get("stat") {
        if let Ok(stat_json) = serde_json::to_string(stat) {
            extra_headers.push(("X-Nai-Path-Stat".to_string(), stat_json));
        }
    }

    ApiReply::Stream {
        status: StatusCode::OK,
        content_type: "application/x-tar",
        extra_headers,
        rx: body_rx,
    }
}

async fn handle_ws_tunnel_upgrade(
    state: Arc<ManagerState>,
    vm_id: String,
    head: &ParsedHead,
    mut io: BufReader<UnixStream>,
) -> Result<()> {
    let dial_sock = match state.running_vm_dial_sock(&vm_id) {
        Ok(p) => p,
        Err(e) => {
            write_reply(&mut io, ApiReply::from_anyhow(e), false).await?;
            return Ok(());
        }
    };
    let Some(port) = head.query.get("port").and_then(|s| s.parse::<u16>().ok()) else {
        write_reply(
            &mut io,
            ApiReply::api_err(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "missing or invalid query parameter `port`",
            ),
            false,
        )
        .await?;
        return Ok(());
    };
    let key = match extract_ws_key(head) {
        Ok(k) => k,
        Err(reply) => {
            write_reply(&mut io, reply, false).await?;
            return Ok(());
        }
    };
    let guest_stream = match dial_guest_tcp(&dial_sock, port).await {
        Ok(s) => s,
        Err(e) => {
            write_reply(&mut io, ApiReply::from_anyhow(e), false).await?;
            return Ok(());
        }
    };

    write_ws_101(&mut io, &key).await?;
    let mut ws = WsConn::server(io);
    let (mut guest_r, mut guest_w) = guest_stream.into_split();

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match guest_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            chunk = rx.recv() => {
                match chunk {
                    Some(data) => {
                        if ws.write_binary(&data).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws.write_close(1000, "guest eof").await;
                        break;
                    }
                }
            }
            msg = ws.read_message() => {
                match msg {
                    Ok(Some(WsMessage::Binary(data))) => {
                        if guest_w.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(WsMessage::Ping(p))) => {
                        if ws.write_message(&WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(WsMessage::Close(_))) | Ok(None) | Err(_) => {
                        let _ = guest_w.shutdown().await;
                        break;
                    }
                    Ok(Some(_)) => {}
                }
            }
        }
    }
    read_task.abort();
    Ok(())
}

async fn handle_cp_upload_streaming<R: AsyncRead + Unpin>(
    state: Arc<ManagerState>,
    vm_id: &str,
    head: &ParsedHead,
    io: &mut BufReader<R>,
) -> ApiReply {
    let dial_sock = match state.running_vm_dial_sock(vm_id) {
        Ok(p) => p,
        Err(e) => return ApiReply::from_anyhow(e),
    };
    let Some(path) = head.query.get("path").cloned() else {
        return ApiReply::api_err(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing query parameter `path`",
        );
    };
    let archive = query_bool(&head.query, "archive", false);
    let user = head.query.get("user").cloned();

    let stream = match dial_agent_with_retry(&dial_sock).await {
        Ok(s) => s,
        Err(e) => return ApiReply::from_anyhow(e),
    };
    let (r, mut w) = stream.into_split();
    let mut req = match serde_json::to_vec(&json!({
        "op": "cp_upload",
        "dest_dir": path,
        "archive": archive,
        "user": user,
    })) {
        Ok(v) => v,
        Err(e) => return ApiReply::from_anyhow(e.into()),
    };
    req.push(b'\n');
    if let Err(e) = w.write_all(&req).await {
        return ApiReply::from_anyhow(e.into());
    }
    let _ = w.flush().await;

    let mut br = BufReader::new(r);
    let mut ready_line = String::new();
    match br.read_line(&mut ready_line).await {
        Ok(0) => {
            return ApiReply::api_err(
                StatusCode::BAD_GATEWAY,
                "agent_eof",
                "nai-agent closed connection before cp_upload ready",
            );
        }
        Err(e) => return ApiReply::from_anyhow(e.into()),
        Ok(_) => {}
    }
    let ready: Value = match serde_json::from_str(ready_line.trim()) {
        Ok(v) => v,
        Err(e) => return ApiReply::from_anyhow(e.into()),
    };
    if !ready.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = ready
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_upload not ready");
        return ApiReply::from_anyhow(anyhow!("{msg}"));
    }

    // Stream incoming tar body (chunked or Content-Length) directly into `nai-agent`.
    let mut bytes_written = 0u64;
    if head.chunked {
        let mut size_line = String::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            size_line.clear();
            match io.read_line(&mut size_line).await {
                Ok(0) => return ApiReply::from_anyhow(anyhow!("unexpected EOF in chunked tar")),
                Err(e) => return ApiReply::from_anyhow(e.into()),
                Ok(_) => {}
            }
            let hex_part = size_line.trim().split(';').next().unwrap_or("");
            let chunk_size = match usize::from_str_radix(hex_part, 16) {
                Ok(n) => n,
                Err(e) => return ApiReply::from_anyhow(anyhow!("bad chunk size '{hex_part}': {e}")),
            };
            if chunk_size == 0 {
                loop {
                    size_line.clear();
                    let n = io.read_line(&mut size_line).await.unwrap_or(0);
                    if n == 0 || size_line == "\r\n" || size_line == "\n" {
                        break;
                    }
                }
                break;
            }
            let mut rem = chunk_size;
            while rem > 0 {
                let to_read = rem.min(buf.len());
                if let Err(e) = io.read_exact(&mut buf[..to_read]).await {
                    return ApiReply::from_anyhow(e.into());
                }
                if let Err(e) = w.write_all(&buf[..to_read]).await {
                    return ApiReply::from_anyhow(anyhow!("stream tar to nai-agent: {e}"));
                }
                bytes_written = bytes_written.saturating_add(to_read as u64);
                rem -= to_read;
            }
            let mut crlf = [0u8; 2];
            if let Err(e) = io.read_exact(&mut crlf).await {
                return ApiReply::from_anyhow(e.into());
            }
        }
    } else if let Some(mut rem) = head.content_length {
        let mut buf = vec![0u8; 64 * 1024];
        while rem > 0 {
            let to_read = rem.min(buf.len());
            if let Err(e) = io.read_exact(&mut buf[..to_read]).await {
                return ApiReply::from_anyhow(e.into());
            }
            if let Err(e) = w.write_all(&buf[..to_read]).await {
                return ApiReply::from_anyhow(anyhow!("stream tar to nai-agent: {e}"));
            }
            bytes_written = bytes_written.saturating_add(to_read as u64);
            rem -= to_read;
        }
    }

    if let Err(e) = w.shutdown().await {
        return ApiReply::from_anyhow(anyhow!("finish tar stream: {e}"));
    }

    let mut done_line = String::new();
    if let Err(e) = br.read_line(&mut done_line).await {
        return ApiReply::from_anyhow(anyhow!("read cp_upload completion: {e}"));
    }
    let done: Value = match serde_json::from_str(done_line.trim()) {
        Ok(v) => v,
        Err(e) => return ApiReply::from_anyhow(anyhow!("invalid cp_upload completion: {e}")),
    };
    if !done.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = done
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("cp_upload extract failed");
        return ApiReply::from_anyhow(anyhow!("{msg}"));
    }
    ApiReply::json(
        StatusCode::OK,
        &json!({ "ok": true, "bytes_written": bytes_written }),
    )
}
