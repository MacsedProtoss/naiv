//! Cross-platform (Linux + macOS) remote-CLI integration tests driving the real `nai` binary
//! against an in-process mock `nai-gateway` HTTP/1.1 + SSE server over `--endpoint`.

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockState {
    seen_requests: Vec<(String, String)>,
    last_create_vm_body: Option<Value>,
    uploaded_cp_tar: Option<Vec<u8>>,
    uploaded_build_ctx_tar: Option<Vec<u8>>,
    auth_header_ok: bool,
}

fn nai_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nai"))
}

fn run_nai_remote(endpoint: &str, token: &str, args: &[&str]) -> Output {
    Command::new(nai_bin())
        .arg("--endpoint")
        .arg(endpoint)
        .arg("--token")
        .arg(token)
        .args(args)
        .output()
        .expect("spawn nai binary")
}

async fn start_mock_gateway(expected_token: String) -> (String, Arc<Mutex<MockState>>) {
    let state = Arc::new(Mutex::new(MockState::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock gateway");
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");

    let srv_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&srv_state);
            let tok = expected_token.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    let tok = tok.clone();
                    async move { handle_mock_request(req, st, &tok).await }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (endpoint, state)
}

fn json_resp(status: StatusCode, val: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&val).unwrap())))
        .unwrap()
}

fn mock_vm_record(vm_id: &str) -> Value {
    json!({
        "vm_id": vm_id,
        "name": vm_id,
        "profile": "macos-headless",
        "state": "running",
        "pid": 12345,
        "cpus": 4,
        "memory_mib": 4096,
        "dial_sock": format!("/node/run/{vm_id}/vm-{vm_id}.dial.sock"),
        "control_sock": format!("/node/run/{vm_id}/vm-{vm_id}.ctrl.sock"),
        "network_mode": nai_protocol::NetworkMode::DynamicProxy,
        "image_id": "macos:26.5-headless",
        "parent_snapshot": null,
        "ports": [],
        "labels": {},
        "created_at_unix_ms": 1700000000000u64
    })
}

async fn handle_mock_request(
    req: Request<Incoming>,
    state: Arc<Mutex<MockState>>,
    expected_token: &str,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    let auth_ok = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {expected_token}"));

    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();

    {
        let mut st = state.lock().unwrap();
        st.seen_requests.push((method.clone(), path.clone()));
        if auth_ok {
            st.auth_header_ok = true;
        }
    }

    if !auth_ok {
        return Ok(json_resp(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "unauthorized" }),
        ));
    }

    let resp = match (method.as_str(), path.as_str()) {
        ("GET", "/v1/system/info") => json_resp(
            StatusCode::OK,
            json!({
                "mode": "cluster",
                "nodes_total": 2,
                "nodes_ready": 2,
                "vms_total": 1,
                "snapshots_total": 1
            }),
        ),
        ("GET", "/v1/nodes") => json_resp(
            StatusCode::OK,
            json!({
                "nodes": [
                    {
                        "node_id": "mac-studio-01",
                        "state": "ready",
                        "region": "sg",
                        "dc": "dc1",
                        "endpoint": "http://10.0.0.10:9090",
                        "capacity": {
                            "total_vcpus": 16,
                            "used_vcpus": 4,
                            "total_memory_mb": 65536,
                            "free_memory_mb": 49152,
                            "memory_pressure": "normal",
                            "max_vms": 16,
                            "running_vms": 1
                        }
                    }
                ]
            }),
        ),
        ("GET", "/v1/snapshots") => json_resp(
            StatusCode::OK,
            json!({
                "snapshots": [
                    { "id": "snap-gw-1", "name": "snap-gw-1", "node_id": "mac-studio-01", "committed": false, "size_bytes": 1024 }
                ]
            }),
        ),
        ("GET", "/v1/images") => json_resp(
            StatusCode::NOT_FOUND,
            json!({ "error": "unknown gateway route: /v1/images" }),
        ),
        ("POST", "/v1/vms") => {
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
            let vm_id = parsed["config"]["vm_id"]
                .as_str()
                .unwrap_or("vm-remote-1")
                .to_string();
            state.lock().unwrap().last_create_vm_body = Some(parsed);
            json_resp(StatusCode::CREATED, mock_vm_record(&vm_id))
        }
        ("POST", "/v1/snapshots/snap-gw-1/fork") => {
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
            let vm_id = parsed["vm_id"].as_str().unwrap_or("forked-1").to_string();
            json_resp(
                StatusCode::CREATED,
                json!({ "snapshot_id": "snap-gw-1", "vms": [mock_vm_record(&vm_id)] }),
            )
        }
        ("POST", "/v1/vms/vm-remote-1/snapshots") => {
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
            let snap_id = parsed["snapshot_id"].as_str().unwrap_or("snap-1");
            json_resp(StatusCode::CREATED, json!({ "snapshot_id": snap_id, "ok": true }))
        }
        ("GET", "/v1/vms/vm-remote-1") => json_resp(
            StatusCode::OK,
            json!({ "record": mock_vm_record("vm-remote-1") }),
        ),
        ("GET", "/v1/vms/vm-remote-1/mounts") => json_resp(
            StatusCode::OK,
            json!({
                "vm_id": "vm-remote-1",
                "configured_mounts": [],
                "reserved_fs_slots": 0
            }),
        ),
        ("POST", "/v1/vms/vm-remote-1/mounts/sync") => json_resp(
            StatusCode::OK,
            json!({ "ok": true, "mounted": [] }),
        ),
        ("GET", "/v1/vms/vm-remote-1/cp/stat") => {
            let is_parent = query.contains("path=%2Ftmp&");
            let exists = is_parent;
            let is_dir = is_parent;
            json_resp(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "stat": {
                        "exists": exists,
                        "is_dir": is_dir,
                        "is_file": false,
                        "is_symlink": false,
                        "size": 0,
                        "mode": 0o755,
                        "basename": if is_parent { "tmp" } else { "dest_proj" },
                        "parent_exists": true,
                        "parent_is_dir": true,
                        "raw_file_cp": true
                    }
                }),
            )
        }
        ("PUT", "/v1/vms/vm-remote-1/cp") => {
            state.lock().unwrap().uploaded_cp_tar = Some(body_bytes);
            json_resp(StatusCode::OK, json!({ "ok": true, "bytes_written": 1024 }))
        }
        ("GET", "/v1/vms/vm-remote-1/cp") => {
            let tar_bytes = state
                .lock()
                .unwrap()
                .uploaded_cp_tar
                .clone()
                .unwrap_or_default();
            let stat_hdr = json!({
                "exists": true,
                "is_dir": true,
                "is_file": false,
                "is_symlink": false,
                "size": 0,
                "mode": 0o755,
                "basename": "dest_proj"
            })
            .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/x-tar")
                .header("x-nai-path-stat", stat_hdr)
                .body(Full::new(Bytes::from(tar_bytes)))
                .unwrap()
        }
        ("POST", "/v1/build/contexts") => {
            state.lock().unwrap().uploaded_build_ctx_tar = Some(body_bytes);
            json_resp(
                StatusCode::CREATED,
                json!({ "context_id": "ctx-mock-1", "size_bytes": 512, "sha256": "deadbeef" }),
            )
        }
        ("POST", "/v1/build") => {
            let done_ev = json!({
                "type": "done",
                "summary": {
                    "build_id": "bld-mock-1",
                    "image_names": ["app:v1"],
                    "layer_count": 1,
                    "cache_hits": 0,
                    "steps_executed": 1,
                    "total_duration_ms": 42
                }
            });
            let sse = format!("event: build\ndata: {done_ev}\n\n");
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .header("x-nai-build-id", "bld-mock-1")
                .body(Full::new(Bytes::from(sse)))
                .unwrap()
        }
        _ => json_resp(
            StatusCode::NOT_FOUND,
            json!({ "error": format!("unmocked {method} {path}") }),
        ),
    };
    Ok(resp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_cli_end_to_end_run_fork_cp_build_mount_and_guards() {
    let token = "secret-cluster-token".to_string();
    let (endpoint, state) = start_mock_gateway(token.clone()).await;

    // 1. `system info` & `node ls`
    let out = run_nai_remote(&endpoint, &token, &["-o", "json", "system", "info"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["mode"], "cluster");
    assert_eq!(info["manager"]["nodes_ready"], 2);
    assert!(info["page_size"].as_u64().unwrap() >= 4096);

    let out = run_nai_remote(&endpoint, &token, &["-o", "json", "node", "ls"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let nodes: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(nodes[0]["node_id"], "mac-studio-01");

    // 2. `nai run` with `--image-mount-ro`: succeeds and strips client-local paths from VmConfig
    let out = run_nai_remote(
        &endpoint,
        &token,
        &[
            "-q",
            "run",
            "-d",
            "--name",
            "vm-remote-1",
            "--image-mount-ro",
            "/Volumes/data=oci+http://10.0.0.1:15000/nai/data:v1",
            "macos:26.5-headless",
        ],
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vm-remote-1");
    let create_body = state
        .lock()
        .unwrap()
        .last_create_vm_body
        .clone()
        .expect("POST /v1/vms body");
    assert!(create_body["config"].get("root_disk").is_none());
    assert!(create_body["config"].get("control_sock").is_none());
    assert!(create_body["config"].get("dial_sock").is_none());
    assert!(create_body["config"]["serial_log"].is_null());
    assert!(create_body["config"]["overlaybd_upper_dir"].is_null());
    assert!(create_body["config"]["boot_mode"].get("firmware_path").is_none());

    // 3. Local `-v /tmp/local:/workspace` must fail fast in remote mode
    let out = run_nai_remote(
        &endpoint,
        &token,
        &[
            "run",
            "-d",
            "-v",
            "/tmp/local_dir:/workspace",
            "macos:26.5-headless",
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("nai cp") && stderr.contains("--image-mount"),
        "unexpected stderr: {stderr}"
    );

    // 4. `nai run --view` must fail fast in remote mode before calling gateway
    let out = run_nai_remote(&endpoint, &token, &["run", "--view", "macos:26.5-headless"]);
    assert!(!out.status.success());

    // 5. `nai snapshot create` hits `/v1/vms/{id}/snapshots` & `nai fork snap-gw-1` routes to `/v1/snapshots/snap-gw-1/fork`
    let out = run_nai_remote(
        &endpoint,
        &token,
        &["-q", "snapshot", "create", "vm-remote-1", "snap-created-1"],
    );
    assert!(out.status.success(), "snapshot create stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "snap-created-1");
    assert!(state
        .lock()
        .unwrap()
        .seen_requests
        .iter()
        .any(|(m, p)| m == "POST" && p == "/v1/vms/vm-remote-1/snapshots"));

    let out = run_nai_remote(
        &endpoint,
        &token,
        &["-q", "fork", "snap-gw-1", "--name", "forked-1", "-d"],
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "forked-1");
    assert!(state
        .lock()
        .unwrap()
        .seen_requests
        .iter()
        .any(|(m, p)| m == "POST" && p == "/v1/snapshots/snap-gw-1/fork"));

    // 6. `nai cp` directory upload (with rename!) and download round-trip via pure-Rust tar
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("local_proj");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();
    std::fs::write(src_dir.join("nested/hello.txt"), b"hello-from-remote-cli").unwrap();

    let out = run_nai_remote(
        &endpoint,
        &token,
        &[
            "cp",
            src_dir.to_str().unwrap(),
            "vm-remote-1:/tmp/dest_proj",
        ],
    );
    assert!(out.status.success(), "cp upload stderr: {}", String::from_utf8_lossy(&out.stderr));

    // Verify the uploaded tar actually renamed top-level `local_proj` -> `dest_proj`
    let tar_bytes = state
        .lock()
        .unwrap()
        .uploaded_cp_tar
        .clone()
        .expect("uploaded tar");
    let mut arch = tar::Archive::new(std::io::Cursor::new(&tar_bytes));
    let mut names = Vec::new();
    for entry in arch.entries().unwrap() {
        names.push(entry.unwrap().path().unwrap().to_string_lossy().into_owned());
    }
    assert!(
        names.iter().any(|n| n == "dest_proj/nested/hello.txt"),
        "expected renamed member in uploaded tar, got: {names:?}"
    );

    let dst_dir = tmp.path().join("downloaded_proj");
    let out = run_nai_remote(
        &endpoint,
        &token,
        &[
            "cp",
            "vm-remote-1:/tmp/dest_proj",
            dst_dir.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "cp download stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        std::fs::read(dst_dir.join("nested/hello.txt")).unwrap(),
        b"hello-from-remote-cli"
    );

    // 7. `nai mount ls` & `nai mount sync`
    let out = run_nai_remote(&endpoint, &token, &["mount", "ls", "vm-remote-1"]);
    assert!(out.status.success(), "mount ls stderr: {}", String::from_utf8_lossy(&out.stderr));
    let out = run_nai_remote(&endpoint, &token, &["mount", "sync", "vm-remote-1"]);
    assert!(out.status.success(), "mount sync stderr: {}", String::from_utf8_lossy(&out.stderr));

    // 8. `nai build` remote context tar upload (respecting `.dockerignore`) + SSE stream
    let ctx_dir = tmp.path().join("build_ctx");
    std::fs::create_dir_all(&ctx_dir).unwrap();
    std::fs::write(
        ctx_dir.join("Dockerfile"),
        "FROM macos:26.5-headless\nCOPY app.txt /app.txt\n",
    )
    .unwrap();
    std::fs::write(ctx_dir.join(".dockerignore"), "ignored.log\n").unwrap();
    std::fs::write(ctx_dir.join("app.txt"), b"ok").unwrap();
    std::fs::write(ctx_dir.join("ignored.log"), b"secret").unwrap();

    let out = run_nai_remote(
        &endpoint,
        &token,
        &["build", "-t", "app:v1", ctx_dir.to_str().unwrap()],
    );
    assert!(out.status.success(), "build stderr: {}", String::from_utf8_lossy(&out.stderr));
    let build_tar = state
        .lock()
        .unwrap()
        .uploaded_build_ctx_tar
        .clone()
        .expect("uploaded build context tar");
    let mut b_arch = tar::Archive::new(std::io::Cursor::new(&build_tar));
    let mut b_entries: HashMap<String, Vec<u8>> = HashMap::new();
    for entry in b_arch.entries().unwrap() {
        let mut e = entry.unwrap();
        let p = e.path().unwrap().to_string_lossy().into_owned();
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut data).unwrap();
        b_entries.insert(p, data);
    }
    assert_eq!(b_entries.get("app.txt").map(Vec::as_slice), Some(&b"ok"[..]));
    assert!(!b_entries.contains_key("ignored.log"));
    assert!(b_entries.contains_key(".dockerignore"));
}

#[cfg(not(target_os = "macos"))]
#[test]
fn linux_without_endpoint_fails_fast_with_clear_remote_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(nai_bin())
        .env_remove("NAI_ENDPOINT")
        .env_remove("NAI_SOCKET")
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("ps")
        .output()
        .expect("spawn nai binary");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--endpoint") && stderr.contains("NAI_ENDPOINT"),
        "expected remote endpoint hint, got: {stderr}"
    );
}
