//! Cross-platform (Linux + macOS) remote-CLI integration tests driving the real `naiv` binary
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
    last_create_vm_headers: HashMap<String, String>,
    last_build_body: Option<Value>,
    uploaded_cp_tar: Option<Vec<u8>>,
    uploaded_build_ctx_tar: Option<Vec<u8>>,
    auth_header_ok: bool,
}

fn nai_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_naiv"))
}

fn run_nai_remote(endpoint: &str, token: &str, args: &[&str]) -> Output {
    Command::new(nai_bin())
        .arg("--endpoint")
        .arg(endpoint)
        .arg("--token")
        .arg(token)
        .args(args)
        .output()
        .expect("spawn naiv binary")
}

async fn start_mock_gateway(expected_token: String) -> (String, Arc<Mutex<MockState>>) {
    let state = Arc::new(Mutex::new(MockState::default()));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock gateway");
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
        "devices": [],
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

    let req_headers: HashMap<String, String> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();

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
            let mut st = state.lock().unwrap();
            st.last_create_vm_body = Some(parsed);
            st.last_create_vm_headers = req_headers;
            drop(st);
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
        ("GET", "/v1/snapshots/snap-gw-1") => json_resp(
            StatusCode::OK,
            json!({ "snapshot_id": "snap-gw-1", "published": true }),
        ),
        ("DELETE", "/v1/snapshots/snap-gw-1") => json_resp(
            StatusCode::OK,
            json!({ "snapshot_id": "snap-gw-1", "deleted": true }),
        ),
        ("POST", "/v1/snapshots/prune") => json_resp(
            StatusCode::OK,
            json!({
                "dry_run": true,
                "scanned": 2,
                "live_leased": [],
                "referenced_by_child": [],
                "reclaimed": ["orphan-1"],
                "bytes_reclaimed": 4096
            }),
        ),
        ("POST", "/v1/vms/vm-remote-1/snapshots") => {
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
            let snap_id = parsed["snapshot_id"].as_str().unwrap_or("snap-1");
            json_resp(
                StatusCode::CREATED,
                json!({ "snapshot_id": snap_id, "ok": true }),
            )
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
        ("POST", "/v1/vms/vm-remote-1/mounts/sync") => {
            json_resp(StatusCode::OK, json!({ "ok": true, "mounted": [] }))
        }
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
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
            state.lock().unwrap().last_build_body = Some(parsed);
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
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["mode"], "cluster");
    assert_eq!(info["manager"]["nodes_ready"], 2);
    assert!(info["page_size"].as_u64().unwrap() >= 4096);

    let out = run_nai_remote(&endpoint, &token, &["-o", "json", "node", "ls"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let nodes: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(nodes[0]["node_id"], "mac-studio-01");

    // 2. `naiv run` with `--image-mount-ro` and `--mount type=image,...,uid/gid/noowners`:
    // succeeds, strips client-local paths from LaunchConfig, and forwards owner options to gateway.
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
            "--mount",
            "type=image,src=oci+http://10.0.0.1:15000/nai/repo:v1,dst=/Volumes/repo,rw=true,uid=501,gid=20,noowners",
            "macos:26.5-headless",
        ],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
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
    assert!(create_body["config"]["machine"]
        .get("firmware_path")
        .is_none());
    assert_eq!(create_body["pull_policy"], "missing");
    assert_eq!(create_body["lazy"], true);
    let remote_mounts = create_body["config"]["mounts"].as_array().unwrap();
    assert_eq!(remote_mounts.len(), 2, "mounts: {remote_mounts:?}");
    assert_eq!(remote_mounts[0]["mode"], "cow");
    assert_eq!(remote_mounts[0]["uid"], 501);
    assert_eq!(remote_mounts[0]["gid"], 20);
    assert_eq!(remote_mounts[0]["no_owners"], true);
    assert_eq!(remote_mounts[1]["mode"], "read-only");
    assert!(remote_mounts[1].get("uid").is_none());
    assert!(remote_mounts[1].get("no_owners").is_none());

    // 2b. Remote `naiv run --pull always <oci-ref>` delegates pull policy to `POST /v1/vms`
    // (never calls non-existent `/v1/images/pull` on the cluster gateway).
    let out = run_nai_remote(
        &endpoint,
        &token,
        &[
            "-q",
            "run",
            "-d",
            "--pull",
            "always",
            "--name",
            "vm-remote-pull",
            "oci+http://10.0.0.1:15000/nai/macos:26.5-gui",
        ],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pull_body = state
        .lock()
        .unwrap()
        .last_create_vm_body
        .clone()
        .expect("POST /v1/vms body for --pull always");
    assert_eq!(pull_body["pull_policy"], "always");
    assert_eq!(pull_body["lazy"], true);
    assert_eq!(
        pull_body["config"]["image_id"],
        "oci+http://10.0.0.1:15000/nai/macos:26.5-gui"
    );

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
        stderr.contains("naiv cp") && stderr.contains("--image-mount"),
        "unexpected stderr: {stderr}"
    );

    // 4. `naiv run --view` must fail fast in remote mode before calling gateway
    let out = run_nai_remote(&endpoint, &token, &["run", "--view", "macos:26.5-headless"]);
    assert!(!out.status.success());

    // 5. `naiv snapshot create` hits `/v1/vms/{id}/snapshots` & `naiv fork snap-gw-1` routes to `/v1/snapshots/snap-gw-1/fork`
    let out = run_nai_remote(
        &endpoint,
        &token,
        &["-q", "snapshot", "create", "vm-remote-1", "snap-created-1"],
    );
    assert!(
        out.status.success(),
        "snapshot create stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "snap-created-1"
    );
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
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "forked-1");
    assert!(state
        .lock()
        .unwrap()
        .seen_requests
        .iter()
        .any(|(m, p)| m == "POST" && p == "/v1/snapshots/snap-gw-1/fork"));

    // 5b. `naiv snapshot inspect`, `naiv snapshot rm`, and `naiv snapshot prune --dry-run`
    let out = run_nai_remote(&endpoint, &token, &["snapshot", "inspect", "snap-gw-1"]);
    assert!(
        out.status.success(),
        "snap inspect stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_nai_remote(&endpoint, &token, &["snapshot", "rm", "snap-gw-1"]);
    assert!(
        out.status.success(),
        "snap rm stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_nai_remote(&endpoint, &token, &["snapshot", "prune", "--dry-run"]);
    assert!(
        out.status.success(),
        "snap prune stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 6. `naiv cp` directory upload (with rename!) and download round-trip via pure-Rust tar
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
    assert!(
        out.status.success(),
        "cp upload stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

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
        names.push(
            entry
                .unwrap()
                .path()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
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
    assert!(
        out.status.success(),
        "cp download stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dst_dir.join("nested/hello.txt")).unwrap(),
        b"hello-from-remote-cli"
    );

    // 7. `naiv mount ls` & `naiv mount sync`
    let out = run_nai_remote(&endpoint, &token, &["mount", "ls", "vm-remote-1"]);
    assert!(
        out.status.success(),
        "mount ls stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_nai_remote(&endpoint, &token, &["mount", "sync", "vm-remote-1"]);
    assert!(
        out.status.success(),
        "mount sync stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 8. `naiv build` remote context tar upload (respecting `.dockerignore`) + SSE stream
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
        &[
            "build",
            "--push",
            "-t",
            "registry.example.com/nai/app:v1",
            ctx_dir.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "build --push stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let build_body = state
        .lock()
        .unwrap()
        .last_build_body
        .clone()
        .expect("POST /v1/build body");
    assert_eq!(build_body["push"], true);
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
    assert_eq!(
        b_entries.get("app.txt").map(Vec::as_slice),
        Some(&b"ok"[..])
    );
    assert!(!b_entries.contains_key("ignored.log"));
    assert!(b_entries.contains_key(".dockerignore"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_context_persistence_placement_headers_and_plugin_forwarding() {
    use std::os::unix::fs::PermissionsExt;

    let token = "ctx-secret-token".to_string();
    let (endpoint, state) = start_mock_gateway(token.clone()).await;
    let tmp = tempfile::tempdir().unwrap();

    let run_with_data_dir = |args: &[&str]| -> Output {
        Command::new(nai_bin())
            .env_remove("NAI_ENDPOINT")
            .env_remove("NAI_TOKEN")
            .env_remove("NAI_API_TOKEN")
            .env_remove("NAI_API_KEY")
            .env_remove("NAI_CONTEXT")
            .env_remove("NAI_SOCKET")
            .env_remove("NAI_CA_CERT")
            .env_remove("NAI_INSECURE_TLS")
            .arg("--data-dir")
            .arg(tmp.path())
            .args(args)
            .output()
            .expect("spawn naiv")
    };

    // 1. Save a cluster context with default region & dc (auto-activates as first context).
    let out = run_with_data_dir(&[
        "context", "set", "lab-one", &endpoint, "--token", &token, "--region", "sg", "--dc",
        "office",
    ]);
    assert!(
        out.status.success(),
        "context set stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. `context ls` and `context show` report active cluster without exposing raw token.
    let out = run_with_data_dir(&["-o", "json", "context", "show"]);
    assert!(
        out.status.success(),
        "context show stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shown: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(shown["context"], "lab-one");
    assert_eq!(shown["endpoint"], endpoint);
    assert_eq!(shown["has_token"], true);
    assert_eq!(shown["default_region"], "sg");
    assert_eq!(shown["default_dc"], "office");

    // 3. Running `naiv system info` with NO `--endpoint`/`--token` flags uses saved context!
    let out = run_with_data_dir(&["-o", "json", "system", "info"]);
    assert!(
        out.status.success(),
        "system info stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["mode"], "cluster");
    assert_eq!(info["manager"]["nodes_ready"], 2);

    // 4. `naiv run --node mac-studio-01` merges active context's region/dc + explicit `--node`
    // into BOTH HTTP headers (`X-Nai-Prefer-*`) and JSON body hints!
    let out = run_with_data_dir(&[
        "-q",
        "run",
        "-d",
        "--name",
        "vm-placed-1",
        "--node",
        "mac-studio-01",
        "macos:26.5-headless",
    ]);
    assert!(
        out.status.success(),
        "run stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vm-placed-1");

    let (body, hdrs) = {
        let st = state.lock().unwrap();
        (
            st.last_create_vm_body.clone().unwrap(),
            st.last_create_vm_headers.clone(),
        )
    };
    assert_eq!(
        hdrs.get("x-nai-prefer-region").map(String::as_str),
        Some("sg")
    );
    assert_eq!(
        hdrs.get("x-nai-prefer-dc").map(String::as_str),
        Some("office")
    );
    assert_eq!(
        hdrs.get("x-nai-prefer-node").map(String::as_str),
        Some("mac-studio-01")
    );
    assert_eq!(body["prefer_region"], "sg");
    assert_eq!(body["prefer_dc"], "office");
    assert_eq!(body["prefer_node_id"], "mac-studio-01");

    // 5. External plugin (`nai-dummy` on $PATH) automatically inherits resolved context env vars!
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let plugin_path = bin_dir.join("nai-dummy");
    std::fs::write(
        &plugin_path,
        "#!/bin/sh\nprintf '%s|%s|%s\n' \"$NAI_ENDPOINT\" \"$NAI_API_TOKEN\" \"$NAI_CONTEXT\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&plugin_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(nai_bin())
        .env("PATH", &path_env)
        .env_remove("NAI_ENDPOINT")
        .env_remove("NAI_TOKEN")
        .env_remove("NAI_API_TOKEN")
        .env_remove("NAI_API_KEY")
        .env_remove("NAI_CONTEXT")
        .env_remove("NAI_SOCKET")
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("dummy")
        .output()
        .expect("spawn external plugin via naiv");
    assert!(
        out.status.success(),
        "plugin stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("{endpoint}|{token}|lab-one")
    );

    // 6. `--context local` scrubs stale parent-shell `NAI_ENDPOINT`/`NAI_API_TOKEN`/`NAI_INSECURE_TLS`
    // before spawning external plugins.
    let out = Command::new(nai_bin())
        .env("PATH", &path_env)
        .env("NAI_API_TOKEN", "stale-parent-token")
        .env("NAI_INSECURE_TLS", "1")
        .env_remove("NAI_ENDPOINT")
        .arg("--data-dir")
        .arg(tmp.path())
        .args(["--context", "local", "dummy"])
        .output()
        .expect("spawn external plugin under --context local");
    assert!(
        out.status.success(),
        "local plugin stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "||");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp_upload_preserves_server_error_over_packer_broken_pipe() {
    let token = "cp-err-token".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");

    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut n_total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[n_total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    n_total += n;
                    if buf[..n_total].windows(4).any(|w| w == b"\r\n\r\n") || n_total == buf.len() {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..n_total]);
                let (status, body) = if head.starts_with("GET /v1/vms/vm-err ") {
                    (
                        "200 OK",
                        serde_json::to_vec(&json!({ "record": mock_vm_record("vm-err") })).unwrap(),
                    )
                } else if head.starts_with("GET /v1/vms/vm-err/cp/stat") {
                    (
                        "200 OK",
                        serde_json::to_vec(&json!({
                            "ok": true,
                            "stat": {
                                "exists": true,
                                "is_dir": true,
                                "is_file": false,
                                "is_symlink": false,
                                "size": 0,
                                "mode": 0o755,
                                "basename": "tmp",
                                "parent_exists": true,
                                "parent_is_dir": true,
                                "raw_file_cp": true
                            }
                        }))
                        .unwrap(),
                    )
                } else if head.starts_with("PUT /v1/vms/vm-err/cp") {
                    // Send 403 immediately and keep draining client bytes until client closes so
                    // Linux loopback never sends TCP RST before client reads the 403 response,
                    // while client dropping `tar_reader` still triggers packer BrokenPipe!
                    let err_body = br#"{"error":"forbidden-from-gateway"}"#;
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        err_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(err_body).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    let mut drain = [0u8; 8192];
                    while let Ok(n) = stream.read(&mut drain).await {
                        if n == 0 {
                            break;
                        }
                    }
                    return;
                } else {
                    ("404 Not Found", br#"{"error":"not found"}"#.to_vec())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            });
        }
    });

    // Create a 4 MiB directory so `ChannelWriter` blocks on backpressure when client drops `rx`.
    let tmp = tempfile::tempdir().unwrap();
    let big_dir = tmp.path().join("big_dir");
    std::fs::create_dir_all(&big_dir).unwrap();
    std::fs::write(big_dir.join("payload.bin"), vec![0x42u8; 4 * 1024 * 1024]).unwrap();

    let out = run_nai_remote(
        &endpoint,
        &token,
        &["cp", big_dir.to_str().unwrap(), "vm-err:/tmp"],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("forbidden-from-gateway"),
        "expected server HTTP error to surface instead of packer BrokenPipe, got: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_and_wss_tls_gateway_with_ca_cert_insecure_and_fail_closed() {
    use futures_util::{SinkExt, StreamExt};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let tmp = tempfile::tempdir().unwrap();
    let cert_pem = tmp.path().join("cert.pem");
    let cert_der = tmp.path().join("cert.der");
    let key_pem = tmp.path().join("key.pem");
    let key_der = tmp.path().join("key.der");
    let ext_cfg = tmp.path().join("san.cnf");
    std::fs::write(
        &ext_cfg,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_req\nprompt=no\n\
         [dn]\nCN=127.0.0.1\n\
         [v3_req]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();

    let st1 = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            ext_cfg.to_str().unwrap(),
            "-keyout",
            key_pem.to_str().unwrap(),
            "-out",
            cert_pem.to_str().unwrap(),
        ])
        .status()
        .expect("run openssl req");
    assert!(st1.success(), "openssl req failed");

    let st2 = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            cert_der.to_str().unwrap(),
        ])
        .status()
        .expect("run openssl x509");
    assert!(st2.success(), "openssl x509 failed");

    let st3 = Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            key_pem.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            key_der.to_str().unwrap(),
        ])
        .status()
        .expect("run openssl pkcs8");
    assert!(st3.success(), "openssl pkcs8 failed");

    let cert_bytes = std::fs::read(&cert_der).unwrap();
    let key_bytes = std::fs::read(&key_der).unwrap();
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_bytes)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes)),
        )
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let https_endpoint = format!("https://{addr}");
    let expected_token = "tls-tok-123".to_string();

    // Minimal TLS HTTP/1.1 + WSS server handling `/v1/system/info`, `/v1/vms/vm-tls`, and `WS /v1/vms/vm-tls/exec`.
    let tok_srv = expected_token.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let tok = tok_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                // Peek request line to distinguish WebSocket upgrade vs plain HTTP JSON.
                let mut peek_buf = vec![0u8; 4096];
                let mut n_total = 0usize;
                loop {
                    let Ok(n) = tls.read(&mut peek_buf[n_total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    n_total += n;
                    if peek_buf[..n_total].windows(4).any(|w| w == b"\r\n\r\n")
                        || n_total == peek_buf.len()
                    {
                        break;
                    }
                }
                let head_str = String::from_utf8_lossy(&peek_buf[..n_total]);
                if !head_str.contains(&format!("Bearer {tok}"))
                    && !head_str.contains(&format!("bearer {tok}"))
                {
                    let _ = tls
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}")
                        .await;
                    return;
                }

                if head_str.starts_with("GET /v1/vms/vm-tls/exec ") {
                    // Complete RFC 6455 handshake on this TLS stream directly!
                    let sec_key = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                        sec_key.as_bytes(),
                    );
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if tls.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                        tls,
                        tokio_tungstenite::tungstenite::protocol::Role::Server,
                        None,
                    )
                    .await;
                    // Read init JSON frame from `naiv exec`, then emit Stdout("wss-ok\n") + Exit(0).
                    let _ = ws.next().await;
                    let mut out_frame = vec![nai_protocol::AgentStreamTag::Stdout as u8];
                    out_frame.extend_from_slice(b"wss-ok\n");
                    let _ = ws.send(WsMessage::Binary(out_frame.into())).await;
                    let mut exit_frame = vec![nai_protocol::AgentStreamTag::Exit as u8];
                    exit_frame.extend_from_slice(&0i32.to_be_bytes());
                    exit_frame.extend_from_slice(&0i32.to_be_bytes());
                    let _ = ws.send(WsMessage::Binary(exit_frame.into())).await;
                    let _ = ws.close(None).await;
                    return;
                }

                let body_val = if head_str.starts_with("GET /v1/system/info ") {
                    json!({ "mode": "cluster", "nodes_total": 1, "nodes_ready": 1, "vms_total": 1, "snapshots_total": 0 })
                } else if head_str.starts_with("GET /v1/vms/vm-tls ") {
                    json!({ "record": mock_vm_record("vm-tls") })
                } else {
                    json!({ "error": "not found" })
                };
                let body = serde_json::to_vec(&body_val).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.write_all(&body).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    // 1. Fail-closed: self-signed cert WITHOUT `--ca-cert` or `--insecure-tls` must fail!
    let out = Command::new(nai_bin())
        .env_remove("NAI_CA_CERT")
        .env_remove("NAI_INSECURE_TLS")
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("--endpoint")
        .arg(&https_endpoint)
        .arg("--token")
        .arg(&expected_token)
        .args(["-o", "json", "node", "ls"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected TLS verification failure for untrusted self-signed cert"
    );

    // 2. Verified HTTPS + WSS with `--ca-cert <cert.pem>`: both REST and WebSocket `naiv exec` succeed!
    let out = Command::new(nai_bin())
        .env_remove("NAI_INSECURE_TLS")
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("--endpoint")
        .arg(&https_endpoint)
        .arg("--token")
        .arg(&expected_token)
        .arg("--ca-cert")
        .arg(&cert_pem)
        .args(["exec", "vm-tls", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "WSS exec with --ca-cert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "wss-ok\n");

    // 3. Persisted HTTPS context with `--ca-cert`: works with zero flags!
    let out = Command::new(nai_bin())
        .arg("--data-dir")
        .arg(tmp.path())
        .args([
            "context",
            "set",
            "tls-prod",
            &https_endpoint,
            "--token",
            &expected_token,
            "--ca-cert",
            cert_pem.to_str().unwrap(),
            "--use",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "context set tls stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(nai_bin())
        .env_remove("NAI_ENDPOINT")
        .env_remove("NAI_TOKEN")
        .env_remove("NAI_API_TOKEN")
        .env_remove("NAI_CA_CERT")
        .env_remove("NAI_INSECURE_TLS")
        .arg("--data-dir")
        .arg(tmp.path())
        .args(["exec", "vm-tls", "--", "echo", "from-ctx"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "WSS exec via saved HTTPS context failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "wss-ok\n");

    // 4. `--insecure-tls` opt-in also succeeds without `--ca-cert`.
    let out = Command::new(nai_bin())
        .env_remove("NAI_CA_CERT")
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("--endpoint")
        .arg(&https_endpoint)
        .arg("--token")
        .arg(&expected_token)
        .arg("--insecure-tls")
        .args(["exec", "vm-tls", "--", "echo", "insecure-ok"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "WSS exec with --insecure-tls failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "wss-ok\n");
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
        .expect("spawn naiv binary");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--endpoint") && stderr.contains("NAI_ENDPOINT"),
        "expected remote endpoint hint, got: {stderr}"
    );
}
