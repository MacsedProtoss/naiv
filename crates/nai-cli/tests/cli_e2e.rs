use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct ManagerGuard {
    child: Child,
}

impl Drop for ManagerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn nai_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nai"))
}

fn manager_bin() -> PathBuf {
    let nai = nai_bin();
    let dir = nai.parent().expect("nai bin dir");
    let direct = dir.join("nai-manager");
    if direct.is_file() {
        return direct;
    }
    // `cargo test --test cli_e2e` places test bins under target/debug/deps while bins are in target/debug
    if let Some(parent) = dir.parent() {
        let cand = parent.join("nai-manager");
        if cand.is_file() {
            return cand;
        }
    }
    panic!(
        "nai-manager binary not found beside {} — run `cargo build -p nai-manager` first",
        nai.display()
    );
}

fn create_fake_vmm(dir: &Path) -> PathBuf {
    let path = dir.join("fake-nai-vmm.sh");
    let script = r#"#!/bin/sh
RUN_DIR=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --run-dir)
      RUN_DIR="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
if [ -n "$RUN_DIR" ]; then
  mkdir -p "$RUN_DIR"
  printf 'boot line 1\nboot line 2\nGuest ready on serial0\n' > "$RUN_DIR/serial.log"
fi
trap 'exit 0' TERM INT
sleep 60 &
wait $!
"#;
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

fn spawn_manager(data_dir: &Path, fake_vmm: &Path) -> ManagerGuard {
    let child = Command::new(manager_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--proxy-bind")
        .arg("127.0.0.1:0")
        .arg("--vmm-bin")
        .arg(fake_vmm)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nai-manager");

    let sock = data_dir.join("manager.sock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(sock.exists(), "manager.sock never appeared at {}", sock.display());
    ManagerGuard { child }
}

fn run_nai(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("execute nai")
}

#[test]
fn build_placeholder_returns_exit_code_2() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run_nai(tmp.path(), &["build", ".", "-t", "test:v1"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not yet implemented"), "stderr: {stderr}");
    assert!(stderr.contains("hint:"), "stderr: {stderr}");
    assert!(out.stdout.is_empty(), "stdout should be empty on error");
}

#[test]
fn legacy_vm_subcommand_removed_and_external_plugin_dispatched() {
    let tmp = tempfile::tempdir().unwrap();

    // `nai vm list` is no longer a built-in command
    let out = run_nai(tmp.path(), &["vm", "list"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown command 'vm'"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // External plugin `nai-hello` on PATH is dispatched by `nai hello ...`
    let plugin_dir = tmp.path().join("plugins");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let plugin = plugin_dir.join("nai-hello");
    std::fs::write(&plugin, "#!/bin/sh\necho \"hello-plugin:$*\"\n").unwrap();
    let mut perms = std::fs::metadata(&plugin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&plugin, perms).unwrap();

    let path_env = format!(
        "{}:{}",
        plugin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(nai_bin())
        .env("PATH", path_env)
        .args(["hello", "world", "--flag"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "hello-plugin:world --flag"
    );
}

#[test]
fn completion_generates_scripts_for_bash_zsh_fish() {
    let tmp = tempfile::tempdir().unwrap();
    for shell in ["bash", "zsh", "fish"] {
        let out = run_nai(tmp.path(), &["completion", shell]);
        assert!(out.status.success(), "completion {shell} failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("nai"),
            "completion {shell} output missing 'nai'"
        );
    }
}

#[test]
fn full_milestone1_lifecycle_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let fake_vmm = create_fake_vmm(tmp.path());
    let _mgr = spawn_manager(&data_dir, &fake_vmm);

    // 1. Seed a registered image via `images.json` is avoided; instead use `nai image import-raw`?
    // Even simpler & zero external tool needed: seed a tiny raw file and call `nai-manager`'s
    // `import_raw_image` OR pre-populate a valid `images.json` before manager starts?
    // We can test `nai daemon status -o json` and `nai doctor -o json` right away!
    let status_out = run_nai(&data_dir, &["daemon", "status", "-o", "json"]);
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["running"], true);
    assert!(status_json["manager"]["pid"].as_u64().unwrap() > 0);

    let doc_out = run_nai(&data_dir, &["doctor", "-o", "json"]);
    assert!(doc_out.status.success());
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["manager_running"], true);

    // 2. Managed volume lifecycle: create -> ls (table & json & -q) -> inspect -> rm
    let v_create = run_nai(
        &data_dir,
        &[
            "volume",
            "create",
            "cache-vol",
            "--size",
            "4K",
            "--format",
            "raw",
            "-o",
            "json",
        ],
    );
    assert!(
        v_create.status.success(),
        "volume create stderr: {}",
        String::from_utf8_lossy(&v_create.stderr)
    );
    let v_json: Value = serde_json::from_slice(&v_create.stdout).unwrap();
    assert_eq!(v_json["name"], "cache-vol");
    assert_eq!(v_json["size_bytes"], 4096);

    let v_ls_table = run_nai(&data_dir, &["volume", "ls", "-o", "table"]);
    assert!(v_ls_table.status.success());
    let v_table = String::from_utf8_lossy(&v_ls_table.stdout);
    assert!(v_table.contains("NAME") && v_table.contains("cache-vol"));

    let v_ls_q = run_nai(&data_dir, &["volume", "ls", "-q"]);
    assert_eq!(String::from_utf8_lossy(&v_ls_q.stdout).trim(), "cache-vol");

    let v_insp = run_nai(&data_dir, &["inspect", "cache-vol"]);
    assert!(v_insp.status.success());
    let v_insp_json: Value = serde_json::from_slice(&v_insp.stdout).unwrap();
    assert_eq!(v_insp_json["name"], "cache-vol");

    // 3. Register a demo base image by writing a valid raw file & running `nai image import-raw`
    // (or `create` directly — note `create_vm` stores `image_id` without requiring `import_raw`!)
    // Let's import a real 4 MiB sparse raw image via `nai image import-raw`? Better yet, test both
    // `nai create` (uses image name) AND `nai run -d` -> `ps` -> `logs` -> `inspect` -> `stop` -> `rm`!
    // First register image via UDS RPC so `nai run demo:v1` finds it in `list_images`!
    let img_dir = data_dir.join("images").join("demo:v1");
    std::fs::create_dir_all(&img_dir).unwrap();
    let base_obd = img_dir.join("base.obd");
    std::fs::write(&base_obd, b"mock-obd").unwrap();
    register_mock_image(&data_dir.join("manager.sock"), "demo:v1", &base_obd);

    let imgs_out = run_nai(&data_dir, &["images", "-o", "json"]);
    assert!(imgs_out.status.success());
    let imgs_json: Value = serde_json::from_slice(&imgs_out.stdout).unwrap();
    assert_eq!(imgs_json.as_array().unwrap().len(), 1);
    assert_eq!(imgs_json[0]["name"], "demo:v1");

    // 4. `nai run -d --name dev1 -m 4G -p 18080:8080 demo:v1`
    let run_out = run_nai(
        &data_dir,
        &[
            "run",
            "-d",
            "--name",
            "dev1",
            "-m",
            "4G",
            "-p",
            "18080:8080",
            "demo:v1",
        ],
    );
    assert!(
        run_out.status.success(),
        "run stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    // Piped stdout defaults to JSON (`-o auto` detects non-TTY!)
    let run_json: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(run_json["vm_id"], "dev1");
    assert_eq!(run_json["state"], "running");
    assert_eq!(run_json["memory_mib"], 4096);
    assert_eq!(run_json["image_id"], "demo:v1");

    // 5. `nai ps` (table & quiet & json)
    let ps_table = run_nai(&data_dir, &["ps", "-o", "table"]);
    assert!(ps_table.status.success());
    let ps_str = String::from_utf8_lossy(&ps_table.stdout);
    assert!(ps_str.contains("dev1") && ps_str.contains("running") && ps_str.contains("18080->8080"));

    let ps_q = run_nai(&data_dir, &["ps", "-q"]);
    assert_eq!(String::from_utf8_lossy(&ps_q.stdout).trim(), "dev1");

    // 6. Wait briefly for fake-vmm to write serial.log, then test `nai logs --tail 2 dev1`
    let serial_path = data_dir.join("run").join("dev1").join("serial.log");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !serial_path.exists() {
        std::thread::sleep(Duration::from_millis(25));
    }
    let logs_out = run_nai(&data_dir, &["logs", "--tail", "2", "dev1"]);
    assert!(
        logs_out.status.success(),
        "logs stderr: {}",
        String::from_utf8_lossy(&logs_out.stderr)
    );
    let logs_str = String::from_utf8_lossy(&logs_out.stdout);
    assert!(!logs_str.contains("boot line 1"));
    assert!(logs_str.contains("boot line 2"));
    assert!(logs_str.contains("Guest ready on serial0"));

    // 7. `nai inspect dev1` returns pure JSON (no RPC envelope!)
    let insp_out = run_nai(&data_dir, &["inspect", "dev1"]);
    assert!(insp_out.status.success());
    let insp_json: Value = serde_json::from_slice(&insp_out.stdout).unwrap();
    assert_eq!(insp_json["type"], "vm");
    assert_eq!(insp_json["record"]["vm_id"], "dev1");
    assert!(insp_json.get("result").is_none());

    // 8. Error path: `nai rm dev1` while running must fail with non-zero exit code!
    let rm_running = run_nai(&data_dir, &["rm", "dev1"]);
    assert!(!rm_running.status.success());
    assert!(String::from_utf8_lossy(&rm_running.stderr).contains("running"));

    // Error path: `nai inspect nonexistent` fails non-zero
    let insp_missing = run_nai(&data_dir, &["inspect", "nonexistent"]);
    assert!(!insp_missing.status.success());
    assert!(insp_missing.stdout.is_empty());

    // 9. `nai stop dev1` -> hidden from `nai ps`, visible in `nai ps -a`
    let stop_out = run_nai(&data_dir, &["stop", "dev1", "-o", "table"]);
    assert!(stop_out.status.success());
    assert_eq!(String::from_utf8_lossy(&stop_out.stdout).trim(), "dev1");

    let ps_after = run_nai(&data_dir, &["ps", "-q"]);
    assert!(String::from_utf8_lossy(&ps_after.stdout).trim().is_empty());
    let ps_all = run_nai(&data_dir, &["ps", "-a", "-q"]);
    assert_eq!(String::from_utf8_lossy(&ps_all.stdout).trim(), "dev1");

    // 10. `nai rm dev1`, `nai rmi demo:v1`, `nai volume rm cache-vol`
    assert!(run_nai(&data_dir, &["rm", "dev1"]).status.success());
    assert!(run_nai(&data_dir, &["rmi", "demo:v1"]).status.success());
    assert!(run_nai(&data_dir, &["volume", "rm", "cache-vol"]).status.success());

    // 11. `nai system df` & `nai snapshot prune --dry-run`
    let df_out = run_nai(&data_dir, &["system", "df", "-o", "json"]);
    assert!(df_out.status.success());
    let df_json: Value = serde_json::from_slice(&df_out.stdout).unwrap();
    assert_eq!(df_json["categories"].as_array().unwrap().len(), 5);

    let prune_out = run_nai(&data_dir, &["snapshot", "prune", "--dry-run", "-o", "json"]);
    assert!(prune_out.status.success());
    let prune_json: Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert_eq!(prune_json["dry_run"], true);

    // 12. `nai daemon stop` cleanly shuts down nai-manager
    let stop_daemon = run_nai(&data_dir, &["daemon", "stop", "-o", "json"]);
    assert!(stop_daemon.status.success());
    let stop_daemon_json: Value = serde_json::from_slice(&stop_daemon.stdout).unwrap();
    assert_eq!(stop_daemon_json["stopped"], true);
}

fn register_mock_image(sock: &Path, name: &str, root_path: &Path) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(sock).unwrap();
    let req = serde_json::json!({
        "id": 1,
        "method": "register_image",
        "params": {
            "record": {
                "name": name,
                "backend": "overlay-bd",
                "root_path": root_path,
                "layers": [root_path],
                "aux_path": null,
                "ecid": null,
                "kernel_path": null,
                "boot_args": null,
                "oci_reference": null,
                "oci_digest": null,
                "virtual_size": 68719476736u64,
                "created_at_unix_ms": 1700000000000u64
            }
        }
    });
    writeln!(stream, "{req}").unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let resp: Value = serde_json::from_str(line.trim()).unwrap();
    assert!(resp["error"].is_null(), "register_image failed: {resp}");
}

fn agent_bin() -> PathBuf {
    let nai = nai_bin();
    let dir = nai.parent().expect("nai bin dir");
    for cand in [dir.join("nai-agent"), dir.parent().unwrap().join("nai-agent")] {
        if cand.is_file() {
            return cand;
        }
    }
    panic!(
        "nai-agent binary not found beside {} — run `cargo build -p nai-agent` first",
        nai.display()
    );
}

fn find_free_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Fake VMM backed by Python 3 that exposes BOTH:
/// - `<run_dir>/vm-<vm_id>.dial.sock` forwarding `"DIAL ...:9900\n"` -> real `nai-agent` TCP port
/// - `<run_dir>/vm-<vm_id>.ctrl.sock` handling `pause` / `resume` / `status` / `shutdown`
/// - watching `POWEROFF_MARKER` so graceful `nai-agent` `poweroff` cleanly exits the fake VMM!
fn create_agent_bridged_fake_vmm(dir: &Path, agent_port: u16, poweroff_marker: &Path) -> PathBuf {
    let path = dir.join("agent-bridged-fake-vmm.py");
    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, select, signal, socket, sys, threading, time

AGENT_PORT = {agent_port}
MARKER = {marker:?}

run_dir = ""
vm_id = ""
i = 1
while i < len(sys.argv):
    if sys.argv[i] == "--run-dir" and i + 1 < len(sys.argv):
        run_dir = sys.argv[i + 1]
        i += 2
    elif sys.argv[i] == "--config" and i + 1 < len(sys.argv):
        with open(sys.argv[i + 1]) as f:
            cfg = json.load(f)
            vm_id = cfg["vm_id"]
        i += 2
    else:
        i += 1

os.makedirs(run_dir, exist_ok=True)
with open(os.path.join(run_dir, "serial.log"), "w") as f:
    f.write("Guest ready with nai-agent\n")

dial_path = os.path.join(run_dir, f"vm-{{vm_id}}.dial.sock")
ctrl_path = os.path.join(run_dir, f"vm-{{vm_id}}.ctrl.sock")
for p in (dial_path, ctrl_path):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass

stop_evt = threading.Event()
state = {{"paused": False}}

def on_sig(_s, _f):
    stop_evt.set()
signal.signal(signal.SIGTERM, on_sig)
signal.signal(signal.SIGINT, on_sig)

def pump(src, dst):
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle_dial(conn):
    try:
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(1024)
            if not chunk:
                return
            buf += chunk
        line, rest = buf.split(b"\n", 1)
        upstream = socket.create_connection(("127.0.0.1", AGENT_PORT), timeout=5)
        conn.sendall(b"OK\n")
        if rest:
            upstream.sendall(rest)
        t1 = threading.Thread(target=pump, args=(conn, upstream), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, conn), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
    except OSError:
        try:
            conn.sendall(b"ERR dial failed\n")
        except OSError:
            pass
    finally:
        conn.close()

def serve_dial():
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(dial_path)
    srv.listen(32)
    srv.settimeout(0.2)
    while not stop_evt.is_set():
        try:
            c, _ = srv.accept()
            threading.Thread(target=handle_dial, args=(c,), daemon=True).start()
        except socket.timeout:
            continue
        except OSError:
            break
    srv.close()

def serve_ctrl():
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(ctrl_path)
    srv.listen(16)
    srv.settimeout(0.2)
    while not stop_evt.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            raw = c.makefile("r").readline()
            req = json.loads(raw)
            m = req.get("method")
            rid = req.get("id", 1)
            if m == "pause":
                state["paused"] = True
                res = {{"id": rid, "result": {{"paused": True}}}}
            elif m == "resume":
                state["paused"] = False
                res = {{"id": rid, "result": {{"paused": False}}}}
            elif m == "status":
                res = {{"id": rid, "result": {{"running": True, "paused": state["paused"]}}}}
            elif m == "shutdown":
                res = {{"id": rid, "result": {{"ok": True}}}}
                stop_evt.set()
            else:
                res = {{"id": rid, "error": {{"code": -32601, "message": "unknown"}}}}
            c.sendall((json.dumps(res) + "\n").encode())
        except Exception:
            pass
        finally:
            c.close()
    srv.close()

threading.Thread(target=serve_dial, daemon=True).start()
threading.Thread(target=serve_ctrl, daemon=True).start()

while not stop_evt.is_set():
    if os.path.exists(MARKER):
        stop_evt.set()
        break
    time.sleep(0.05)
"#,
        agent_port = agent_port,
        marker = poweroff_marker.to_str().unwrap(),
    );
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[test]
fn milestone2_login_logout_and_image_tag_e2e() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    // Start local mock OCI v2 registry verifying HTTP Basic auth ("alice:pw123")
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_addr = listener.local_addr().unwrap();
    let expected = "Basic YWxpY2U6cHcxMjM=";
    std::thread::spawn(move || {
        for _ in 0..6 {
            let Ok((mut s, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains(expected) {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            } else {
                let _ = s.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n",
                );
            }
        }
    });

    let reg_url = format!("http://{reg_addr}");

    // Bad password fails with exit code 1
    let mut bad_child = Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["login", &reg_url, "-u", "alice", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_child.stdin.take().unwrap().write_all(b"wrong\n").unwrap();
    let bad_out = bad_child.wait_with_output().unwrap();
    assert!(!bad_out.status.success());

    // Valid password succeeds and writes config.json with 0600 permissions
    let mut ok_child = Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["login", &reg_url, "-u", "alice", "--password-stdin", "-o", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ok_child.stdin.take().unwrap().write_all(b"pw123\n").unwrap();
    let ok_out = ok_child.wait_with_output().unwrap();
    assert!(
        ok_out.status.success(),
        "login stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let cfg_path = data_dir.join("config.json");
    let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Logout removes the saved credential
    let out = run_nai(&data_dir, &["logout", &reg_url, "-o", "json"]);
    assert!(out.status.success());
    let logout_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(logout_json["removed"], true);
}

#[test]
fn milestone2_exec_cp_pause_resume_run_rm_and_graceful_stop_e2e() {
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    // 1. Launch real `nai-agent` with safe poweroff test marker!
    let agent_port = find_free_tcp_port();
    let poweroff_marker = tmp.path().join("poweroff.marker");
    let agent_child = Command::new(agent_bin())
        .arg("--listen")
        .arg(format!("127.0.0.1:{agent_port}"))
        .env("NAI_AGENT_TEST_POWEROFF_MARKER", &poweroff_marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nai-agent");
    struct KillGuard(Child);
    impl Drop for KillGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _agent_guard = KillGuard(agent_child);

    // Wait for nai-agent to start listening
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", agent_port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }

    // 2. Launch real `nai-manager` with agent-bridged fake VMM
    let fake_vmm = create_agent_bridged_fake_vmm(tmp.path(), agent_port, &poweroff_marker);
    let _mgr = spawn_manager(&data_dir, &fake_vmm);

    let img_dir = data_dir.join("images").join("demo:v1");
    std::fs::create_dir_all(&img_dir).unwrap();
    let base_obd = img_dir.join("base.obd");
    std::fs::write(&base_obd, b"mock-obd").unwrap();
    register_mock_image(&data_dir.join("manager.sock"), "demo:v1", &base_obd);

    // 3. `nai tag` & `nai image tag`
    let tag1 = run_nai(&data_dir, &["tag", "demo:v1", "registry.example.com/nai/demo:v1"]);
    assert!(tag1.status.success(), "tag stderr: {}", String::from_utf8_lossy(&tag1.stderr));
    let tag2 = run_nai(&data_dir, &["image", "tag", "demo:v1", "alias-v1"]);
    assert!(tag2.status.success());

    // 4. Start detached VM `dev1`
    let run_out = run_nai(&data_dir, &["run", "-d", "--name", "dev1", "demo:v1"]);
    assert!(run_out.status.success(), "run stderr: {}", String::from_utf8_lossy(&run_out.stderr));

    // Wait for dial + ctrl sockets to bind
    let dial_sock = data_dir.join("run/dev1/vm-dev1.dial.sock");
    let ctrl_sock = data_dir.join("run/dev1/vm-dev1.ctrl.sock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (!dial_sock.exists() || !ctrl_sock.exists()) {
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(dial_sock.exists() && ctrl_sock.exists());

    // 5. `nai exec` piped stdin/stdout/stderr, env, workdir, AND exact non-zero exit code 42!
    let mut exec_child = Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "exec", "-i", "-e", "MY_VAR=hello42", "-w", tmp.path().to_str().unwrap(),
            "dev1", "--", "/bin/sh", "-c",
            "read inp; echo \"out:$MY_VAR:$inp:$(pwd)\"; echo \"err:$inp\" >&2; exit 42",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    exec_child.stdin.take().unwrap().write_all(b"ping\n").unwrap();
    let exec_out = exec_child.wait_with_output().unwrap();
    assert_eq!(exec_out.status.code(), Some(42));
    let stdout_str = String::from_utf8_lossy(&exec_out.stdout);
    let stderr_str = String::from_utf8_lossy(&exec_out.stderr);
    assert!(stdout_str.contains("out:hello42:ping:"), "stdout: {stdout_str}");
    assert_eq!(stderr_str, "err:ping\n", "stderr should have zero extra CLI noise");

    // 6. `nai exec -t` allocates a real PTY inside guest
    let pty_out = run_nai(&data_dir, &["exec", "-t", "dev1", "--", "/bin/sh", "-c", "tty"]);
    assert!(pty_out.status.success(), "pty stderr: {}", String::from_utf8_lossy(&pty_out.stderr));
    let pty_str = String::from_utf8_lossy(&pty_out.stdout);
    assert!(pty_str.contains("/dev/ttys") || pty_str.contains("/dev/pts"), "pty: {pty_str}");

    // 7. `nai cp` upload file (rename + into dir) & directory, then download file & directory!
    let host_src = tmp.path().join("host-src");
    let guest_root = tmp.path().join("guest-fs");
    let host_dl = tmp.path().join("host-dl");
    std::fs::create_dir_all(host_src.join("subdir")).unwrap();
    std::fs::create_dir_all(&guest_root).unwrap();
    std::fs::create_dir_all(&host_dl).unwrap();
    std::fs::write(host_src.join("hello.txt"), b"hello-upload").unwrap();
    std::fs::write(host_src.join("subdir/nested.txt"), b"nested-data").unwrap();

    // Upload file with rename
    let up1 = run_nai(
        &data_dir,
        &[
            "cp",
            host_src.join("hello.txt").to_str().unwrap(),
            &format!("dev1:{}/renamed.txt", guest_root.display()),
        ],
    );
    assert!(up1.status.success(), "cp up file stderr: {}", String::from_utf8_lossy(&up1.stderr));
    assert_eq!(std::fs::read(guest_root.join("renamed.txt")).unwrap(), b"hello-upload");

    // Upload directory into non-existent destination name (rename dir)
    let up2 = run_nai(
        &data_dir,
        &[
            "cp",
            host_src.join("subdir").to_str().unwrap(),
            &format!("dev1:{}/renamed-dir", guest_root.display()),
        ],
    );
    assert!(up2.status.success(), "cp up dir stderr: {}", String::from_utf8_lossy(&up2.stderr));
    assert_eq!(std::fs::read(guest_root.join("renamed-dir/nested.txt")).unwrap(), b"nested-data");

    // Download file with rename
    let dl1 = run_nai(
        &data_dir,
        &[
            "cp",
            &format!("dev1:{}/renamed.txt", guest_root.display()),
            host_dl.join("pulled.txt").to_str().unwrap(),
        ],
    );
    assert!(dl1.status.success(), "cp dl file stderr: {}", String::from_utf8_lossy(&dl1.stderr));
    assert_eq!(std::fs::read(host_dl.join("pulled.txt")).unwrap(), b"hello-upload");

    // Download directory into new host directory name
    let dl2 = run_nai(
        &data_dir,
        &[
            "cp",
            &format!("dev1:{}/renamed-dir", guest_root.display()),
            host_dl.join("pulled-dir").to_str().unwrap(),
        ],
    );
    assert!(dl2.status.success(), "cp dl dir stderr: {}", String::from_utf8_lossy(&dl2.stderr));
    assert_eq!(std::fs::read(host_dl.join("pulled-dir/nested.txt")).unwrap(), b"nested-data");

    // 8. `nai pause dev1` -> `ps` shows paused -> `nai resume dev1` -> `ps` shows running
    let pause = run_nai(&data_dir, &["pause", "dev1", "-o", "json"]);
    assert!(pause.status.success(), "pause stderr: {}", String::from_utf8_lossy(&pause.stderr));
    let pause_json: Value = serde_json::from_slice(&pause.stdout).unwrap();
    assert_eq!(pause_json["state"], "paused");

    let resume = run_nai(&data_dir, &["resume", "dev1", "-o", "json"]);
    assert!(resume.status.success(), "resume stderr: {}", String::from_utf8_lossy(&resume.stderr));
    let resume_json: Value = serde_json::from_slice(&resume.stdout).unwrap();
    assert_eq!(resume_json["state"], "running");

    // 9. `nai run --rm demo:v1 -- /bin/sh -c 'echo ephemeral; exit 7'` runs command, returns 7, AND auto-removes VM!
    let eph = run_nai(
        &data_dir,
        &[
            "run", "--rm", "--name", "eph1", "demo:v1", "--", "/bin/sh", "-c",
            "echo ephemeral; exit 7",
        ],
    );
    assert_eq!(eph.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&eph.stdout), "ephemeral\n");
    let ps_after = run_nai(&data_dir, &["ps", "-a", "-o", "json"]);
    let ps_val: Value = serde_json::from_slice(&ps_after.stdout).unwrap();
    assert!(
        !ps_val.as_array().unwrap().iter().any(|v| v["vm_id"] == "eph1"),
        "--rm must remove VM after command finishes: {ps_val}"
    );

    // 10. Graceful `nai stop dev1` triggers `nai-agent` `poweroff` (writes poweroff.marker -> exits fake VMM cleanly!)
    assert!(!poweroff_marker.exists());
    let stop = run_nai(&data_dir, &["stop", "dev1", "-t", "5", "-o", "json"]);
    assert!(stop.status.success(), "stop stderr: {}", String::from_utf8_lossy(&stop.stderr));
    let stop_json: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_json["state"], "stopped");
    assert!(
        poweroff_marker.exists(),
        "graceful stop should invoke nai-agent poweroff before falling back to VMM shutdown"
    );
}
