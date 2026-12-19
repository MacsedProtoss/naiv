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
