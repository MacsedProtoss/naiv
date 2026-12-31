#![cfg(target_os = "macos")]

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
    PathBuf::from(env!("CARGO_BIN_EXE_naiv"))
}

fn manager_bin() -> PathBuf {
    let nai = nai_bin();
    let dir = nai.parent().expect("naiv bin dir");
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
  printf 'native \377 output\n'
  printf 'VMM stderr\n' >&2
fi
printf READY >&0
dd bs=2 count=1 >/dev/null 2>/dev/null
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
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        sock.exists(),
        "manager.sock never appeared at {}",
        sock.display()
    );
    ManagerGuard { child }
}

fn run_nai(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("execute naiv")
}

#[test]
fn build_and_builder_prune_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let fake_vmm = create_fake_vmm(tmp.path());
    let _mgr = spawn_manager(&data_dir, &fake_vmm);
    let api_sock = data_dir.join("nai.sock");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. Register a local base image via POST /v1/images/register so `naiv build` resolves `FROM base:test`.
    let base_obd = tmp.path().join("base.obd");
    let mut layer = vec![0u8; 4096];
    layer[..8].copy_from_slice(b"LSMT\0\x01\x02\0");
    std::fs::write(&base_obd, layer).unwrap();
    let base_rec = nai_protocol::ImageRecord {
        content_version: None,
        name: "base:test".to_string(),
        backend: nai_protocol::DiskBackendKind::OverlayBd,
        root_path: base_obd.clone(),
        layers: vec![base_obd.clone()],
        layer_refs: Vec::new(),
        aux_path: None,
        aux_digest: None,
        storage_block_size: None,
        storage_prefetch: None,
        startup_manifest_path: None,
        startup_manifest_digest: None,
        ecid: Some(7),
        kernel_path: None,
        lineage: Default::default(),
        boot_args: None,
        oci_reference: None,
        oci_digest: None,
        devices: Default::default(),
        kind: Default::default(),
        rootfs_fs: Default::default(),
        machine_type: Default::default(),
        runtime_config: Default::default(),
        recommend: None,
        warm_snapshot_id: None,
        build_provenance: None,
        virtual_size: 1024 * 1024 * 1024,
        created_at_unix_ms: 1_700_000_000_000,
    };
    let reg_body = serde_json::to_vec(&base_rec).unwrap();
    let (status, reg_resp) = rt.block_on(http_request_uds(
        &api_sock,
        "POST",
        "/v1/images/register",
        Some(&reg_body),
    ));
    assert!(
        status == 200 || status == 201,
        "register base failed: status={status} body={reg_resp}"
    );

    // 2. Build a metadata-only Dockerfile (`0-VM` fast path) via real `POST /v1/build` SSE!
    let ctx_dir = tmp.path().join("ctx");
    std::fs::create_dir_all(&ctx_dir).unwrap();
    std::fs::write(
        ctx_dir.join("Dockerfile"),
        r#"FROM base:test
WORKDIR /opt/app
ENV APP_ENV=production
LABEL io.nai.boot-args="-v"
EXPOSE 8080/tcp
CMD ["/bin/sh", "-c", "echo ready"]
"#,
    )
    .unwrap();

    let built = run_nai(
        &data_dir,
        &[
            "build",
            ctx_dir.to_str().unwrap(),
            "-t",
            "myapp:e2e",
            "--progress",
            "json",
        ],
    );
    assert!(
        built.status.success(),
        "naiv build failed: stdout={} stderr={}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let build_stdout = String::from_utf8_lossy(&built.stdout);
    assert!(
        build_stdout.contains("\"type\":\"started\""),
        "stdout: {build_stdout}"
    );
    assert!(
        build_stdout.contains("\"type\":\"done\""),
        "stdout: {build_stdout}"
    );

    // 3. Inspect registered image -> verify `runtime_config`, `layer_refs`, and `manifest.json`!
    let insp = run_nai(&data_dir, &["image", "inspect", "myapp:e2e", "-o", "json"]);
    assert!(
        insp.status.success(),
        "inspect built image failed: {}",
        String::from_utf8_lossy(&insp.stderr)
    );
    let detail: serde_json::Value = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(detail["runtime_config"]["workdir"], "/opt/app");
    assert_eq!(detail["runtime_config"]["env"]["APP_ENV"], "production");
    assert_eq!(
        detail["runtime_config"]["cmd"],
        serde_json::json!(["/bin/sh", "-c", "echo ready"])
    );
    assert_eq!(detail["boot_args"], "-v");
    assert_eq!(detail["layer_refs"].as_array().unwrap().len(), 1);

    // 4. `naiv builder prune --all -o json` succeeds cleanly!
    let pruned = run_nai(&data_dir, &["builder", "prune", "--all", "-o", "json"]);
    assert!(
        pruned.status.success(),
        "naiv builder prune failed: {}",
        String::from_utf8_lossy(&pruned.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&pruned.stdout).unwrap();
    assert!(rep.get("entries_removed").is_some());

    // 5. Unsupported instruction fails fast with line number and non-zero exit code!
    std::fs::write(
        ctx_dir.join("Dockerfile.bad"),
        "FROM base:test\nONBUILD RUN echo nope\n",
    )
    .unwrap();
    let bad = run_nai(
        &data_dir,
        &[
            "build",
            ctx_dir.to_str().unwrap(),
            "-f",
            ctx_dir.join("Dockerfile.bad").to_str().unwrap(),
            "-t",
            "bad:v1",
        ],
    );
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("line 2"),
        "stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn docker_style_named_anonymous_volumes_dockerfile_volume_and_prune_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let fake_vmm = create_fake_vmm(tmp.path());
    let _mgr = spawn_manager(&data_dir, &fake_vmm);
    let api_sock = data_dir.join("nai.sock");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Register base image and build an image declaring `VOLUME ["/Volumes/app-data"]`
    let base_obd = tmp.path().join("base.obd");
    let mut layer = vec![0u8; 4096];
    layer[..8].copy_from_slice(b"LSMT\0\x01\x02\0");
    std::fs::write(&base_obd, layer).unwrap();
    let base_rec = nai_protocol::ImageRecord {
        content_version: None,
        name: "base:vol".to_string(),
        backend: nai_protocol::DiskBackendKind::OverlayBd,
        root_path: base_obd.clone(),
        layers: vec![base_obd],
        layer_refs: Vec::new(),
        aux_path: None,
        aux_digest: None,
        storage_block_size: None,
        storage_prefetch: None,
        startup_manifest_path: None,
        startup_manifest_digest: None,
        ecid: None,
        kernel_path: None,
        lineage: Default::default(),
        boot_args: None,
        oci_reference: None,
        oci_digest: None,
        devices: Default::default(),
        kind: Default::default(),
        rootfs_fs: Default::default(),
        machine_type: Default::default(),
        runtime_config: Default::default(),
        recommend: None,
        warm_snapshot_id: None,
        build_provenance: None,
        virtual_size: 1024 * 1024 * 1024,
        created_at_unix_ms: 1_700_000_000_000,
    };
    let (status, _) = rt.block_on(http_request_uds(
        &api_sock,
        "POST",
        "/v1/images/register",
        Some(&serde_json::to_vec(&base_rec).unwrap()),
    ));
    assert!(status == 200 || status == 201);

    let ctx_dir = tmp.path().join("ctx");
    std::fs::create_dir_all(&ctx_dir).unwrap();
    std::fs::write(
        ctx_dir.join("Dockerfile"),
        "FROM base:vol\nVOLUME [\"/Volumes/app-data\"]\n",
    )
    .unwrap();
    let built = run_nai(
        &data_dir,
        &["build", ctx_dir.to_str().unwrap(), "-t", "volapp:v1"],
    );
    assert!(
        built.status.success(),
        "build volapp failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );

    // 1. Plan A defaults:
    //    - `naiv volume create shared-dir --label env=dev` (no --format, no --size) -> `dir` (shared virtio-fs)!
    let vc_dir = run_nai(
        &data_dir,
        &[
            "volume",
            "create",
            "shared-dir",
            "--label",
            "env=dev",
            "-o",
            "json",
        ],
    );
    assert!(
        vc_dir.status.success(),
        "dir volume create failed: {}",
        String::from_utf8_lossy(&vc_dir.stderr)
    );
    let vol_dir_json: Value = serde_json::from_slice(&vc_dir.stdout).unwrap();
    assert_eq!(vol_dir_json["name"], "shared-dir");
    assert_eq!(vol_dir_json["format"], "dir");
    assert_eq!(vol_dir_json["mode"], "shared");
    assert_eq!(vol_dir_json["labels"]["env"], "dev");
    assert!(std::path::Path::new(vol_dir_json["path"].as_str().unwrap()).is_dir());

    //    - `naiv volume create blk-data --size 512M` (no --format, explicit --size) -> infers `raw` block disk!
    let vc_blk = run_nai(
        &data_dir,
        &[
            "volume", "create", "blk-data", "--size", "512M", "-o", "json",
        ],
    );
    assert!(
        vc_blk.status.success(),
        "block volume create failed: {}",
        String::from_utf8_lossy(&vc_blk.stderr)
    );
    let vol_blk_json: Value = serde_json::from_slice(&vc_blk.stdout).unwrap();
    assert_eq!(vol_blk_json["format"], "raw");
    assert_eq!(vol_blk_json["mode"], "exclusive");
    assert_eq!(vol_blk_json["size_bytes"], 512u64 * 1024 * 1024);

    //    - `--format dir --size 1G` must fail explicitly!
    let vc_bad = run_nai(
        &data_dir,
        &[
            "volume", "create", "bad-dir", "--format", "dir", "--size", "1G",
        ],
    );
    assert!(!vc_bad.status.success());

    // 2. `naiv create volapp:v1` with:
    //    - `shared-dir` (`dir` -> Bind virtio-fs, copy_up=true)
    //    - `blk-data` (`raw` -> Disk virtio-blk, fs_type="apfs", copy_up=true)
    //    - `autocreated` (missing -> auto-created as `dir` under Plan A!)
    //    - `/Volumes/scratch` (explicit anonymous -> `dir`!)
    //    - image `VOLUME ["/Volumes/app-data"]` (auto-attached anonymous `dir`!)
    let cr = run_nai(
        &data_dir,
        &[
            "create",
            "volapp:v1",
            "--name",
            "vm-vol-1",
            "-v",
            "shared-dir:/Volumes/shared",
            "-v",
            "blk-data:/Volumes/blk",
            "-v",
            "autocreated:/Volumes/auto",
            "-v",
            "/Volumes/scratch",
        ],
    );
    assert!(
        cr.status.success(),
        "naiv create with volumes failed: {}",
        String::from_utf8_lossy(&cr.stderr)
    );

    // Inspect VM -> verify 5 mounts (4 Bind virtio-fs + 1 Disk virtio-blk with default fs_type="apfs"!)
    let insp = run_nai(&data_dir, &["inspect", "vm-vol-1", "-o", "json"]);
    assert!(insp.status.success());
    let vm_detail: Value = serde_json::from_slice(&insp.stdout).unwrap();
    let mounts = vm_detail["config"]["mounts"].as_array().unwrap();
    assert_eq!(mounts.len(), 5, "mounts: {mounts:?}");
    let shared_m = mounts
        .iter()
        .find(|m| m["volume_name"] == "shared-dir")
        .unwrap();
    assert_eq!(shared_m["type"], "bind");
    assert_eq!(shared_m["copy_up"], true);
    let blk_m = mounts
        .iter()
        .find(|m| m["volume_name"] == "blk-data")
        .unwrap();
    assert_eq!(blk_m["type"], "disk");
    assert_eq!(blk_m["fs_type"], "apfs");
    assert_eq!(blk_m["copy_up"], true);

    // Second VM can share `shared-dir` concurrently!
    let cr2 = run_nai(
        &data_dir,
        &[
            "create",
            "base:vol",
            "--name",
            "vm-vol-2",
            "-v",
            "shared-dir:/Volumes/shared",
        ],
    );
    assert!(
        cr2.status.success(),
        "second VM sharing dir volume failed: {}",
        String::from_utf8_lossy(&cr2.stderr)
    );

    // Passing block-only option `:cow` to a `dir` volume must be rejected cleanly!
    let cr_bad = run_nai(
        &data_dir,
        &[
            "create",
            "base:vol",
            "--name",
            "vm-vol-bad",
            "-v",
            "shared-dir:/Volumes/shared:cow",
        ],
    );
    assert!(!cr_bad.status.success());

    // 3. `naiv volume ls --filter` works for `format=`, `label=`, and `dangling=`!
    let flt_raw = run_nai(
        &data_dir,
        &["volume", "ls", "--filter", "format=raw", "-o", "json"],
    );
    assert!(flt_raw.status.success());
    let raw_vols: Vec<Value> = serde_json::from_slice(&flt_raw.stdout).unwrap();
    assert_eq!(raw_vols.len(), 1);
    assert_eq!(raw_vols[0]["name"], "blk-data");

    let flt_lbl = run_nai(
        &data_dir,
        &["volume", "ls", "--filter", "label=env=dev", "-o", "json"],
    );
    assert!(flt_lbl.status.success());
    let lbl_vols: Vec<Value> = serde_json::from_slice(&flt_lbl.stdout).unwrap();
    assert_eq!(lbl_vols.len(), 1);
    assert_eq!(lbl_vols[0]["name"], "shared-dir");

    // `naiv volume rm shared-dir` must FAIL while referenced!
    let rm_busy = run_nai(&data_dir, &["volume", "rm", "shared-dir"]);
    assert!(!rm_busy.status.success());

    // 4. `naiv rm -f -v vm-vol-1` removes ONLY vm-vol-1's 2 anonymous volumes, keeping named volumes!
    let rm_vm1 = run_nai(&data_dir, &["rm", "-f", "-v", "vm-vol-1"]);
    assert!(
        rm_vm1.status.success(),
        "naiv rm -v failed: {}",
        String::from_utf8_lossy(&rm_vm1.stderr)
    );
    let vls_after_rm1 = run_nai(&data_dir, &["volume", "ls", "-o", "json"]);
    let vols_after_rm1: Vec<Value> = serde_json::from_slice(&vls_after_rm1.stdout).unwrap();
    // Only the 3 named volumes remain (`shared-dir`, `blk-data`, `autocreated`); both anon volumes deleted!
    assert_eq!(vols_after_rm1.len(), 3, "vols: {vols_after_rm1:?}");

    // `shared-dir` is still attached to `vm-vol-2`, while `blk-data` and `autocreated` are dangling!
    let flt_dang = run_nai(
        &data_dir,
        &["volume", "ls", "--filter", "dangling=true", "-o", "json"],
    );
    assert!(flt_dang.status.success());
    let dang_vols: Vec<Value> = serde_json::from_slice(&flt_dang.stdout).unwrap();
    assert_eq!(dang_vols.len(), 2, "dangling: {dang_vols:?}");

    // Remove vm-vol-2, then `naiv volume prune --all` cleans up all 3 remaining named volumes!
    assert!(run_nai(&data_dir, &["rm", "-f", "vm-vol-2"])
        .status
        .success());
    let prune_all = run_nai(&data_dir, &["volume", "prune", "--all", "-o", "json"]);
    assert!(prune_all.status.success());
    let rep2: Value = serde_json::from_slice(&prune_all.stdout).unwrap();
    assert_eq!(rep2["volumes_removed"].as_array().unwrap().len(), 3);

    let vls_final = run_nai(&data_dir, &["volume", "ls", "-o", "json"]);
    let vols_final: Vec<Value> = serde_json::from_slice(&vls_final.stdout).unwrap();
    assert!(vols_final.is_empty());

    // 5. Remote lazy OBD volume (`--from s3://...` multi-layer) + direct `-v oci://...:/Volumes/direct`
    //    + local `--from-dir` offline APFS -> zstd.obd packaging!
    let vc_rem = run_nai(
        &data_dir,
        &[
            "volume",
            "create",
            "remote-repo",
            "--from",
            "s3://bucket/repos/base.zstd.obd",
            "--from",
            "s3://bucket/repos/2026-12-18.zstd.obd",
            "-o",
            "json",
        ],
    );
    assert!(
        vc_rem.status.success(),
        "remote volume create failed: {}",
        String::from_utf8_lossy(&vc_rem.stderr)
    );
    let rem_json: Value = serde_json::from_slice(&vc_rem.stdout).unwrap();
    assert_eq!(rem_json["format"], "obd");
    assert_eq!(rem_json["mode"], "cow");
    assert_eq!(rem_json["remote_layers"].as_array().unwrap().len(), 2);

    // Local `--from-dir` packages a host directory into a real compressed APFS `.obd` volume via hdiutil!
    let host_repo = tmp.path().join("host-repo");
    std::fs::create_dir_all(&host_repo).unwrap();
    std::fs::write(host_repo.join("README.md"), b"# hello from local repo\n").unwrap();
    let vc_from_dir = run_nai(
        &data_dir,
        &[
            "volume",
            "create",
            "local-obd",
            "--from-dir",
            host_repo.to_str().unwrap(),
            "-o",
            "json",
        ],
    );
    assert!(
        vc_from_dir.status.success(),
        "--from-dir obd volume create failed: {}",
        String::from_utf8_lossy(&vc_from_dir.stderr)
    );
    let from_dir_json: Value = serde_json::from_slice(&vc_from_dir.stdout).unwrap();
    assert_eq!(from_dir_json["format"], "obd");
    assert!(from_dir_json["size_bytes"].as_u64().unwrap() > 0);
    assert!(std::path::Path::new(from_dir_json["path"].as_str().unwrap()).is_file());

    // Remote URI in `-v` must be rejected with clear guidance toward `--mount type=image` / `--image-mount`!
    let bad_remote_v = run_nai(
        &data_dir,
        &[
            "create",
            "base:vol",
            "--name",
            "vm-bad-v",
            "-v",
            "oci://hub.internal:5000/org/repo:head:/Volumes/repo",
        ],
    );
    assert!(!bad_remote_v.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_remote_v.stderr);
    assert!(bad_stderr.contains("type=image") && bad_stderr.contains("--image-mount"));

    // Attach:
    //  - named multi-layer remote volume (`-v remote-repo:/Volumes/repo`)
    //  - Docker/Podman `--mount type=image,src=...,dst=...,rw=true`
    //  - AgentENV `--image-mount /Volumes/pinned=oci://...` (COW)
    //  - AgentENV `--image-mount-ro /Volumes/models=hub.internal/nai/models:v1` (bare OCI ref -> oci://..., RO)
    //  - packaged local-obd (`-v local-obd:/Volumes/local-repo`)
    let cr_rem = run_nai(
        &data_dir,
        &[
            "create",
            "base:vol",
            "--name",
            "vm-remote-vol",
            "-v",
            "remote-repo:/Volumes/repo",
            "-v",
            "local-obd:/Volumes/local-repo",
            "--mount",
            "type=image,src=s3://bucket/repos/base.zstd.obd,dst=/Volumes/s3-img,rw=true,uid=501,gid=20",
            "--mount",
            "type=image,src=oci://hub.internal:5000/org/repo:ro-noowners,dst=/Volumes/ro-noowners,noowners",
            "--image-mount",
            "/Volumes/pinned=oci://hub.internal:5000/org/repo:2026-12-18",
            "--image-mount-ro",
            "/Volumes/models=hub.internal/nai/models:v1",
        ],
    );
    assert!(
        cr_rem.status.success(),
        "create VM with image-mounts + volumes failed: {}",
        String::from_utf8_lossy(&cr_rem.stderr)
    );
    let insp_rem = run_nai(&data_dir, &["inspect", "vm-remote-vol", "-o", "json"]);
    assert!(insp_rem.status.success());
    let vm_rem: Value = serde_json::from_slice(&insp_rem.stdout).unwrap();
    let rem_mounts = vm_rem["config"]["mounts"].as_array().unwrap();
    assert_eq!(rem_mounts.len(), 6, "mounts: {rem_mounts:?}");
    assert_eq!(rem_mounts[0]["type"], "disk");
    assert_eq!(rem_mounts[0]["mode"], "cow");
    assert_eq!(
        rem_mounts[0]["overlaybd_lower_layers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(rem_mounts[0]["fs_type"].is_null());
    // `--mount type=image,...,rw=true,uid=501,gid=20` -> Cow + uid/gid
    assert_eq!(
        rem_mounts[2]["source_path"],
        "s3://bucket/repos/base.zstd.obd"
    );
    assert_eq!(rem_mounts[2]["mode"], "cow");
    assert_eq!(rem_mounts[2]["uid"], 501);
    assert_eq!(rem_mounts[2]["gid"], 20);
    // `--mount type=image,...,noowners` -> ReadOnly + no_owners=true
    assert_eq!(
        rem_mounts[3]["source_path"],
        "oci://hub.internal:5000/org/repo:ro-noowners"
    );
    assert_eq!(rem_mounts[3]["mode"], "read-only");
    assert_eq!(rem_mounts[3]["no_owners"], true);
    // `--image-mount /Volumes/pinned=oci://...` -> Cow, default owner fields omitted
    assert_eq!(
        rem_mounts[4]["source_path"],
        "oci://hub.internal:5000/org/repo:2026-12-18"
    );
    assert_eq!(rem_mounts[4]["mode"], "cow");
    assert!(rem_mounts[4].get("uid").is_none());
    assert!(rem_mounts[4].get("no_owners").is_none());
    // `--image-mount-ro /Volumes/models=hub.internal/nai/models:v1` -> normalized to oci://..., ReadOnly
    assert_eq!(
        rem_mounts[5]["source_path"],
        "oci://hub.internal/nai/models:v1"
    );
    assert_eq!(rem_mounts[5]["mode"], "read-only");

    // Cleanup VM and remote volume
    assert!(run_nai(&data_dir, &["rm", "-f", "vm-remote-vol"])
        .status
        .success());
    assert!(
        run_nai(&data_dir, &["volume", "rm", "remote-repo", "local-obd"])
            .status
            .success()
    );
}

#[test]
fn legacy_vm_subcommand_removed_and_external_plugin_dispatched() {
    let tmp = tempfile::tempdir().unwrap();

    // `naiv vm list` is no longer a built-in command
    let out = run_nai(tmp.path(), &["vm", "list"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown command 'vm'"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // External plugin `nai-hello` on PATH is dispatched by `naiv hello ...`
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
            stdout.contains("naiv"),
            "completion {shell} output missing 'naiv'"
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

    // 1. Seed a registered image via `images.json` is avoided; instead use `naiv image import-raw`?
    // Even simpler & zero external tool needed: seed a tiny raw file and call `nai-manager`'s
    // `import_raw_image` OR pre-populate a valid `images.json` before manager starts?
    // We can test `naiv daemon status -o json` and `naiv doctor -o json` right away!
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

    // 3. Register a demo base image by writing a valid raw file & running `naiv image import-raw`
    // (or `create` directly — note `create_vm` stores `image_id` without requiring `import_raw`!)
    // Let's import a real 4 MiB sparse raw image via `naiv image import-raw`? Better yet, test both
    // `naiv create` (uses image name) AND `naiv run -d` -> `ps` -> `logs` -> `inspect` -> `stop` -> `rm`!
    // First register image via UDS RPC so `naiv run demo:v1` finds it in `list_images`!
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

    // 4. `naiv run -d --name dev1 -m 4G -p 18080:8080 demo:v1`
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

    // 5. `naiv ps` (table & quiet & json)
    let ps_table = run_nai(&data_dir, &["ps", "-o", "table"]);
    assert!(ps_table.status.success());
    let ps_str = String::from_utf8_lossy(&ps_table.stdout);
    assert!(
        ps_str.contains("dev1") && ps_str.contains("running") && ps_str.contains("18080->8080")
    );

    let ps_q = run_nai(&data_dir, &["ps", "-q"]);
    assert_eq!(String::from_utf8_lossy(&ps_q.stdout).trim(), "dev1");

    // 6. Wait briefly for fake-vmm to write serial.log, then test `naiv logs --tail 2 dev1`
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
    assert!(!logs_str.contains("VMM stderr"));
    let vmm = run_nai(
        &data_dir,
        &["logs", "dev1", "--source", "vmm", "--tail", "2"],
    );
    assert!(vmm.status.success(), "{vmm:?}");
    assert_eq!(
        String::from_utf8_lossy(&vmm.stdout),
        "native \u{fffd} output\nVMM stderr\n"
    );
    assert!(
        !run_nai(&data_dir, &["logs", "dev1", "--source", "../other"])
            .status
            .success()
    );

    // Follow starts at a byte offset even when the initial log is not UTF-8.
    {
        use std::io::{BufRead, BufReader, Write};
        let mut stream =
            std::os::unix::net::UnixStream::connect(data_dir.join("nai.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(b"GET /v1/vms/dev1/logs?source=vmm&follow=true&tail=1 HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut lines = BufReader::new(stream).lines();
        let mut next_data = || {
            lines
                .by_ref()
                .map(Result::unwrap)
                .find(|line| line.starts_with("data:"))
                .unwrap()
        };
        assert!(next_data().contains("VMM stderr"));
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(data_dir.join("run/dev1/vmm.log"))
            .unwrap();
        log.write_all(b"live \xff output\n").unwrap();
        assert!(next_data().contains("live \u{fffd} output"));
    }

    // 7. `naiv inspect dev1` returns pure JSON (no RPC envelope!)
    let insp_out = run_nai(&data_dir, &["inspect", "dev1"]);
    assert!(insp_out.status.success());
    let insp_json: Value = serde_json::from_slice(&insp_out.stdout).unwrap();
    assert_eq!(insp_json["type"], "vm");
    assert_eq!(insp_json["record"]["vm_id"], "dev1");
    assert!(insp_json.get("result").is_none());

    // 8. Error path: `naiv rm dev1` while running must fail with non-zero exit code!
    let rm_running = run_nai(&data_dir, &["rm", "dev1"]);
    assert!(!rm_running.status.success());
    assert!(String::from_utf8_lossy(&rm_running.stderr).contains("running"));

    // Error path: `naiv inspect nonexistent` fails non-zero
    let insp_missing = run_nai(&data_dir, &["inspect", "nonexistent"]);
    assert!(!insp_missing.status.success());
    assert!(insp_missing.stdout.is_empty());

    // 9. `naiv stop dev1` -> hidden from `naiv ps`, visible in `naiv ps -a`
    let stop_out = run_nai(&data_dir, &["stop", "dev1", "-o", "table"]);
    assert!(stop_out.status.success());
    assert_eq!(String::from_utf8_lossy(&stop_out.stdout).trim(), "dev1");

    let ps_after = run_nai(&data_dir, &["ps", "-q"]);
    assert!(String::from_utf8_lossy(&ps_after.stdout).trim().is_empty());
    let ps_all = run_nai(&data_dir, &["ps", "-a", "-q"]);
    assert_eq!(String::from_utf8_lossy(&ps_all.stdout).trim(), "dev1");

    // 10. `naiv rm dev1`, `naiv rmi demo:v1`, `naiv volume rm cache-vol`
    assert!(run_nai(&data_dir, &["rm", "dev1"]).status.success());
    assert!(run_nai(&data_dir, &["rmi", "demo:v1"]).status.success());
    assert!(run_nai(&data_dir, &["volume", "rm", "cache-vol"])
        .status
        .success());

    // 11. `naiv system df` & `naiv snapshot prune --dry-run`
    let df_out = run_nai(&data_dir, &["system", "df", "-o", "json"]);
    assert!(df_out.status.success());
    let df_json: Value = serde_json::from_slice(&df_out.stdout).unwrap();
    assert_eq!(df_json["categories"].as_array().unwrap().len(), 5);

    let prune_out = run_nai(&data_dir, &["snapshot", "prune", "--dry-run", "-o", "json"]);
    assert!(prune_out.status.success());
    let prune_json: Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert_eq!(prune_json["dry_run"], true);

    // 12. `naiv daemon stop` cleanly shuts down nai-manager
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
                "machine_type": "vmapple-v1",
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
    let dir = nai.parent().expect("naiv bin dir");
    for cand in [
        dir.join("nai-agent"),
        dir.parent().unwrap().join("nai-agent"),
    ] {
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

os.write(0,b"READY")
assert os.read(0,2)==b"GO"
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
    bad_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"wrong\n")
        .unwrap();
    let bad_out = bad_child.wait_with_output().unwrap();
    assert!(!bad_out.status.success());

    // Valid password succeeds and writes config.json with 0600 permissions
    let mut ok_child = Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "login",
            &reg_url,
            "-u",
            "alice",
            "--password-stdin",
            "-o",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ok_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"pw123\n")
        .unwrap();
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

    // 3. `naiv tag` & `naiv image tag`
    let tag1 = run_nai(
        &data_dir,
        &["tag", "demo:v1", "registry.example.com/nai/demo:v1"],
    );
    assert!(
        tag1.status.success(),
        "tag stderr: {}",
        String::from_utf8_lossy(&tag1.stderr)
    );
    let tag2 = run_nai(&data_dir, &["image", "tag", "demo:v1", "alias-v1"]);
    assert!(tag2.status.success());

    // 4. Start detached VM `dev1`
    let run_out = run_nai(&data_dir, &["run", "-d", "--name", "dev1", "demo:v1"]);
    assert!(
        run_out.status.success(),
        "run stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    // Wait for dial + ctrl sockets to bind
    let dial_sock = data_dir.join("run/dev1/vm-dev1.dial.sock");
    let ctrl_sock = data_dir.join("run/dev1/vm-dev1.ctrl.sock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (!dial_sock.exists() || !ctrl_sock.exists()) {
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(dial_sock.exists() && ctrl_sock.exists());

    // 5. `naiv exec` piped stdin/stdout/stderr, env, workdir, AND exact non-zero exit code 42!
    let mut exec_child = Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "exec",
            "-i",
            "-e",
            "MY_VAR=hello42",
            "-w",
            tmp.path().to_str().unwrap(),
            "dev1",
            "--",
            "/bin/sh",
            "-c",
            "read inp; echo \"out:$MY_VAR:$inp:$(pwd)\"; echo \"err:$inp\" >&2; exit 42",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    exec_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"ping\n")
        .unwrap();
    let exec_out = exec_child.wait_with_output().unwrap();
    assert_eq!(
        exec_out.status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&exec_out.stdout);
    let stderr_str = String::from_utf8_lossy(&exec_out.stderr);
    assert!(
        stdout_str.contains("out:hello42:ping:"),
        "stdout: {stdout_str}"
    );
    assert_eq!(
        stderr_str, "err:ping\n",
        "stderr should have zero extra CLI noise"
    );

    // 6. `naiv exec -t` allocates a real PTY inside guest
    let pty_out = run_nai(
        &data_dir,
        &["exec", "-t", "dev1", "--", "/bin/sh", "-c", "tty"],
    );
    assert!(
        pty_out.status.success(),
        "pty stderr: {}",
        String::from_utf8_lossy(&pty_out.stderr)
    );
    let pty_str = String::from_utf8_lossy(&pty_out.stdout);
    assert!(
        pty_str.contains("/dev/ttys") || pty_str.contains("/dev/pts"),
        "pty: {pty_str}"
    );

    // 7. `naiv cp` upload file (rename + into dir) & directory, then download file & directory!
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
    assert!(
        up1.status.success(),
        "cp up file stderr: {}",
        String::from_utf8_lossy(&up1.stderr)
    );
    assert_eq!(
        std::fs::read(guest_root.join("renamed.txt")).unwrap(),
        b"hello-upload"
    );

    // Upload directory into non-existent destination name (rename dir)
    let up2 = run_nai(
        &data_dir,
        &[
            "cp",
            host_src.join("subdir").to_str().unwrap(),
            &format!("dev1:{}/renamed-dir", guest_root.display()),
        ],
    );
    assert!(
        up2.status.success(),
        "cp up dir stderr: {}",
        String::from_utf8_lossy(&up2.stderr)
    );
    assert_eq!(
        std::fs::read(guest_root.join("renamed-dir/nested.txt")).unwrap(),
        b"nested-data"
    );

    // Download file with rename
    let dl1 = run_nai(
        &data_dir,
        &[
            "cp",
            &format!("dev1:{}/renamed.txt", guest_root.display()),
            host_dl.join("pulled.txt").to_str().unwrap(),
        ],
    );
    assert!(
        dl1.status.success(),
        "cp dl file stderr: {}",
        String::from_utf8_lossy(&dl1.stderr)
    );
    assert_eq!(
        std::fs::read(host_dl.join("pulled.txt")).unwrap(),
        b"hello-upload"
    );

    // Download directory into new host directory name
    let dl2 = run_nai(
        &data_dir,
        &[
            "cp",
            &format!("dev1:{}/renamed-dir", guest_root.display()),
            host_dl.join("pulled-dir").to_str().unwrap(),
        ],
    );
    assert!(
        dl2.status.success(),
        "cp dl dir stderr: {}",
        String::from_utf8_lossy(&dl2.stderr)
    );
    assert_eq!(
        std::fs::read(host_dl.join("pulled-dir/nested.txt")).unwrap(),
        b"nested-data"
    );

    // 8. `naiv pause dev1` -> `ps` shows paused -> `naiv resume dev1` -> `ps` shows running
    let pause = run_nai(&data_dir, &["pause", "dev1", "-o", "json"]);
    assert!(
        pause.status.success(),
        "pause stderr: {}",
        String::from_utf8_lossy(&pause.stderr)
    );
    let pause_json: Value = serde_json::from_slice(&pause.stdout).unwrap();
    assert_eq!(pause_json["state"], "paused");

    let resume = run_nai(&data_dir, &["resume", "dev1", "-o", "json"]);
    assert!(
        resume.status.success(),
        "resume stderr: {}",
        String::from_utf8_lossy(&resume.stderr)
    );
    let resume_json: Value = serde_json::from_slice(&resume.stdout).unwrap();
    assert_eq!(resume_json["state"], "running");

    // 9. `naiv run --rm demo:v1 -- /bin/sh -c 'echo ephemeral; exit 7'` runs command, returns 7, AND auto-removes VM!
    let eph = run_nai(
        &data_dir,
        &[
            "run",
            "--rm",
            "--name",
            "eph1",
            "demo:v1",
            "--",
            "/bin/sh",
            "-c",
            "echo ephemeral; exit 7",
        ],
    );
    assert_eq!(eph.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&eph.stdout), "ephemeral\n");
    let ps_after = run_nai(&data_dir, &["ps", "-a", "-o", "json"]);
    let ps_val: Value = serde_json::from_slice(&ps_after.stdout).unwrap();
    assert!(
        !ps_val
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["vm_id"] == "eph1"),
        "--rm must remove VM after command finishes: {ps_val}"
    );

    // 10. Graceful `naiv stop dev1` triggers `nai-agent` `poweroff` (writes poweroff.marker -> exits fake VMM cleanly!)
    assert!(!poweroff_marker.exists());
    let stop = run_nai(&data_dir, &["stop", "dev1", "-t", "5", "-o", "json"]);
    assert!(
        stop.status.success(),
        "stop stderr: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let stop_json: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_json["state"], "stopped");
    assert!(
        poweroff_marker.exists(),
        "graceful stop should invoke nai-agent poweroff before falling back to VMM shutdown"
    );
}

/// Create a fake VMM supporting GUI control RPCs (`display_*`, `screenshot`, `input_*`,
/// `camera_*`, `record_*`), live `serial.log`, and `dial.sock` forwarding to a local echo port.
fn create_milestone3a_fake_vmm(dir: &Path, echo_port: u16) -> PathBuf {
    let path = dir.join("fake-vmm-m3a.py");
    let script = format!(
        r#"#!/usr/bin/env python3
import base64, json, os, signal, socket, sys, threading, time

args = sys.argv[1:]
run_dir = ""
i = 0
while i < len(args):
    if args[i] == "--run-dir" and i + 1 < len(args):
        run_dir = args[i + 1]
        i += 2
    else:
        i += 1

os.write(0,b"READY")
assert os.read(0,2)==b"GO"
os.makedirs(run_dir, exist_ok=True)
vm_id = os.path.basename(run_dir.rstrip("/"))
serial_path = os.path.join(run_dir, "serial.log")
with open(serial_path, "wb") as f:
    f.write(b"m3a-boot-line-1\n")

ctrl_path = os.path.join(run_dir, f"vm-{{vm_id}}.ctrl.sock")
dial_path = os.path.join(run_dir, f"vm-{{vm_id}}.dial.sock")
for p in (ctrl_path, dial_path):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass

stop_evt = threading.Event()
def on_term(_sig, _frm):
    stop_evt.set()
signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)

state = {{
    "paused": False,
    "width": 1920,
    "height": 1080,
    "camera": None,
    "recording": False,
    "record_output": None,
    "inputs": [],
}}
FAKE_PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\nFAKE_PNG_DATA").decode()

def pump(src, dst):
    try:
        while True:
            buf = src.recv(16384)
            if not buf:
                break
            dst.sendall(buf)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle_dial(conn):
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        line, rest = data.split(b"\n", 1)
        if not line.decode().strip():
            conn.sendall(b"ERR bad syntax\n")
            return
        upstream = socket.create_connection(("127.0.0.1", {echo_port}), timeout=5.0)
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
            p = req.get("params") or {{}}
            rid = req.get("id", 1)
            if m == "status":
                res = {{"id": rid, "result": {{"running": True, "paused": state["paused"]}}}}
            elif m == "display_info":
                res = {{"id": rid, "result": {{"width": state["width"], "height": state["height"], "scale": 2}}}}
            elif m == "display_resize":
                state["width"] = p.get("width", state["width"])
                state["height"] = p.get("height", state["height"])
                res = {{"id": rid, "result": {{"width": state["width"], "height": state["height"]}}}}
            elif m == "screenshot":
                out_path = p.get("path")
                if out_path:
                    with open(out_path, "wb") as f:
                        f.write(base64.b64decode(FAKE_PNG_B64))
                res = {{"id": rid, "result": {{"width": state["width"], "height": state["height"], "path": out_path}}}}
            elif m and m.startswith("input_"):
                state["inputs"].append({{"method": m, "params": p}})
                res = {{"id": rid, "result": {{"ok": True, "method": m}}}}
            elif m == "camera_status":
                res = {{"id": rid, "result": {{"active": state["camera"] is not None, "source": state["camera"]}}}}
            elif m in ("camera_attach", "camera_set", "camera_set_label"):
                state["camera"] = p
                res = {{"id": rid, "result": {{"active": True, "source": p}}}}
            elif m in ("camera_detach", "camera_clear"):
                state["camera"] = None
                res = {{"id": rid, "result": {{"active": False}}}}
            elif m == "record_start":
                state["recording"] = True
                state["record_output"] = p.get("output")
                res = {{"id": rid, "result": {{"recording": True, "output": state["record_output"]}}}}
            elif m == "record_status":
                res = {{"id": rid, "result": {{"recording": state["recording"], "output": state["record_output"]}}}}
            elif m == "record_stop":
                state["recording"] = False
                res = {{"id": rid, "result": {{"recording": False, "output": state["record_output"]}}}}
            elif m == "shutdown":
                res = {{"id": rid, "result": {{"ok": True}}}}
                stop_evt.set()
            else:
                res = {{"id": rid, "error": {{"code": -32601, "message": f"unknown {{m}}"}}}}
            c.sendall((json.dumps(res) + "\n").encode())
        except Exception:
            pass
        finally:
            c.close()
    srv.close()

threading.Thread(target=serve_dial, daemon=True).start()
threading.Thread(target=serve_ctrl, daemon=True).start()

while not stop_evt.is_set():
    time.sleep(0.05)
"#,
        echo_port = echo_port,
    );
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

async fn http_request_uds(
    sock: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(sock).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            b.len()
        ));
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(b).await.unwrap();
    } else {
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

async fn open_ws_uds(
    sock: &Path,
    path: &str,
) -> tokio_tungstenite::WebSocketStream<tokio::net::UnixStream> {
    let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
    let url = format!("ws://localhost{path}");
    let (ws, resp) = tokio_tungstenite::client_async(url, stream)
        .await
        .expect("WS handshake failed");
    assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    ws
}

#[test]
fn milestone3a_single_socket_http_sse_ws_tasks_gui_e2e() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    // Start local TCP echo server that our fake VMM's dial.sock proxies to.
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in echo_listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]);
                }
            });
        }
    });

    let fake_vmm = create_milestone3a_fake_vmm(tmp.path(), echo_port);
    let _mgr = spawn_manager(&data_dir, &fake_vmm);

    // 1. Verify `~/.nai/nai.sock` exists with strict 0600 permissions.
    let api_sock = data_dir.join("nai.sock");
    assert!(api_sock.exists(), "nai.sock must exist");
    let mode = std::fs::metadata(&api_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "nai.sock must be mode 0600, got {:o}", mode);

    // 2. REMOVE legacy `manager.sock` to prove CLI converges 100% onto `nai.sock`!
    let legacy_sock = data_dir.join("manager.sock");
    let _ = std::fs::remove_file(&legacy_sock);
    assert!(!legacy_sock.exists());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // 3. System endpoints via HTTP/1.1 & CLI (`--socket` flag tested too!).
    let (status, info_body) =
        rt.block_on(http_request_uds(&api_sock, "GET", "/v1/system/info", None));
    assert_eq!(status, 200);
    let info_json: Value = serde_json::from_str(&info_body).unwrap();
    assert!(info_json["pid"].as_u64().unwrap() > 0);

    let (status, doc_body) = rt.block_on(http_request_uds(
        &api_sock,
        "GET",
        "/v1/system/doctor",
        None,
    ));
    assert_eq!(status, 200);
    let doc_json: Value = serde_json::from_str(&doc_body).unwrap();
    assert!(doc_json["checks"].as_array().unwrap().len() >= 2);

    let cli_info = Command::new(nai_bin())
        .env("NAI_NO_AUTOSTART", "1")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--socket")
        .arg(&api_sock)
        .args(["system", "info", "-o", "json"])
        .output()
        .unwrap();
    assert!(cli_info.status.success());
    let cli_info_json: Value = serde_json::from_slice(&cli_info.stdout).unwrap();
    assert_eq!(cli_info_json["manager_running"], true);

    // 4. SSE event bus (`GET /v1/events`) receives live `volume.created` event with monotonic seq.
    rt.block_on(async {
        let mut sse_stream = tokio::net::UnixStream::connect(&api_sock).await.unwrap();
        sse_stream
            .write_all(
                b"GET /v1/events?resource_type=volume HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n",
            )
            .await
            .unwrap();
        let mut reader = BufReader::new(sse_stream);
        let mut line = String::new();
        // Skip HTTP response headers until blank line
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        // Trigger a volume creation through the CLI (over nai.sock!)
        let data_dir_clone = data_dir.clone();
        let create_task = tokio::task::spawn_blocking(move || {
            let out = run_nai(
                &data_dir_clone,
                &["volume", "create", "ev-vol", "--size", "4K", "--format", "raw", "-o", "json"],
            );
            assert!(out.status.success(), "volume create stderr: {}", String::from_utf8_lossy(&out.stderr));
        });

        let mut saw_volume_event = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
                .await
                .expect("timed out waiting for SSE volume event")
                .unwrap();
            if n == 0 {
                break;
            }
            if let Some(payload) = line.strip_prefix("data: ") {
                if let Ok(ev) = serde_json::from_str::<Value>(payload.trim()) {
                    if ev["resource_type"] == "volume" && ev["resource_id"] == "ev-vol" {
                        assert!(ev["seq"].as_u64().unwrap() >= 1);
                        saw_volume_event = true;
                        break;
                    }
                }
            }
        }
        create_task.await.unwrap();
        assert!(saw_volume_event, "expected real-time volume event over GET /v1/events SSE");
    });

    // 5. Percent-encoded OCI image names (`registry.example.com/nai/demo:v1`) via POST /v1/images/register & CLI.
    let img_dir = data_dir.join("images").join("demo");
    std::fs::create_dir_all(&img_dir).unwrap();
    let base_obd = img_dir.join("base.obd");
    std::fs::write(&base_obd, b"mock-obd-3a").unwrap();
    let reg_rec = nai_protocol::ImageRecord {
        content_version: None,
        name: "registry.example.com/nai/demo:v1".to_string(),
        backend: nai_protocol::DiskBackendKind::OverlayBd,
        root_path: base_obd.clone(),
        layers: vec![base_obd.clone()],
        layer_refs: Vec::new(),
        aux_path: None,
        aux_digest: None,
        storage_block_size: None,
        storage_prefetch: None,
        startup_manifest_path: None,
        startup_manifest_digest: None,
        kernel_path: None,
        lineage: Default::default(),
        ecid: None,
        boot_args: None,
        oci_reference: Some("registry.example.com/nai/demo:v1".to_string()),
        oci_digest: None,
        devices: Default::default(),
        kind: Default::default(),
        rootfs_fs: Default::default(),
        machine_type: Default::default(),
        runtime_config: Default::default(),
        recommend: None,
        warm_snapshot_id: None,
        build_provenance: None,
        virtual_size: 4096,
        created_at_unix_ms: 1_700_000_000_000,
    };
    let reg_body = serde_json::to_vec(&reg_rec).unwrap();
    let (status, reg_resp) = rt.block_on(http_request_uds(
        &api_sock,
        "POST",
        "/v1/images/register",
        Some(&reg_body),
    ));
    assert!(
        status == 200 || status == 201,
        "register status={status} body={reg_resp}"
    );

    let img_insp = run_nai(
        &data_dir,
        &[
            "image",
            "inspect",
            "registry.example.com/nai/demo:v1",
            "-o",
            "json",
        ],
    );
    assert!(
        img_insp.status.success(),
        "image inspect stderr: {}",
        String::from_utf8_lossy(&img_insp.stderr)
    );
    let img_insp_json: Value = serde_json::from_slice(&img_insp.stdout).unwrap();
    assert_eq!(
        img_insp_json["image_id"],
        "registry.example.com/nai/demo:v1"
    );

    // 6. Async background task + SSE (`naiv image import-raw` -> 202 TaskAccepted -> SSE -> Completed -> `naiv task ls`).
    let raw_file = tmp.path().join("tiny.raw");
    std::fs::write(&raw_file, vec![0u8; 64 * 1024]).unwrap();
    let imp_out = run_nai(
        &data_dir,
        &[
            "image",
            "import-raw",
            "imported-raw",
            raw_file.to_str().unwrap(),
            "-o",
            "json",
        ],
    );
    assert!(
        imp_out.status.success(),
        "import-raw stderr: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    let tasks_out = run_nai(&data_dir, &["task", "ls", "-o", "json"]);
    assert!(tasks_out.status.success());
    let tasks_json: Value = serde_json::from_slice(&tasks_out.stdout).unwrap();
    let arr = tasks_json.as_array().unwrap();
    assert!(
        !arr.is_empty(),
        "expected at least one completed task in `naiv task ls`"
    );
    let task_id = arr[0]["task_id"].as_str().unwrap().to_string();
    assert_eq!(arr[0]["status"], "completed");

    let task_insp = run_nai(&data_dir, &["task", "inspect", &task_id, "-o", "json"]);
    assert!(task_insp.status.success());
    let task_insp_json: Value = serde_json::from_slice(&task_insp.stdout).unwrap();
    assert_eq!(task_insp_json["task_id"], task_id);

    // 7. Start VM `dev3a` via `naiv run -d` and verify:
    //    (a) GUI proxy endpoints via `naiv gui ...`
    //    (b) SSE live logs (`GET /v1/vms/dev3a/logs?follow=true`)
    //    (c) SSE live stats (`GET /v1/vms/dev3a/stats`)
    //    (d) WS `/v1/vms/dev3a/console`
    //    (e) WS `/v1/vms/dev3a/tunnel?port=<echo_port>`
    let run_out = run_nai(
        &data_dir,
        &[
            "run",
            "-d",
            "--name",
            "dev3a",
            "registry.example.com/nai/demo:v1",
            "-o",
            "json",
        ],
    );
    assert!(
        run_out.status.success(),
        "run stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    // Wait for fake VMM sockets to be ready
    let ctrl_sock = data_dir.join("run/dev3a/vm-dev3a.ctrl.sock");
    let dial_sock = data_dir.join("run/dev3a/vm-dev3a.dial.sock");
    let serial_log = data_dir.join("run/dev3a/serial.log");
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < wait_deadline {
        if ctrl_sock.exists() && dial_sock.exists() && serial_log.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(ctrl_sock.exists() && dial_sock.exists());

    // (a) GUI proxy routes via CLI
    let disp = run_nai(&data_dir, &["gui", "display", "dev3a", "-o", "json"]);
    assert!(
        disp.status.success(),
        "display stderr: {}",
        String::from_utf8_lossy(&disp.stderr)
    );
    let disp_json: Value = serde_json::from_slice(&disp.stdout).unwrap();
    assert_eq!(disp_json["width"], 1920);

    let resz = run_nai(
        &data_dir,
        &[
            "gui", "resize", "dev3a", "--width", "1280", "--height", "720", "-o", "json",
        ],
    );
    assert!(
        resz.status.success(),
        "resize stderr: {}",
        String::from_utf8_lossy(&resz.stderr)
    );
    let resz_json: Value = serde_json::from_slice(&resz.stdout).unwrap();
    assert_eq!(resz_json["width"], 1280);
    assert_eq!(resz_json["height"], 720);

    let shot_path = tmp.path().join("shot.png");
    let shot = run_nai(
        &data_dir,
        &["gui", "screenshot", "dev3a", shot_path.to_str().unwrap()],
    );
    assert!(
        shot.status.success(),
        "screenshot stderr: {}",
        String::from_utf8_lossy(&shot.stderr)
    );
    let shot_bytes = std::fs::read(&shot_path).unwrap();
    assert!(
        shot_bytes.starts_with(b"\x89PNG"),
        "expected PNG header, got {:?}",
        &shot_bytes[..shot_bytes.len().min(8)]
    );

    let inp = run_nai(
        &data_dir,
        &["gui", "input", "dev3a", "text", "hello-gui", "-o", "json"],
    );
    assert!(
        inp.status.success(),
        "input stderr: {}",
        String::from_utf8_lossy(&inp.stderr)
    );

    let cam_set = run_nai(
        &data_dir,
        &[
            "gui",
            "camera",
            "dev3a",
            "attach",
            "test-pattern",
            "-o",
            "json",
        ],
    );
    assert!(
        cam_set.status.success(),
        "camera attach stderr: {}",
        String::from_utf8_lossy(&cam_set.stderr)
    );
    let cam_st = run_nai(
        &data_dir,
        &["gui", "camera", "dev3a", "status", "-o", "json"],
    );
    assert!(cam_st.status.success());
    let cam_st_json: Value = serde_json::from_slice(&cam_st.stdout).unwrap();
    assert_eq!(cam_st_json["active"], true);
    let cam_clr = run_nai(
        &data_dir,
        &["gui", "camera", "dev3a", "detach", "-o", "json"],
    );
    assert!(cam_clr.status.success());

    let rec_path = tmp.path().join("rec.mp4");
    let rec_start = run_nai(
        &data_dir,
        &["gui", "record", "dev3a", rec_path.to_str().unwrap(), "-d"],
    );
    assert!(
        rec_start.status.success(),
        "record start stderr: {}",
        String::from_utf8_lossy(&rec_start.stderr)
    );
    let rec_st = run_nai(
        &data_dir,
        &["gui", "record", "status", "dev3a", "-o", "json"],
    );
    assert!(rec_st.status.success());
    let rec_st_json: Value = serde_json::from_slice(&rec_st.stdout).unwrap();
    assert_eq!(rec_st_json["recording"], true);
    let rec_stop = run_nai(&data_dir, &["gui", "record", "stop", "dev3a", "-o", "json"]);
    assert!(rec_stop.status.success());

    // (b) SSE live logs + (c) SSE live stats + (d) WS console + (e) WS tunnel
    rt.block_on(async {
        // (b) SSE live logs
        let mut log_stream = tokio::net::UnixStream::connect(&api_sock).await.unwrap();
        log_stream
            .write_all(b"GET /v1/vms/dev3a/logs?follow=true HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut log_reader = BufReader::new(log_stream);
        let mut line = String::new();
        loop {
            line.clear();
            log_reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        // Append a new live line to serial.log
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&serial_log)
                .unwrap();
            writeln!(f, "live-sse-line-3a").unwrap();
        }
        let mut saw_live_log = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < dl {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), log_reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            if line.contains("live-sse-line-3a") {
                saw_live_log = true;
                break;
            }
        }
        assert!(saw_live_log, "expected live SSE log line");

        // (c) SSE live stats (`GET /v1/vms/dev3a/stats`)
        let mut stats_stream = tokio::net::UnixStream::connect(&api_sock).await.unwrap();
        stats_stream
            .write_all(b"GET /v1/vms/dev3a/stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut stats_reader = BufReader::new(stats_stream);
        loop {
            line.clear();
            stats_reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        let mut saw_stats = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < dl {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(3), stats_reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            if let Some(payload) = line.strip_prefix("data: ") {
                if let Ok(sample) = serde_json::from_str::<Value>(payload.trim()) {
                    if sample["memory"]["allocated_bytes"].as_u64().unwrap_or(0) > 0 {
                        saw_stats = true;
                        break;
                    }
                }
            }
        }
        assert!(
            saw_stats,
            "expected VmMetricsSample from GET /v1/vms/dev3a/stats"
        );

        // (d) WebSocket `/v1/vms/dev3a/console`
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMessage;

        let mut ws_console = open_ws_uds(&api_sock, "/v1/vms/dev3a/console").await;
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&serial_log)
                .unwrap();
            writeln!(f, "ws-console-marker").unwrap();
        }
        let mut collected = String::new();
        let dl = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < dl && !collected.contains("ws-console-marker") {
            match tokio::time::timeout(Duration::from_secs(2), ws_console.next()).await {
                Ok(Some(Ok(WsMessage::Binary(b)))) => {
                    collected.push_str(&String::from_utf8_lossy(&b));
                }
                Ok(Some(Ok(WsMessage::Text(t)))) => {
                    collected.push_str(t.as_str());
                }
                _ => break,
            }
        }
        assert!(
            collected.contains("ws-console-marker"),
            "expected ws-console-marker from WS /console, got: {collected:?}"
        );

        // (e) WebSocket `/v1/vms/dev3a/tunnel?port=<echo_port>`
        let mut ws_tunnel =
            open_ws_uds(&api_sock, &format!("/v1/vms/dev3a/tunnel?port={echo_port}")).await;
        ws_tunnel
            .send(WsMessage::Binary(b"ping-tunnel-3a".to_vec().into()))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(4), ws_tunnel.next())
            .await
            .expect("WS tunnel reply timeout")
            .expect("WS tunnel closed early")
            .unwrap();
        assert_eq!(reply, WsMessage::Binary(b"ping-tunnel-3a".to_vec().into()));
    });

    // 8. Snapshot DAG (`naiv snapshot ls`, `naiv snapshot tree`) & async promote (`Sealed` -> `Committed`).
    let snap_dir = data_dir.join("snapshots").join("snap-3a");
    std::fs::create_dir_all(&snap_dir).unwrap();
    std::fs::write(snap_dir.join("ram.base"), vec![0x42u8; 4096]).unwrap();
    std::fs::write(snap_dir.join("disk.obd"), b"mock-disk-layer").unwrap();
    std::fs::write(snap_dir.join("vmstate.bin"), b"NAIVMS01mock").unwrap();
    let manifest = nai_protocol::SnapshotManifest {
        image: None,
        balloon: true,
        machine: nai_protocol::MachineConfig::VmappleV1 {
            firmware_path: Default::default(),
            boot_args: None,
            ecid: None,
            assets: Default::default(),
        },
        warm_version: None,
        schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
        network_interfaces: nai_protocol::default_network_interfaces(),
        snapshot_id: "snap-3a".to_string(),
        name: "snap-3a".to_string(),
        parent_id: None,
        layer_depth: 0,
        commit_state: nai_protocol::SnapshotCommitMode::Sealed,
        published: true,
        durable: false,
        boot_session_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
        created_at_unix_ms: 1_700_000_000_000,
        devices: nai_protocol::Devices::desktop(),
        cpus: 4,
        memory_bytes: 4096 * 1024 * 1024,
        page_size: nai_protocol::APPLE_SILICON_PAGE_SIZE,
        ram_file: "ram.base".to_string(),
        ranges_file: None,
        aux_file: None,
        vmstate_file: "vmstate.bin".to_string(),
        disk_artifact: nai_protocol::DiskSnapshotArtifact {
            backend: nai_protocol::DiskBackendKind::OverlayBd,
            relative_path: "disk.obd".to_string(),
            virtual_size: 4096,
            logical_block_size: 4096,
            sha256: None,
            base_lower_layers: vec![],
        },
        sha256_digests: std::collections::BTreeMap::new(),
        data_disks: vec![],
        mount_slots: vec![],
        host_abi: Some(nai_protocol::current_host_abi()),
        kernel_digest: None,
        // Freeze the same tool bundle the manager resolved for the source VM.
        tools_digest: serde_json::from_slice::<nai_protocol::LaunchConfig>(
            &std::fs::read(data_dir.join("run/dev3a/config.json")).unwrap(),
        )
        .unwrap()
        .runtime
        .tools_digest,
        dax: None,
        machine_type: Default::default(),
    };
    std::fs::write(
        snap_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(
        snap_dir.join("state.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "mode": "sealed",
            "published_at_unix": 1_700_000_000u64,
        }))
        .unwrap(),
    )
    .unwrap();

    let snap_ls = run_nai(&data_dir, &["snapshot", "ls", "-o", "json"]);
    assert!(
        snap_ls.status.success(),
        "snapshot ls stderr: {}",
        String::from_utf8_lossy(&snap_ls.stderr)
    );
    let snap_ls_json: Value = serde_json::from_slice(&snap_ls.stdout).unwrap();
    assert_eq!(snap_ls_json[0]["snapshot_id"], "snap-3a");
    assert_eq!(snap_ls_json[0]["commit_state"], "sealed");
    assert_eq!(snap_ls_json[0]["durable"], false);

    let snap_tree = run_nai(&data_dir, &["snapshot", "tree", "-o", "json"]);
    assert!(snap_tree.status.success());
    let snap_tree_json: Value = serde_json::from_slice(&snap_tree.stdout).unwrap();
    assert_eq!(snap_tree_json["snapshots"].as_array().unwrap().len(), 1);

    let snap_prom = run_nai(&data_dir, &["snapshot", "promote", "snap-3a", "-o", "json"]);
    assert!(
        snap_prom.status.success(),
        "snapshot promote stderr: {}",
        String::from_utf8_lossy(&snap_prom.stderr)
    );

    let snap_ls2 = run_nai(&data_dir, &["snapshot", "ls", "-o", "json"]);
    assert!(snap_ls2.status.success());
    let snap_ls2_json: Value = serde_json::from_slice(&snap_ls2.stdout).unwrap();
    assert_eq!(snap_ls2_json[0]["commit_state"], "committed");
    assert_eq!(snap_ls2_json[0]["durable"], true);
    assert_eq!(
        snap_ls2_json[0]["host_abi"],
        nai_protocol::current_host_abi()
    );

    // 8b. A registration cannot attach an unrelated snapshot to an image.
    // Both automatic and forced cold runs must start without a parent.
    let warm_img_disk = data_dir.join("warm-tpl.obd");
    std::fs::write(&warm_img_disk, b"mock-warm-tpl-obd").unwrap();
    let warm_rec = nai_protocol::ImageRecord {
        content_version: None,
        name: "warm-tpl:v1".to_string(),
        backend: nai_protocol::DiskBackendKind::OverlayBd,
        root_path: warm_img_disk.clone(),
        layers: vec![warm_img_disk],
        layer_refs: vec![],
        aux_path: None,
        aux_digest: None,
        storage_block_size: None,
        storage_prefetch: None,
        startup_manifest_path: None,
        startup_manifest_digest: None,
        ecid: None,
        kernel_path: None,
        lineage: Default::default(),
        boot_args: None,
        oci_reference: None,
        oci_digest: None,
        devices: nai_protocol::Devices::desktop(),
        kind: nai_protocol::ImageKind::System,
        rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
        machine_type: nai_protocol::MachineType::VmappleV1,
        runtime_config: Default::default(),
        recommend: None,
        warm_snapshot_id: Some("snap-3a".to_string()),
        build_provenance: None,
        virtual_size: 4096,
        created_at_unix_ms: 1_700_000_000_000,
    };
    let reg_status = rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::UnixStream::connect(&api_sock).await.unwrap();
        let body = serde_json::to_vec(&warm_rec).unwrap();
        let req = format!(
            "POST /v1/images/register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(&body).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        resp
    });
    assert!(
        reg_status.contains("201") || reg_status.contains("200"),
        "register warm-tpl:v1 failed: {reg_status}"
    );

    let run_warm = run_nai(
        &data_dir,
        &[
            "run",
            "-d",
            "--name",
            "vm-warm-auto",
            "warm-tpl:v1",
            "-o",
            "json",
        ],
    );
    assert!(
        run_warm.status.success(),
        "naiv run warm-tpl:v1 failed: {}",
        String::from_utf8_lossy(&run_warm.stderr)
    );
    let run_warm_json: Value = serde_json::from_slice(&run_warm.stdout).unwrap();
    assert!(run_warm_json["parent_snapshot"].is_null());
    assert_eq!(run_warm_json["image_id"], "warm-tpl:v1");
    assert_eq!(
        run_warm_json["devices"],
        serde_json::json!(nai_protocol::Devices::desktop())
    );

    let run_cold = run_nai(
        &data_dir,
        &[
            "run",
            "-d",
            "--cold",
            "--name",
            "vm-cold-explicit",
            "warm-tpl:v1",
            "-o",
            "json",
        ],
    );
    assert!(
        run_cold.status.success(),
        "naiv run --cold warm-tpl:v1 failed: {}",
        String::from_utf8_lossy(&run_cold.stderr)
    );
    let run_cold_json: Value = serde_json::from_slice(&run_cold.stdout).unwrap();
    assert!(
        run_cold_json["parent_snapshot"].is_null(),
        "--cold must bypass warm_snapshot_id, got: {run_cold_json}"
    );
    assert_eq!(run_cold_json["image_id"], "warm-tpl:v1");

    // 9. Graceful daemon shutdown via `POST /v1/daemon/shutdown` over `nai.sock` (still without `manager.sock`!).
    let d_stop = run_nai(&data_dir, &["daemon", "stop", "-o", "json"]);
    assert!(
        d_stop.status.success(),
        "daemon stop stderr: {}",
        String::from_utf8_lossy(&d_stop.stderr)
    );
    let d_stop_json: Value = serde_json::from_slice(&d_stop.stdout).unwrap();
    assert_eq!(d_stop_json["stopped"], true);
}
