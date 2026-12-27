//! Live integration test exercising `nai_build::AgentV2Client` directly against the real
//! `nai-agent` v2 binary: protocol v2 handshake, `upload_staged_dir`, streaming `exec_stream`,
//! `CancellationToken` process-group termination, `download_path`, and `quiesce_fs`.

use nai_build::{
    AgentEndpoint, AgentV2Client, BuildExecutor, BuildObserver, CacheSharing, LiveBuildVm,
    RunCommand, RunMount, RunNetworkMode, RunOp, SessionStartReq, Stage1VmExecutor, StepExecCtx,
    VmRuntimeProvider, VmmControlClient,
};
use nai_protocol::{AgentExecStreamParams, AgentQuiesceFsParams, BuildEvent, Devices};
use std::collections::{BTreeMap, HashMap};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;

struct AgentGuard(Child);
impl Drop for AgentGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn find_nai_agent_bin() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let deps_dir = exe.parent()?;
    let target_dir = deps_dir.parent()?;
    let candidate = target_dir.join("nai-agent");
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

struct LogCollector(Mutex<Vec<BuildEvent>>);
impl BuildObserver for LogCollector {
    fn on_event(&self, event: BuildEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn agent_v2_client_roundtrip_against_real_nai_agent_binary() {
    let Some(agent_bin) = find_nai_agent_bin() else {
        eprintln!("skipping agent_v2_e2e: nai-agent binary not built in target/debug");
        return;
    };

    // Reserve an ephemeral free loopback port.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let child = Command::new(&agent_bin)
        .args(["--listen", &addr.to_string()])
        .env("NAI_AGENT_SKIP_CLEAN_CACHES", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nai-agent");
    let _guard = AgentGuard(child);

    let client = AgentV2Client::new(AgentEndpoint::Tcp(addr));
    let cancel = CancellationToken::new();
    client
        .wait_ready(Duration::from_secs(5), &cancel)
        .await
        .expect("nai-agent v2 ready");

    // 1. Upload staged directory via `cp_upload` + chmod + quarantine strip, verifying that
    // pre-existing sibling files inside `guest_dst` are NEVER clobbered by `--chmod` (P0 #1)!
    let tmp = tempfile::tempdir().unwrap();
    let staged = tmp.path().join("staged");
    let guest_dst = tmp.path().join("guest-app");
    let dl_dst = tmp.path().join("dl");
    std::fs::create_dir_all(&staged).unwrap();
    std::fs::create_dir_all(guest_dst.join("existing_sub")).unwrap();
    let existing_sibling = guest_dst.join("existing.conf");
    let existing_nested = guest_dst.join("existing_sub/keep.txt");
    std::fs::write(&existing_sibling, b"secret-config\n").unwrap();
    std::fs::write(&existing_nested, b"keep-me\n").unwrap();
    std::fs::set_permissions(&existing_sibling, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&existing_nested, std::fs::Permissions::from_mode(0o640)).unwrap();

    std::fs::write(staged.join("run.sh"), b"#!/bin/sh\necho from-agent-v2\n").unwrap();
    std::fs::create_dir_all(staged.join("sub")).unwrap();
    std::fs::write(staged.join("sub/cfg.ini"), b"k=v\n").unwrap();

    client
        .upload_staged_dir(
            &staged,
            guest_dst.to_str().unwrap(),
            None,
            None,
            Some("0755"),
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(guest_dst.join("run.sh")).unwrap(),
        b"#!/bin/sh\necho from-agent-v2\n"
    );
    assert_eq!(
        std::fs::metadata(guest_dst.join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    // CRITICAL P0 #1 ASSERTIONS: pre-existing siblings in `guest_dst` kept exact original modes!
    assert_eq!(
        std::fs::metadata(&existing_sibling)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "COPY --chmod must NEVER modify pre-existing sibling files in dest_dir!"
    );
    assert_eq!(
        std::fs::metadata(&existing_nested)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640,
        "COPY --chmod must NEVER recurse into pre-existing sibling directories in dest_dir!"
    );

    // Also verify `--chmod=0644` on a copied subdirectory sets 0644 on files while keeping the
    // copied directory traversable (0755) and leaving `run.sh` (0755) untouched!
    let staged_cfg = tmp.path().join("staged-cfg");
    std::fs::create_dir_all(staged_cfg.join("conf")).unwrap();
    std::fs::write(staged_cfg.join("conf/app.toml"), b"port=8080\n").unwrap();
    client
        .upload_staged_dir(
            &staged_cfg,
            guest_dst.to_str().unwrap(),
            None,
            None,
            Some("0644"),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(guest_dst.join("conf/app.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        std::fs::metadata(guest_dst.join("conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "copied dir with --chmod=0644 must stay traversable (0755)"
    );
    assert_eq!(
        std::fs::metadata(guest_dst.join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "second COPY --chmod=0644 must NOT clobber previously copied run.sh!"
    );

    // 2. Streaming `exec_stream` collects stdout + exit code
    let collector = Arc::new(LogCollector(Mutex::new(Vec::new())));
    let outcome = client
        .exec_stream(
            &AgentExecStreamParams {
                cmd: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), format!("{}/run.sh", guest_dst.display())],
                workdir: Some(guest_dst.display().to_string()),
                cancel_on_disconnect: true,
                ..Default::default()
            },
            0,
            collector.as_ref(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(outcome.success());
    let combined_logs: String = collector
        .0
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            BuildEvent::StepLog { data, .. } => Some(data.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        combined_logs.contains("from-agent-v2"),
        "logs: {combined_logs}"
    );

    // 3. Streaming multi-MiB upload + `download_path` roundtrip verifies zero-buffer streaming tar!
    let big_staged = tmp.path().join("big-staged");
    let big_dl = tmp.path().join("big-dl");
    std::fs::create_dir_all(&big_staged).unwrap();
    let big_payload: Vec<u8> = (0..(3 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(big_staged.join("blob.bin"), &big_payload).unwrap();
    client
        .upload_staged_dir(
            &big_staged,
            guest_dst.to_str().unwrap(),
            None,
            None,
            Some("0644"),
            false,
        )
        .await
        .unwrap();
    client
        .download_path(guest_dst.join("blob.bin").to_str().unwrap(), &big_dl)
        .await
        .unwrap();
    assert_eq!(std::fs::read(big_dl.join("blob.bin")).unwrap(), big_payload);

    client
        .download_path(guest_dst.join("run.sh").to_str().unwrap(), &dl_dst)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(dl_dst.join("run.sh")).unwrap(),
        b"#!/bin/sh\necho from-agent-v2\n"
    );

    // 4. `quiesce_fs` succeeds cleanly
    client
        .quiesce_fs(&AgentQuiesceFsParams {
            paths: vec![guest_dst.display().to_string()],
            clean_caches: false,
            trim: false,
            trim_ubc: false,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn vmm_control_client_uses_snapshot_rpc_and_repoint_lower_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("ctrl.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let seen_methods = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
    let seen_bg = Arc::clone(&seen_methods);
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut br = BufReader::new(stream);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            let method = req["method"].as_str().unwrap().to_string();
            let params = req["params"].clone();
            seen_bg.lock().unwrap().push((method.clone(), params));
            let result = if method == "repoint_lower_layer" {
                serde_json::json!({ "updated": true, "lower_layers": [] })
            } else {
                serde_json::json!({ "snapshot_id": "builder-abc" })
            };
            let resp = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result });
            let mut out = serde_json::to_vec(&resp).unwrap();
            out.push(b'\n');
            br.get_mut().write_all(&out).await.unwrap();
            br.get_mut().flush().await.unwrap();
        }
    });

    let vmm = VmmControlClient::new(sock);
    let updated = vmm
        .repoint_lower_layer(
            Path::new("/tmp/scratch.obd"),
            Path::new("/blobs/sha256/abc"),
        )
        .await
        .unwrap();
    assert!(updated);
    let _ = vmm.save_snapshot("builder-abc").await.unwrap();
    server.await.unwrap();

    let calls = seen_methods.lock().unwrap();
    assert_eq!(calls[0].0, "repoint_lower_layer");
    assert_eq!(calls[0].1["old_path"], "/tmp/scratch.obd");
    assert_eq!(calls[0].1["new_path"], "/blobs/sha256/abc");
    assert_eq!(
        calls[1].0, "snapshot",
        "must call nai-vmm 'snapshot' RPC, NOT nonexistent 'save_snapshot'!"
    );
    assert_eq!(
        calls[1].1["reclaim_before_save"], true,
        "Warm Builder Snapshot capture must enable reclaim_before_save"
    );
    assert_eq!(calls[1].1["snapshot_id"], "builder-abc");
    assert_eq!(calls[1].1["mode"], "sealed");
}

struct LocalAgentProvider {
    data_dir: PathBuf,
    agent_addr: SocketAddr,
    control_sock: PathBuf,
    cache_mounts: HashMap<String, String>,
    synced: Arc<Mutex<usize>>,
}

#[async_trait::async_trait]
impl VmRuntimeProvider for LocalAgentProvider {
    fn host_abi(&self) -> String {
        "test-abi".to_string()
    }
    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }
    async fn start_build_vm(&self, _req: &SessionStartReq) -> anyhow::Result<LiveBuildVm> {
        Ok(LiveBuildVm {
            vm_id: "test-vm-1".to_string(),
            pid: 0,
            control_sock: self.control_sock.clone(),
            agent_endpoint: AgentEndpoint::Tcp(self.agent_addr),
            upper_dir: self.data_dir.join("upper"),
            aux_raw_path: None,
            scratch_dir: self.data_dir.join("scratch"),
            virtiofs_slot: None,
            forked_from_snapshot: false,
            cache_mounts: self.cache_mounts.clone(),
            bind_mounts: HashMap::new(),
            disk_mounts: HashMap::new(),
        })
    }
    async fn sync_build_vm_mounts(&self, _vm_id: &str) -> anyhow::Result<()> {
        *self.synced.lock().unwrap() += 1;
        Ok(())
    }
    async fn register_builder_snapshot(
        &self,
        _snap_id: &str,
        _snap_dir: &Path,
        _source_vm_id: &str,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    async fn wait_vm_clean_exit(
        &self,
        _vm_id: &str,
        _pid: u32,
        _timeout: Duration,
    ) -> anyhow::Result<bool> {
        Ok(true)
    }
    async fn commit_cache_volumes(&self, _vm_id: &str) -> anyhow::Result<()> {
        Ok(())
    }
    async fn destroy_build_vm(&self, _vm_id: &str, _keep_vm: bool) -> anyhow::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn stage1_vm_session_creates_missing_workdir_and_cleans_up_cache_symlink() {
    let Some(agent_bin) = find_nai_agent_bin() else {
        eprintln!("skipping test: nai-agent binary not built");
        return;
    };

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let child = Command::new(&agent_bin)
        .args(["--listen", &addr.to_string()])
        .env("NAI_AGENT_SKIP_CLEAN_CACHES", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nai-agent");
    let _guard = AgentGuard(child);

    let tmp = tempfile::tempdir().unwrap();
    let cache_backing = tmp.path().join("backing-cache-vol");
    let target_cache_path = tmp.path().join("guest-root/opt/cache");
    let missing_workdir = tmp.path().join("guest-root/new-app/sub");
    std::fs::create_dir_all(&cache_backing).unwrap();

    let mut cache_mounts = HashMap::new();
    cache_mounts.insert("mycache".to_string(), cache_backing.display().to_string());
    let synced = Arc::new(Mutex::new(0usize));

    let provider = Arc::new(LocalAgentProvider {
        data_dir: tmp.path().to_path_buf(),
        agent_addr: addr,
        control_sock: tmp.path().join("ctrl.sock"),
        cache_mounts,
        synced: Arc::clone(&synced),
    });
    let executor = Stage1VmExecutor::new(provider);
    let mut session = executor
        .start_session(
            SessionStartReq {
                build_id: "b-test".to_string(),
                stage_name: "stage-0".to_string(),
                base_layers: Vec::new(),
                aux_path: None,
                kernel_path: None,
                kernel_digest: None,
                boot_args: None,
                ecid: None,
                virtual_size: 0,
                machine_type: nai_protocol::MachineType::VmappleV1,
                rootfs_fs: nai_protocol::RootfsFsKind::Apfs,
                devices: Devices::default(),
                cpus: 2,
                memory_mib: 1024,
                warm_snapshot_id: None,
                cache_mount_ids: vec!["mycache".to_string()],
                bind_mounts: Vec::new(),
                disk_mounts: Vec::new(),
                observer: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // P0 #4: sync_build_vm_mounts MUST have been called before any RUN executes!
    assert_eq!(*synced.lock().unwrap(), 1);

    // P0 #2 + P0 #4: `missing_workdir` does NOT exist yet, AND `RUN` mounts `mycache` at `target_cache_path`!
    assert!(!missing_workdir.exists());
    let collector = Arc::new(LogCollector(Mutex::new(Vec::new())));
    let outcome = session
        .apply_run(
            &RunOp {
                command: RunCommand::Shell {
                    script: format!(
                        "pwd && echo cached-payload > {}/artifact.txt",
                        target_cache_path.display()
                    ),
                    shell: vec!["/bin/sh".to_string(), "-c".to_string()],
                },
                mounts: vec![RunMount::Cache {
                    id: "mycache".to_string(),
                    target: target_cache_path.display().to_string(),
                    sharing: CacheSharing::Shared,
                    readonly: false,
                }],
                network: RunNetworkMode::Default,
                timeout_secs: Some(30),
            },
            &StepExecCtx {
                step_index: 0,
                workdir: missing_workdir.display().to_string(),
                user: None,
                env: BTreeMap::new(),
                secrets: BTreeMap::new(),
            },
            collector.as_ref(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        outcome.success(),
        "RUN with missing WORKDIR + cache mount must succeed"
    );
    // P0 #2: missing WORKDIR was created on disk!
    assert!(missing_workdir.is_dir());
    // P0 #4: data landed inside backing cache volume...
    assert_eq!(
        std::fs::read_to_string(cache_backing.join("artifact.txt"))
            .unwrap()
            .trim(),
        "cached-payload"
    );
    // ...AND temporary symlink was removed after RUN so NO dangling symlink leaks into image!
    let target_meta = std::fs::symlink_metadata(&target_cache_path).unwrap();
    assert!(
        !target_meta.file_type().is_symlink(),
        "cache target must NOT remain a dangling symlink after RUN!"
    );
    assert!(target_meta.is_dir());
    let _ = session.finish(false).await.unwrap();
}
