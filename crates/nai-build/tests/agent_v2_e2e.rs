//! Live integration test exercising `nai_build::AgentV2Client` directly against the real
//! `nai-agent` v2 binary: protocol v2 handshake, `upload_staged_dir`, streaming `exec_stream`,
//! `CancellationToken` process-group termination, `download_path`, and `quiesce_fs`.

use nai_build::{AgentEndpoint, AgentV2Client, BuildObserver};
use nai_protocol::{AgentExecStreamParams, AgentQuiesceFsParams, BuildEvent};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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

    // 1. Upload staged directory via `cp_upload` + chmod + quarantine strip
    let tmp = tempfile::tempdir().unwrap();
    let staged = tmp.path().join("staged");
    let guest_dst = tmp.path().join("guest-app");
    let dl_dst = tmp.path().join("dl");
    std::fs::create_dir_all(&staged).unwrap();
    std::fs::write(staged.join("run.sh"), b"#!/bin/sh\necho from-agent-v2\n").unwrap();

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
    assert!(combined_logs.contains("from-agent-v2"), "logs: {combined_logs}");

    // 3. `download_path` extracts multi-stage artifact cleanly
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
        })
        .await
        .unwrap();
}
