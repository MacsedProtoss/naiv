use anyhow::Result;
use async_trait::async_trait;
use nai_build::{
    collect_context_entries, compute_copy_content_hash, parse_dockerfile, scan_active_leases,
    BaseImageResolver, BaseSource, BlobStore, BuildCache, BuildExecutor, BuildJob, BuildObserver,
    BuildOrchestrator, BuildSession, BuildStep, CacheEntry, CommitLayerOpts, CommittedLayer,
    CopyOp, CopySource, DockerIgnore, ParseOptions, ResolvedBaseImage, RunCommand, RunMount, RunOp,
    RunOutcome, SessionStartReq, StepExecCtx,
};
use nai_protocol::{
    BuildEvent, BuildRequest, BuilderPruneRequest, Devices, ImageKind, ImageRuntimeConfig,
    LayerRef, MachineType, RootfsFsKind,
};
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[test]
fn dockerfile_parser_handles_args_heredocs_multistage_and_rejects_unsupported() {
    let df = r#"
# syntax=docker/dockerfile:1
ARG BASE_TAG=26.5-core

FROM naios:${BASE_TAG} AS builder
ARG TOOL_VER=1.2.3
# comment inside continuation should be ignored
ENV APP_HOME=/opt/app \
    # ignored comment
    TOOL_VERSION=${TOOL_VER}
WORKDIR /opt/app
COPY --chown=501:20 --chmod=0755 src/ ./src/
COPY <<'EOF' /opt/app/config.toml
raw = "${TOOL_VER}"
EOF
RUN --mount=type=cache,id=brew,target=/opt/homebrew/cache \
    --mount=type=secret,id=gh_token,target=/run/secrets/gh \
    <<EOF
set -e
echo "building $TOOL_VERSION" > /opt/app/out.bin
EOF

FROM naios:${BASE_TAG} AS runtime
WORKDIR /srv
COPY --from=builder /opt/app/out.bin /srv/out.bin
LABEL io.nai.boot-args="-v"
EXPOSE 8080/tcp
CMD ["/srv/out.bin"]
"#;

    let mut build_args = BTreeMap::new();
    build_args.insert("TOOL_VER".to_string(), "2.0.0".to_string());
    let plan = parse_dockerfile(
        df,
        &ParseOptions {
            build_args,
            target: None,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(plan.stages.len(), 2);
    assert_eq!(plan.target_stage, 1);
    assert_eq!(plan.required_stages(), vec![0, 1]);
    assert_eq!(
        plan.stages[0].base,
        BaseSource::ImageRef {
            reference: "naios:26.5-core".to_string()
        }
    );

    // Verify inline heredoc COPY preserved literal `${TOOL_VER}` because delimiter was single-quoted
    let inline_copy = plan.stages[0]
        .steps
        .iter()
        .find_map(|s| match s {
            BuildStep::Copy(c) => match &c.source {
                CopySource::Inline { content, .. } => Some(content.clone()),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    assert_eq!(
        String::from_utf8(inline_copy).unwrap(),
        "raw = \"${TOOL_VER}\"\n"
    );

    // Verify RUN mounts parsed both cache and secret cleanly
    let run_op = plan.stages[0]
        .steps
        .iter()
        .find_map(|s| match s {
            BuildStep::Run(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(run_op.mounts.len(), 2);
    assert!(matches!(
        &run_op.mounts[0],
        RunMount::Cache { id, target, .. } if id == "brew" && target == "/opt/homebrew/cache"
    ));
    assert!(matches!(
        &run_op.mounts[1],
        RunMount::Secret { id, target, .. } if id == "gh_token" && target == "/run/secrets/gh"
    ));

    // Verify `--target builder` prunes stage 1 cleanly
    let targeted = parse_dockerfile(
        df,
        &ParseOptions {
            build_args: BTreeMap::new(),
            target: Some("builder".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(targeted.required_stages(), vec![0]);

    // Unsupported instructions fail loudly with line numbers!
    for bad in [
        "FROM base\nONBUILD RUN echo hi\n",
        "FROM base\nHEALTHCHECK CMD true\n",
        "FROM base\nSTOPSIGNAL SIGTERM\n",
        "FROM base\nADD https://example.com/foo.tgz /tmp/\n",
    ] {
        let err = parse_dockerfile(bad, &ParseOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("line 2"),
            "expected line 2 error for '{bad}', got: {err}"
        );
    }
}

#[test]
fn dockerignore_negation_traversal_and_mtime_free_content_hash() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/main.rs"), b"fn main() {}\n").unwrap();
    std::fs::write(dir.path().join("src/notes.log"), b"debug\n").unwrap();
    std::fs::write(dir.path().join("target/debug/junk"), b"x").unwrap();
    std::fs::write(dir.path().join("target/important.bin"), b"keep").unwrap();

    let ignore = DockerIgnore::parse(
        r#"
# Ignore build outputs and logs, except target/important.bin
target
!target/important.bin
**/*.log
"#,
    );

    let entries = collect_context_entries(dir.path(), &ignore, &[".".to_string()]).unwrap();
    let paths: Vec<&str> = entries
        .iter()
        .map(|e| e.context_rel_path.as_str())
        .collect();
    assert!(paths.contains(&"src/main.rs"), "paths: {paths:?}");
    assert!(paths.contains(&"target/important.bin"), "paths: {paths:?}");
    assert!(!paths.contains(&"src/notes.log"), "paths: {paths:?}");
    assert!(!paths.contains(&"target/debug/junk"), "paths: {paths:?}");

    // Path traversal outside context must be rejected!
    assert!(collect_context_entries(dir.path(), &ignore, &["../outside".to_string()]).is_err());

    // Hash must be strictly mtime-free, yet change when chmod or file bytes change!
    let h1 = compute_copy_content_hash(&entries).unwrap();
    // Touch mtime without changing contents or mode
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join("src/main.rs"))
        .unwrap();
    f.set_modified(
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
    )
    .unwrap();
    drop(f);
    let entries2 = collect_context_entries(dir.path(), &ignore, &[".".to_string()]).unwrap();
    let h2 = compute_copy_content_hash(&entries2).unwrap();
    assert_eq!(h1, h2, "mtime change must NOT bust copy content hash!");

    // Change permission mode -> hash MUST change!
    std::fs::set_permissions(
        dir.path().join("src/main.rs"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let entries3 = collect_context_entries(dir.path(), &ignore, &[".".to_string()]).unwrap();
    let h3 = compute_copy_content_hash(&entries3).unwrap();
    assert_ne!(
        h1, h3,
        "permission bit change MUST change copy content hash!"
    );
}

#[test]
fn build_cache_flock_concurrency_and_lease_gc_protection() {
    let dir = tempfile::tempdir().unwrap();
    let cache = BuildCache::open(dir.path()).unwrap();

    // 1. 8 threads hammering index.json concurrently under flock(LOCK_EX)
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let c = cache.clone();
            std::thread::spawn(move || {
                for j in 0..15 {
                    let key = format!("sha256:t{t:02}-k{j:02}");
                    let (digest, sz, _) = c
                        .blob_store()
                        .ingest_bytes(format!("payload-{t}-{j}").as_bytes())
                        .unwrap();
                    c.put(CacheEntry {
                        cache_key: key.clone(),
                        layer_digest: Some(digest),
                        layer_size_bytes: sz,
                        empty_layer: false,
                        rootfs_omitted: false,
                        builder_snapshot_id: None,
                        host_abi: Some("arm64-test".to_string()),
                        aux_digest: None,
                        created_at: 0,
                        last_used_at: 0,
                        instruction: format!("RUN step {t}-{j}"),
                    })
                    .unwrap();
                    assert!(c.lookup(&key).unwrap().is_some());
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let (blobs, _) = cache.referenced_artifacts().unwrap();
    assert_eq!(blobs.len(), 8 * 15);

    // 2. Active BuildLease protects pinned blob from prune(); dropping lease allows reclaim!
    let (pinned_digest, pinned_sz, _) = cache
        .blob_store()
        .ingest_bytes(b"pinned-blob-data")
        .unwrap();
    cache
        .put(CacheEntry {
            cache_key: "sha256:pinned".to_string(),
            layer_digest: Some(pinned_digest.clone()),
            layer_size_bytes: pinned_sz,
            empty_layer: false,
            rootfs_omitted: false,
            builder_snapshot_id: None,
            host_abi: None,
            aux_digest: None,
            created_at: 0,
            last_used_at: 0,
            instruction: "RUN pinned".to_string(),
        })
        .unwrap();

    let mut lease = nai_build::BuildLease::acquire(dir.path(), "build-live-1").unwrap();
    lease.pin_blob(&pinned_digest).unwrap();
    let (leased_blobs, _) = scan_active_leases(dir.path()).unwrap();
    assert!(leased_blobs.contains(&pinned_digest));

    let (report, _) = cache
        .prune(
            dir.path(),
            &BuilderPruneRequest {
                all: true,
                keep_storage_bytes: None,
                dry_run: false,
            },
            &HashSet::new(),
            &HashSet::new(),
        )
        .unwrap();
    assert!(report.entries_removed > 0);
    // Pinned blob MUST still exist on disk while lease is live!
    assert!(cache.blob_store().exists(&pinned_digest));

    // Re-insert entry, drop lease -> prune MUST reclaim blob!
    drop(lease);
    cache
        .put(CacheEntry {
            cache_key: "sha256:pinned".to_string(),
            layer_digest: Some(pinned_digest.clone()),
            layer_size_bytes: pinned_sz,
            empty_layer: false,
            rootfs_omitted: false,
            builder_snapshot_id: None,
            host_abi: None,
            aux_digest: None,
            created_at: 0,
            last_used_at: 0,
            instruction: "RUN pinned".to_string(),
        })
        .unwrap();
    let (report2, _) = cache
        .prune(
            dir.path(),
            &BuilderPruneRequest {
                all: true,
                keep_storage_bytes: None,
                dry_run: false,
            },
            &HashSet::new(),
            &HashSet::new(),
        )
        .unwrap();
    assert_eq!(report2.layers_removed, 1);
    assert!(!cache.blob_store().exists(&pinned_digest));
}

// ---------------------------------------------------------------------------
// Deterministic MockBuildExecutor for full BuildOrchestrator state-machine tests
// ---------------------------------------------------------------------------

struct MockResolver {
    base: ResolvedBaseImage,
}

#[async_trait]
impl BaseImageResolver for MockResolver {
    async fn resolve_base_image(&self, _reference: &str) -> Result<ResolvedBaseImage> {
        Ok(self.base.clone())
    }
}

struct MockExecutorState {
    sessions_started: AtomicUsize,
    warm_snapshot_starts: AtomicUsize,
    commits: Mutex<Vec<CommitLayerOpts>>,
    observed_secrets: Mutex<Vec<(String, String)>>,
    last_copied_files: Mutex<BTreeMap<String, Vec<u8>>>,
    ensured_workdirs: Mutex<Vec<(String, Option<String>)>>,
    observed_bind_mounts: Mutex<Vec<Vec<String>>>,
}

struct MockBuildExecutor {
    state: Arc<MockExecutorState>,
}

impl MockBuildExecutor {
    fn new() -> (Self, Arc<MockExecutorState>) {
        let state = Arc::new(MockExecutorState {
            sessions_started: AtomicUsize::new(0),
            warm_snapshot_starts: AtomicUsize::new(0),
            commits: Mutex::new(Vec::new()),
            observed_secrets: Mutex::new(Vec::new()),
            last_copied_files: Mutex::new(BTreeMap::new()),
            ensured_workdirs: Mutex::new(Vec::new()),
            observed_bind_mounts: Mutex::new(Vec::new()),
        });
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

#[async_trait]
impl BuildExecutor for MockBuildExecutor {
    fn rootfs_fs(&self) -> RootfsFsKind {
        RootfsFsKind::Apfs
    }
    fn host_abi(&self) -> String {
        "darwin-arm64-mock-v1".to_string()
    }

    async fn start_session(
        &self,
        req: SessionStartReq,
        _cancel: CancellationToken,
    ) -> Result<Box<dyn BuildSession>> {
        let n = self.state.sessions_started.fetch_add(1, Ordering::SeqCst) + 1;
        if req.warm_snapshot_id.is_some() {
            self.state
                .warm_snapshot_starts
                .fetch_add(1, Ordering::SeqCst);
        }
        let bm_ids: Vec<String> = req.bind_mounts.iter().map(|b| b.id.clone()).collect();
        self.state.observed_bind_mounts.lock().unwrap().push(bm_ids);
        let disk_mounts: BTreeMap<String, PathBuf> = req
            .disk_mounts
            .iter()
            .map(|d| (d.id.clone(), d.host_raw_path.clone()))
            .collect();
        Ok(Box::new(MockSession {
            vm_id: format!("mock-vm-{n}"),
            state: Arc::clone(&self.state),
            dirty_payload: Vec::new(),
            guest_files: BTreeMap::new(),
            disk_mounts,
        }))
    }
}

struct MockSession {
    vm_id: String,
    state: Arc<MockExecutorState>,
    dirty_payload: Vec<u8>,
    guest_files: BTreeMap<String, Vec<u8>>,
    disk_mounts: BTreeMap<String, PathBuf>,
}

#[async_trait]
impl BuildSession for MockSession {
    fn vm_id(&self) -> Option<String> {
        Some(self.vm_id.clone())
    }

    async fn ensure_workdir(&mut self, workdir: &str, user: Option<&str>) -> Result<()> {
        self.state
            .ensured_workdirs
            .lock()
            .unwrap()
            .push((workdir.to_string(), user.map(str::to_string)));
        self.dirty_payload
            .extend_from_slice(format!("WORKDIR:{workdir}").as_bytes());
        Ok(())
    }

    async fn apply_copy(
        &mut self,
        op: &CopyOp,
        staged_host_dir: &Path,
        _ctx: &StepExecCtx,
    ) -> Result<()> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(staged_host_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_file() {
                let bytes = std::fs::read(entry.path())?;
                let full_dst = format!("{}/{}", op.dest.trim_end_matches('/'), fname);
                self.guest_files.insert(full_dst.clone(), bytes.clone());
                {
                    let mut map = self.state.last_copied_files.lock().unwrap();
                    map.insert(fname.clone(), bytes.clone());
                    map.insert(full_dst, bytes);
                }
            }
            names.push(fname);
        }
        names.sort();
        self.dirty_payload
            .extend_from_slice(format!("COPY:{}:{}", op.dest, names.join(",")).as_bytes());
        Ok(())
    }

    async fn apply_run(
        &mut self,
        op: &RunOp,
        ctx: &StepExecCtx,
        observer: &dyn BuildObserver,
        cancel: CancellationToken,
    ) -> Result<RunOutcome> {
        if cancel.is_cancelled() {
            anyhow::bail!("cancelled");
        }
        for m in &op.mounts {
            if let RunMount::Secret { id, .. } = m {
                if let Some(val) = ctx.secrets.get(id) {
                    self.state
                        .observed_secrets
                        .lock()
                        .unwrap()
                        .push((id.clone(), String::from_utf8_lossy(val).into_owned()));
                }
            }
        }
        let script = match &op.command {
            RunCommand::Shell { script, .. } => script.clone(),
            RunCommand::Exec { argv } => argv.join(" "),
        };
        if script.contains("MOCK_WRITE_DISK:") {
            for tok in script.split_whitespace() {
                if let Some(spec) = tok.strip_prefix("MOCK_WRITE_DISK:") {
                    let parts: Vec<&str> = spec.split(':').collect();
                    if parts.len() == 3 {
                        if let Some(raw_path) = self.disk_mounts.get(parts[0]) {
                            let off: u64 = parts[1].parse().unwrap_or(0);
                            let byte = u8::from_str_radix(parts[2], 16).unwrap_or(0xaa);
                            use std::io::{Seek, SeekFrom, Write};
                            let mut f = std::fs::OpenOptions::new().write(true).open(raw_path)?;
                            f.seek(SeekFrom::Start(off))?;
                            f.write_all(&vec![byte; 4096])?;
                            f.sync_all()?;
                        }
                    }
                }
                if let Some(spec) = tok.strip_prefix("MOCK_GUEST_FILE:") {
                    if let Some((gp, content)) = spec.split_once('=') {
                        self.guest_files
                            .insert(gp.to_string(), content.as_bytes().to_vec());
                    }
                }
            }
        }
        observer.on_event(BuildEvent::StepLog {
            step_index: ctx.step_index,
            stream: "stdout".to_string(),
            data: format!("ran: {script}\n"),
        });
        if script.contains("FAIL_42") {
            return Ok(RunOutcome {
                exit_code: 42,
                signal: None,
            });
        }
        if script.contains("NOOP_EMPTY") {
            // Simulate zero disk writes -> commit_layer returns empty = true!
            return Ok(RunOutcome {
                exit_code: 0,
                signal: None,
            });
        }
        if script.contains("EMIT_ARTIFACT") {
            self.guest_files.insert(
                "/out/artifact.bin".to_string(),
                b"COMPILED-BINARY-V1".to_vec(),
            );
        }
        if script.contains("EMIT_DUAL_BASENAME") {
            self.guest_files
                .insert("/dir_a/app.bin".to_string(), b"ALPHA-PAYLOAD".to_vec());
            self.guest_files
                .insert("/dir_b/app.bin".to_string(), b"BETA-PAYLOAD".to_vec());
        }
        self.dirty_payload
            .extend_from_slice(format!("RUN:{}:{script}", ctx.workdir).as_bytes());
        Ok(RunOutcome {
            exit_code: 0,
            signal: None,
        })
    }

    async fn export_stage_files(
        &mut self,
        guest_paths: &[String],
        host_dest_dir: &Path,
    ) -> Result<()> {
        for (idx, gp) in guest_paths.iter().enumerate() {
            if let Some(bytes) = self.guest_files.get(gp) {
                let slot_dir = host_dest_dir.join(format!("p{idx}"));
                std::fs::create_dir_all(&slot_dir)?;
                let fname = Path::new(gp).file_name().unwrap();
                std::fs::write(slot_dir.join(fname), bytes)?;
            } else {
                anyhow::bail!("mock stage file '{gp}' not found");
            }
        }
        Ok(())
    }

    async fn commit_layer(
        &mut self,
        blob_store: &BlobStore,
        opts: CommitLayerOpts,
    ) -> Result<CommittedLayer> {
        self.state.commits.lock().unwrap().push(opts.clone());
        let captured_aux = if opts.capture_aux {
            let (ad, _sz, abp) = blob_store.ingest_bytes(b"MODIFIED-AUX-NVRAM-POLICY")?;
            Some((ad, abp))
        } else {
            None
        };
        if opts.skip_root_seal || self.dirty_payload.is_empty() {
            self.dirty_payload.clear();
            return Ok(CommittedLayer {
                empty: true,
                digest: None,
                size_bytes: 0,
                blob_path: None,
                builder_snapshot_id: None,
                host_abi: Some("darwin-arm64-mock-v1".to_string()),
                captured_aux,
            });
        }
        let payload = std::mem::take(&mut self.dirty_payload);
        let (digest, size_bytes, blob_path) =
            blob_store.ingest_bytes(&mock_layer(&opts.compression, &payload))?;
        let snap_id = if opts.save_builder_checkpoint {
            Some(format!(
                "builder-{}",
                opts.checkpoint_tag.as_deref().unwrap_or("snap")
            ))
        } else {
            None
        };
        Ok(CommittedLayer {
            empty: false,
            digest: Some(digest),
            size_bytes,
            blob_path: Some(blob_path),
            builder_snapshot_id: snap_id,
            host_abi: Some("darwin-arm64-mock-v1".to_string()),
            captured_aux,
        })
    }

    async fn finish(self: Box<Self>, keep_vm: bool) -> Result<Option<String>> {
        Ok(if keep_vm { Some(self.vm_id) } else { None })
    }
}

struct CollectingObserver {
    events: Mutex<Vec<BuildEvent>>,
}

impl CollectingObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }
    fn snapshot(&self) -> Vec<BuildEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl BuildObserver for CollectingObserver {
    fn on_event(&self, event: BuildEvent) {
        self.events.lock().unwrap().push(event);
    }
}

// Mock the physical header too: manifest assembly detects the codec from the blob.
fn mock_layer(codec: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 512];
    if codec == "raw" {
        bytes[..8].copy_from_slice(b"LSMT\0\x01\x02\0");
    } else {
        bytes[..8].copy_from_slice(b"ZFile\0\x01\0");
        bytes[76] = if codec == "lz4" { 1 } else { 2 };
    }
    bytes.extend_from_slice(payload);
    bytes
}

fn hybrid_base_image() -> ResolvedBaseImage {
    ResolvedBaseImage {
        base_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_string(),
        image_kind: ImageKind::System,
        rootfs_fs: RootfsFsKind::Apfs,
        machine_type: MachineType::VmappleV1,
        devices: Devices::default(),
        os_version: Some("26.5".to_string()),
        lineage: Default::default(),
        kernel_path: None,
        virtual_size: 8 * 1024 * 1024 * 1024,
        layer_refs: vec![LayerRef::External {
            oci_ref: "oci://hub.internal/nai/base:26.5".to_string(),
            digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_string(),
            size_bytes: 512 * 1024 * 1024,
            media_type: None,
            title: Some("base.zstd.obd".to_string()),
        }],
        aux_path: None,
        aux_digest: None,
        storage_block_size: None,
        storage_prefetch: None,
        startup_manifest_path: None,
        startup_manifest_digest: None,
        boot_args: Some("-v".to_string()),
        ecid: Some(42),
        runtime_config: ImageRuntimeConfig::default(),
        recommend: None,
        warm_snapshot_id: None,
    }
}

#[tokio::test]
async fn orchestrator_cold_build_zero_vm_cache_hit_partial_prefix_empty_skip_and_squash() {
    let data_dir = tempfile::tempdir().unwrap();
    let ctx_dir = tempfile::tempdir().unwrap();
    std::fs::write(ctx_dir.path().join("app.txt"), b"hello-v1").unwrap();

    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    let df1 = r#"
FROM base:26.5
WORKDIR /app
COPY app.txt /app/
RUN NOOP_EMPTY
RUN echo step2
ENV APP_MODE=prod
CMD ["/bin/sh"]
"#;

    // 1. Cold build: 1 VM started, External base preserved, empty RUN skipped, 2 new Local layers sealed!
    let obs1 = CollectingObserver::new();
    let out1 = orch
        .execute(
            BuildJob {
                build_id: "b-cold".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df1.to_string()),
                    tags: vec!["myapp:v1".to_string()],
                    ..Default::default()
                },
                context_dir: Some(ctx_dir.path().to_path_buf()),
                secret_values: BTreeMap::new(),
            },
            obs1.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 1);
    assert_eq!(out1.executed_steps, 3); // COPY + NOOP_EMPTY + echo step2
                                        // Layers: 1 External base + 1 Local (COPY) + 0 (NOOP_EMPTY skipped!) + 1 Local (RUN echo step2) = 3!
    assert_eq!(out1.primary_image.layer_refs.len(), 3);
    assert!(out1.primary_image.layer_refs[0].is_external());
    assert!(!out1.primary_image.layer_refs[1].is_external());
    assert!(!out1.primary_image.layer_refs[2].is_external());
    // Local image dir has ONLY 2 local symlinks (External base is NOT symlinked!)
    assert_eq!(out1.primary_image.layers.len(), 2);
    assert_eq!(
        out1.primary_image
            .runtime_config
            .env
            .get("APP_MODE")
            .map(String::as_str),
        Some("prod")
    );
    assert_eq!(
        out1.primary_image.runtime_config.workdir.as_deref(),
        Some("/app")
    );

    // Confirm final disk step used `final_clean == true`, intermediate steps used `final_clean == false`!
    {
        let commits = exec_state.commits.lock().unwrap();
        assert_eq!(commits.len(), 3);
        assert!(!commits[0].final_clean);
        assert!(!commits[1].final_clean);
        assert!(commits[2].final_clean);
    }

    // 2. Second build changing ONLY trailing MetaOp (`ENV`/`LABEL`) -> ZERO VM starts!!
    let df2 = df1.replace("APP_MODE=prod", "APP_MODE=staging");
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "b-meta-only".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df2),
                    tags: vec!["myapp:v2".to_string()],
                    ..Default::default()
                },
                context_dir: Some(ctx_dir.path().to_path_buf()),
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        exec_state.sessions_started.load(Ordering::SeqCst),
        1,
        "100% cache hit + trailing MetaOp change must start ZERO VMs!"
    );
    assert_eq!(out2.executed_steps, 0);
    assert_eq!(out2.primary_image.layer_refs.len(), 3);
    assert_eq!(
        out2.primary_image
            .runtime_config
            .env
            .get("APP_MODE")
            .map(String::as_str),
        Some("staging")
    );

    // 3. Partial prefix hit: modify ONLY final `RUN` -> reuses COPY + Warm Builder Snapshot!
    let df3 = df1.replace("echo step2", "echo step2-edited");
    let out3 = orch
        .execute(
            BuildJob {
                build_id: "b-partial".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df3),
                    tags: vec!["myapp:v3".to_string()],
                    ..Default::default()
                },
                context_dir: Some(ctx_dir.path().to_path_buf()),
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 2);
    assert_eq!(
        exec_state.warm_snapshot_starts.load(Ordering::SeqCst),
        0,
        "partial prefix hit reuses cached .obd layers via cold boot without per-step builder RAM snapshots"
    );
    assert_eq!(out3.executed_steps, 1);

    // 4. `--squash` mode merges all 3 disk steps into 1 single clean layer!
    exec_state.commits.lock().unwrap().clear();
    let out_sq = orch
        .execute(
            BuildJob {
                build_id: "b-squash".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df1.to_string()),
                    tags: vec!["myapp:squashed".to_string()],
                    squash: Some(true),
                    ..Default::default()
                },
                context_dir: Some(ctx_dir.path().to_path_buf()),
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out_sq.primary_image.layer_refs.len(), 2); // 1 External base + 1 squashed Local layer!
    let sq_commits = exec_state.commits.lock().unwrap();
    assert_eq!(sq_commits.len(), 1);
    assert!(sq_commits[0].final_clean);
}

#[tokio::test]
async fn orchestrator_multistage_secrets_redaction_and_keep_failed_vm() {
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    let df = r#"
FROM base:26.5 AS builder
RUN --mount=type=secret,id=npm_token,target=/run/secrets/npm EMIT_ARTIFACT

FROM base:26.5 AS final
COPY --from=builder /out/artifact.bin /usr/local/bin/
"#;

    let mut secrets = BTreeMap::new();
    secrets.insert("npm_token".to_string(), b"SUPER_SECRET_TOKEN_XYZ".to_vec());

    let out = orch
        .execute(
            BuildJob {
                build_id: "b-multi".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["multi:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: secrets,
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // Verify secret reached builder RUN in-memory...
    assert_eq!(
        exec_state.observed_secrets.lock().unwrap().as_slice(),
        &[(
            "npm_token".to_string(),
            "SUPER_SECRET_TOKEN_XYZ".to_string()
        )]
    );
    // ...and artifact was extracted from builder stage and copied into final stage!
    assert_eq!(
        exec_state
            .last_copied_files
            .lock()
            .unwrap()
            .get("artifact.bin")
            .map(Vec::as_slice),
        Some(b"COMPILED-BINARY-V1".as_slice())
    );
    // ...and secret value NEVER leaked into config.json or manifest.json!
    let cfg_text = std::fs::read_to_string(
        data_dir
            .path()
            .join("images")
            .join(nai_build::safe_image_dir_name(&out.primary_image.name))
            .join("config.json"),
    )
    .unwrap();
    assert!(!cfg_text.contains("SUPER_SECRET_TOKEN_XYZ"));

    // Verify failure + `--keep-failed-vm` emits exit_code=42 and kept_vm_id!
    let fail_obs = CollectingObserver::new();
    let res = orch
        .execute(
            BuildJob {
                build_id: "b-fail".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some("FROM base:26.5\nRUN FAIL_42\n".to_string()),
                    tags: vec!["fail:v1".to_string()],
                    keep_failed_vm: true,
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            fail_obs.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(res.is_err());
    let events = fail_obs.snapshot();
    let err_ev = events
        .iter()
        .find_map(|e| match e {
            BuildEvent::Error {
                exit_code,
                kept_vm_id,
                ..
            } => Some((*exit_code, kept_vm_id.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(err_ev.0, Some(42));
    assert!(err_ev.1.is_some());
}

#[test]
fn per_dockerfile_dockerignore_takes_precedence_over_default() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("keep_a.txt"), b"a").unwrap();
    std::fs::write(dir.path().join("keep_b.txt"), b"b").unwrap();
    std::fs::write(dir.path().join(".dockerignore"), "keep_a.txt\n").unwrap();
    let df_b = dir.path().join("Dockerfile.b");
    std::fs::write(&df_b, "FROM base\n").unwrap();
    std::fs::write(dir.path().join("Dockerfile.b.dockerignore"), "keep_b.txt\n").unwrap();

    // Default Dockerfile uses `.dockerignore` (ignores keep_a.txt)
    let ig_default =
        DockerIgnore::for_dockerfile(dir.path(), Some(&dir.path().join("Dockerfile"))).unwrap();
    assert!(ig_default.is_ignored("keep_a.txt"));
    assert!(!ig_default.is_ignored("keep_b.txt"));

    // Dockerfile.b uses `Dockerfile.b.dockerignore` (ignores keep_b.txt, keeps keep_a.txt!)
    let ig_b = DockerIgnore::for_dockerfile(dir.path(), Some(&df_b)).unwrap();
    assert!(!ig_b.is_ignored("keep_a.txt"));
    assert!(ig_b.is_ignored("keep_b.txt"));

    // `.containerignore` takes precedence over `.dockerignore`
    std::fs::write(dir.path().join(".containerignore"), "keep_b.txt\n").unwrap();
    let ig_container =
        DockerIgnore::for_dockerfile(dir.path(), Some(&dir.path().join("Dockerfile"))).unwrap();
    assert!(!ig_container.is_ignored("keep_a.txt"));
    assert!(ig_container.is_ignored("keep_b.txt"));

    // `.naiignore` takes precedence over `.containerignore` and `.dockerignore`
    std::fs::write(dir.path().join(".naiignore"), "keep_a.txt\n").unwrap();
    let ig_nai =
        DockerIgnore::for_dockerfile(dir.path(), Some(&dir.path().join("Dockerfile"))).unwrap();
    assert!(ig_nai.is_ignored("keep_a.txt"));
    assert!(!ig_nai.is_ignored("keep_b.txt"));

    // Per-Dockerfile `<file>.dockerignore` still beats `.naiignore`
    let ig_b_again = DockerIgnore::for_dockerfile(dir.path(), Some(&df_b)).unwrap();
    assert!(!ig_b_again.is_ignored("keep_a.txt"));
    assert!(ig_b_again.is_ignored("keep_b.txt"));
}

#[tokio::test]
async fn dockerfile_volume_populates_runtime_config_and_oci_config() {
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, _state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    let df = r#"
FROM base:26.5
WORKDIR /srv
VOLUME ["/data", "logs"]
VOLUME /var/cache/app
"#;
    let out = orch
        .execute(
            BuildJob {
                build_id: "b-vol".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["volimg:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(
        out.primary_image.runtime_config.volumes,
        vec!["/data", "/srv/logs", "/var/cache/app"]
    );
    let cfg_text = std::fs::read_to_string(
        data_dir
            .path()
            .join("images")
            .join(nai_build::safe_image_dir_name("volimg:v1"))
            .join("config.json"),
    )
    .unwrap();
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_text).unwrap();
    let vols_obj = cfg_json["config"]["Volumes"].as_object().unwrap();
    assert!(vols_obj.contains_key("/data"));
    assert!(vols_obj.contains_key("/srv/logs"));
    assert!(vols_obj.contains_key("/var/cache/app"));
}

#[tokio::test]
async fn orchestrator_materializes_leading_mid_and_trailing_workdirs_while_keeping_meta_fast_path()
{
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    // 1. Metadata-only Dockerfile (zero COPY/RUN) keeps the 0-VM fast path!
    let df_meta = "FROM base:26.5\nWORKDIR /meta-dir\nENV FOO=bar\n";
    let out_meta = orch
        .execute(
            BuildJob {
                build_id: "b-wd-meta".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_meta.to_string()),
                    tags: vec!["wdmeta:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 0);
    assert_eq!(out_meta.primary_image.layer_refs.len(), 1);
    assert_eq!(
        out_meta.primary_image.runtime_config.workdir.as_deref(),
        Some("/meta-dir")
    );

    // 2. Leading WORKDIR + RUN + mid WORKDIR + RUN + trailing WORKDIR materializes ALL 3 dirs!
    let df_both = "FROM base:26.5\nWORKDIR /build-dir\nRUN echo step1\nWORKDIR /mid-dir\nRUN echo step2\nWORKDIR /final-dir\n";
    let _out3 = orch
        .execute(
            BuildJob {
                build_id: "b-wd-3".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_both.to_string()),
                    tags: vec!["wdboth:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let ensured = exec_state.ensured_workdirs.lock().unwrap().clone();
    assert!(
        ensured.iter().any(|(p, _)| p == "/build-dir"),
        "ensured={ensured:?}"
    );
    assert!(
        ensured.iter().any(|(p, _)| p == "/mid-dir"),
        "ensured={ensured:?}"
    );
    assert!(
        ensured.iter().any(|(p, _)| p == "/final-dir"),
        "ensured={ensured:?}"
    );
}

#[tokio::test]
async fn multistage_copy_from_isolates_same_basename_preserves_gui_profile_and_capture_aux_blobs() {
    let data_dir = tempfile::tempdir().unwrap();
    let base_aux_src = data_dir.path().join("orig-aux.img");
    std::fs::write(&base_aux_src, b"BASE-AUX-NVRAM-DEFAULT").unwrap();

    let mut base = hybrid_base_image();
    base.devices = Devices::desktop();
    base.aux_path = Some(base_aux_src.clone());

    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(Arc::new(MockResolver { base }), Arc::new(executor));

    // Two distinct upstream paths sharing basename `app.bin` copied by two separate COPY --from steps!
    let df = r#"
FROM base:gui AS builder
RUN EMIT_DUAL_BASENAME

FROM base:gui AS final
COPY --from=builder /dir_a/app.bin /out/alpha/
COPY --from=builder /dir_b/app.bin /out/beta/
"#;

    // 1. Default build (capture_aux = false): inherits base aux.img via BlobStore symlink & preserves MacosGui!
    let out1 = orch
        .execute(
            BuildJob {
                build_id: "b-gui-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["gui-app:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // P1 #3: GUI profile preserved!
    assert_eq!(out1.primary_image.devices, Devices::desktop());
    // P2 #6: BOTH same-basename upstream paths arrived cleanly at their distinct destinations!
    {
        let copied = exec_state.last_copied_files.lock().unwrap();
        assert_eq!(
            copied.get("/out/alpha/app.bin").map(Vec::as_slice),
            Some(b"ALPHA-PAYLOAD".as_slice())
        );
        assert_eq!(
            copied.get("/out/beta/app.bin").map(Vec::as_slice),
            Some(b"BETA-PAYLOAD".as_slice())
        );
    }
    // P2 #7: aux.img is a symlink into global BlobStore with matching content & digest!
    let aux1 = out1.primary_image.aux_path.as_ref().unwrap();
    assert!(
        std::fs::symlink_metadata(aux1)
            .unwrap()
            .file_type()
            .is_symlink(),
        "aux.img should be symlinked into BlobStore, not hard-copied!"
    );
    assert_eq!(std::fs::read(aux1).unwrap(), b"BASE-AUX-NVRAM-DEFAULT");
    let base_aux_digest = out1.primary_image.aux_digest.clone().unwrap();

    // 2. Opt-in `--capture-aux`: captures modified NVRAM/LocalPolicy into a NEW BlobStore entry!
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "b-gui-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some("FROM base:gui\nRUN nvram boot-args=-v\n".to_string()),
                    tags: vec!["gui-app:custom-nvram".to_string()],
                    capture_aux: Some(true),
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let aux2 = out2.primary_image.aux_path.as_ref().unwrap();
    assert!(std::fs::symlink_metadata(aux2)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(std::fs::read(aux2).unwrap(), b"MODIFIED-AUX-NVRAM-POLICY");
    let custom_aux_digest = out2.primary_image.aux_digest.clone().unwrap();
    assert_ne!(
        base_aux_digest, custom_aux_digest,
        "--capture-aux must record the new NVRAM/LocalPolicy blob digest!"
    );
}

#[tokio::test]
async fn default_build_saves_warm_snapshot_and_no_snapshot_opts_out() {
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, _exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    // 1. Default BuildRequest (`save_warm_snapshot: false`) emits `.obd` layers only and NEVER
    //    captures intermediate `builder-*` RAM checkpoints or attaches a dirty warm_snapshot_id!
    let out_default = orch
        .execute(
            BuildJob {
                build_id: "b-warm-default".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(
                        "FROM base:26.5\nRUN echo step-1\nRUN echo step-2\n".to_string(),
                    ),
                    tags: vec!["warm-app:default".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        out_default.primary_image.warm_snapshot_id.is_none(),
        "default build must emit .obd layers only without attaching a builder warm_snapshot_id"
    );

    // 2. Even when `save_warm_snapshot: true` (`--snapshot`), `BuildOrchestrator` must NOT save
    //    dirty per-step `builder-*` checkpoints (clean warming is performed post-registration by
    //    `nai-manager::warm_image`, or inherited only on metadata-only builds).
    let out_opt_in = orch
        .execute(
            BuildJob {
                build_id: "b-warm-optin".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some("FROM base:26.5\nRUN echo hello-snap\n".to_string()),
                    tags: vec!["warm-app:snap".to_string()],
                    save_warm_snapshot: Some(true),
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        out_opt_in.primary_image.warm_snapshot_id.is_none(),
        "disk-mutating orchestrator build must not attach dirty builder-* snapshot; nai-manager warms post-build"
    );

    // 3. Partial cache hit on a later step must NOT erroneously fork the stale base warm snapshot
    //    over newer cached `.obd` layers.
    let mut base_with_warm = hybrid_base_image();
    base_with_warm.warm_snapshot_id = Some("warm-base-0".to_string());
    let (exec2, exec2_state) = MockBuildExecutor::new();
    let orch2 = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: base_with_warm,
        }),
        Arc::new(exec2),
    );
    let _ = orch2
        .execute(
            BuildJob {
                build_id: "b-partial-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(
                        "FROM base:26.5\nRUN echo cached-prefix\nRUN echo tail-v1\n".to_string(),
                    ),
                    tags: vec!["partial:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    // First build started at step 0 (before any new disk layer), so it forked `warm-base-0`.
    assert_eq!(exec2_state.sessions_started.load(Ordering::SeqCst), 1);
    assert_eq!(exec2_state.warm_snapshot_starts.load(Ordering::SeqCst), 1);

    let _ = orch2
        .execute(
            BuildJob {
                build_id: "b-partial-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(
                        "FROM base:26.5\nRUN echo cached-prefix\nRUN echo tail-v2\n".to_string(),
                    ),
                    tags: vec!["partial:v2".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    // Second build hit `cached-prefix` (.obd layer) and missed `tail-v2`, so it cold-booted
    // WITHOUT erroneously forking the stale base snapshot `warm-base-0`.
    assert_eq!(exec2_state.sessions_started.load(Ordering::SeqCst), 2);
    assert_eq!(exec2_state.warm_snapshot_starts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn build_inherits_startup_manifest_across_multistage_and_respects_no_startup_manifest() {
    let data_dir = tempfile::tempdir().unwrap();
    let parent_dir = tempfile::tempdir().unwrap();
    let parent_sm = parent_dir.path().join("startup-manifest.json");
    let sm_payload =
        br#"{"schema_version":1,"virtual_size":8589934592,"block_size_hint":262144,"ranges":[[0,65536]]}"#;
    std::fs::write(&parent_sm, sm_payload).unwrap();

    let mut base = hybrid_base_image();
    base.storage_block_size = Some(262_144);
    base.storage_prefetch = Some("startup-manifest".to_string());
    base.startup_manifest_path = Some(parent_sm.clone());

    let (executor, _exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(Arc::new(MockResolver { base }), Arc::new(executor));

    // 1. Default zero-parameter multi-stage build inherits Startup Manifest & block-size hints.
    let df = r#"
FROM base:26.5 AS mid
RUN echo mid
FROM mid AS final
RUN echo final
"#;
    let out = orch
        .execute(
            BuildJob {
                build_id: "b-sm-inherit".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["derived:inherit".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let img = &out.primary_image;
    assert_eq!(img.storage_block_size, Some(262_144));
    assert_eq!(img.storage_prefetch.as_deref(), Some("startup-manifest"));
    let child_sm = img
        .startup_manifest_path
        .as_ref()
        .expect("derived image must inherit startup_manifest_path");
    assert!(img.startup_manifest_digest.is_some());

    // Delete parent directory completely -> derived image's BlobStore symlink MUST stay intact!
    drop(parent_dir);
    assert_eq!(std::fs::read(child_sm).unwrap(), sm_payload);

    // Local assembled OCI manifest.json must carry the org.naios.storage.* annotations!
    let manifest_json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            data_dir
                .path()
                .join("images")
                .join("derived_inherit")
                .join("manifest.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest_json["annotations"]["org.naios.storage.block-size"],
        "262144"
    );
    assert_eq!(
        manifest_json["annotations"]["org.naios.storage.prefetch"],
        "startup-manifest"
    );
    assert_eq!(
        manifest_json["annotations"]["org.naios.storage.startup-manifest.digest"].as_str(),
        img.startup_manifest_digest.as_deref()
    );

    // 2. Explicit `--no-startup-manifest` drops Startup Manifest while preserving `block-size`!
    let out_optout = orch
        .execute(
            BuildJob {
                build_id: "b-sm-optout".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some("FROM base:26.5\nRUN echo optout\n".to_string()),
                    tags: vec!["derived:nosm".to_string()],
                    no_startup_manifest: Some(true),
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out_optout.primary_image.storage_block_size, Some(262_144));
    assert!(out_optout.primary_image.startup_manifest_path.is_none());
    assert!(out_optout.primary_image.startup_manifest_digest.is_none());
    assert!(out_optout.primary_image.storage_prefetch.is_none());
}

#[tokio::test]
async fn build_inherits_lineage_and_detached_kernel_layer_across_from() {
    let data_dir = tempfile::tempdir().unwrap();
    let kc_src = data_dir.path().join("custom-naios.im4p");
    std::fs::write(&kc_src, b"\xcf\xfa\xed\xfetest-detached-kernelcache").unwrap();

    let mut base = hybrid_base_image();
    base.kernel_path = Some(kc_src.clone());
    base.lineage = nai_protocol::ImageLineage {
        os_version: Some("26.5".to_string()),
        os_build: Some("25F71".to_string()),
        dyld_uuid: Some("E4F81234-5678-90AB-CDEF-1234567890AB".to_string()),
        variant: Some("minimal".to_string()),
        kernel_type: Some("naios-xnu".to_string()),
        kernel_digest: None,
    };

    let (executor, _exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(Arc::new(MockResolver { base }), Arc::new(executor));

    let out = orch
        .execute(
            BuildJob {
                build_id: "b-lineage".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some("FROM base:26.5\nRUN echo hi-lineage\n".to_string()),
                    tags: vec!["derived:lineage".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let img = &out.primary_image;
    assert_eq!(img.lineage.os_version.as_deref(), Some("26.5"));
    assert_eq!(img.lineage.os_build.as_deref(), Some("25F71"));
    assert_eq!(
        img.lineage.dyld_uuid.as_deref(),
        Some("E4F81234-5678-90AB-CDEF-1234567890AB")
    );
    assert_eq!(img.lineage.variant.as_deref(), Some("minimal"));
    assert_eq!(img.lineage.kernel_type.as_deref(), Some("naios-xnu"));
    assert!(img
        .lineage
        .kernel_digest
        .as_deref()
        .is_some_and(|d| d.starts_with("sha256:")));
    let kpath = img
        .kernel_path
        .as_ref()
        .expect("detached kernelcache.im4p must be inherited");
    assert!(std::fs::symlink_metadata(kpath)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        std::fs::read(kpath).unwrap(),
        b"\xcf\xfa\xed\xfetest-detached-kernelcache"
    );

    let manifest_bytes = std::fs::read(
        data_dir
            .path()
            .join("images")
            .join("derived_lineage")
            .join("manifest.json"),
    )
    .unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest_json["annotations"]["org.naios.os.version"], "26.5");
    let config: serde_json::Value = serde_json::from_slice(
        &std::fs::read(data_dir.path().join("images/derived_lineage/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(config["os.version"], "26.5");
    assert_eq!(manifest_json["annotations"]["org.naios.os.build"], "25F71");
    assert_eq!(
        manifest_json["annotations"]["org.naios.dyld.uuid"],
        "E4F81234-5678-90AB-CDEF-1234567890AB"
    );
    assert_eq!(
        manifest_json["annotations"]["org.naios.kernel.type"],
        "naios-xnu"
    );
    assert_eq!(
        manifest_json["annotations"]["org.naios.kernel.digest"].as_str(),
        img.lineage.kernel_digest.as_deref()
    );
}

#[tokio::test]
async fn orchestrator_run_mount_bind_from_image_attaches_layers_and_invalidates_cache_on_change() {
    struct MultiImageResolver {
        images: Arc<Mutex<BTreeMap<String, ResolvedBaseImage>>>,
    }
    #[async_trait]
    impl BaseImageResolver for MultiImageResolver {
        async fn resolve_base_image(&self, reference: &str) -> Result<ResolvedBaseImage> {
            self.images
                .lock()
                .unwrap()
                .get(reference)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown image '{reference}'"))
        }
    }

    let data_dir = tempfile::tempdir().unwrap();
    let gui_base = hybrid_base_image();
    let mut stock_v1 = hybrid_base_image();
    stock_v1.base_digest =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string();

    let images = Arc::new(Mutex::new(BTreeMap::from([
        ("macos:26.5-gui-base".to_string(), gui_base),
        ("macos:26.5-base".to_string(), stock_v1.clone()),
    ])));

    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MultiImageResolver {
            images: Arc::clone(&images),
        }),
        Arc::new(executor),
    );

    let df = r#"
FROM macos:26.5-gui-base
RUN --mount=type=bind,from=macos:26.5-base,source=/System/Library/Fonts,target=/mnt/fonts,ro \
    echo copy-fonts
"#;

    // 1. Cold build: attaches `bind-img-*` RO OverlayBD disk to SessionStartReq
    let out1 = orch
        .execute(
            BuildJob {
                build_id: "b-bind-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["ghostty:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out1.executed_steps, 1);
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 1);
    let bms = exec_state.observed_bind_mounts.lock().unwrap().clone();
    assert_eq!(bms.len(), 1);
    assert_eq!(bms[0].len(), 1);
    assert!(bms[0][0].starts_with("bind-img-"), "got {:?}", bms[0]);

    // 2. Identical rebuild with same stock digest -> 0-VM full cache hit!
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "b-bind-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["ghostty:v2".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out2.executed_steps, 0);
    assert_eq!(out2.cached_steps, 1);
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 1);

    // 3. Updating bound `macos:26.5-base` digest -> automatically invalidates cache & re-executes!
    let mut stock_v2 = stock_v1;
    stock_v2.base_digest =
        "sha256:2222222222222222222222222222222222222222222222222222222222222222".to_string();
    images
        .lock()
        .unwrap()
        .insert("macos:26.5-base".to_string(), stock_v2);

    let out3 = orch
        .execute(
            BuildJob {
                build_id: "b-bind-3".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["ghostty:v3".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out3.executed_steps, 1);
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_layered_disk_stages_cow_cache_hit_and_from_scratch_import_real_overlaybd() {
    use nai_storage::BlockBackend;

    let data_dir = tempfile::tempdir().unwrap();
    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    let df_v1 = r#"# syntax=ghcr.io/nai-vm/syntax:1
FROM base:26.5 AS builder

FROM builder AS l0-preboot
RUN --mount=type=disk,id=preboot,size=2M \
    MOCK_WRITE_DISK:preboot:0:aa MOCK_GUEST_FILE:/out/lineage.json={"os_version":"26.5","os_build":"25F71","dyld_uuid":"46E0097F-F385-36C8-84A9-A40D315A32D1"}

FROM builder AS l1-core
RUN --mount=type=disk,id=core,from=l0-preboot:preboot,mode=cow \
    MOCK_WRITE_DISK:core:4096:bb

FROM scratch AS headless
IMPORT --from=l0-preboot disk=preboot lineage=/out/lineage.json
IMPORT --from=l1-core    disk=core    diff-base=l0-preboot:preboot
LABEL org.naios.variant="minimal" org.nai-vm.devices=[]
"#;

    // 1. Cold build: executes l0-preboot (VM 1) + l1-core (VM 2), then zero-VM FROM scratch!
    let out1 = orch
        .execute(
            BuildJob {
                build_id: "m3-layered-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_v1.to_string()),
                    tags: vec!["macos:26.5-headless".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 2);
    assert_eq!(out1.primary_image.layer_refs.len(), 2);
    assert_eq!(
        out1.primary_image.lineage.os_version.as_deref(),
        Some("26.5")
    );
    assert_eq!(
        out1.primary_image.lineage.os_build.as_deref(),
        Some("25F71")
    );
    assert_eq!(
        out1.primary_image.lineage.dyld_uuid.as_deref(),
        Some("46E0097F-F385-36C8-84A9-A40D315A32D1")
    );
    assert_eq!(
        out1.primary_image.lineage.variant.as_deref(),
        Some("minimal")
    );

    // Verify the REAL host-compressed 2-layer OverlayBD stack byte-for-byte!
    let layer_paths: Vec<PathBuf> = out1
        .primary_image
        .layer_refs
        .iter()
        .map(|l| match l {
            LayerRef::Local { path, .. } => path.clone(),
            _ => panic!("expected local OverlayBD layer"),
        })
        .collect();
    let ro = nai_storage::OverlayBdBackend::open_read_only(&layer_paths, 512, None).unwrap();
    let mut buf = vec![0u8; 8192];
    ro.read_at(0, &mut buf).unwrap();
    assert!(
        buf[0..4096].iter().all(|&b| b == 0xaa),
        "Layer 0 data mismatch"
    );
    assert!(
        buf[4096..8192].iter().all(|&b| b == 0xbb),
        "Layer 1 diff data mismatch"
    );

    // 2. Modify ONLY `l1-core` (`0xbb` -> `0xcc`): `l0-preboot` MUST hit 0-VM BuildCache!
    let df_v2 = df_v1.replace(
        "MOCK_WRITE_DISK:core:4096:bb",
        "MOCK_WRITE_DISK:core:4096:cc",
    );
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "m3-layered-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_v2),
                    tags: vec!["macos:26.5-headless-v2".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // Only 1 new VM started (for l1-core); l0-preboot was a 0-VM cache hit!
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 3);
    let layer_paths2: Vec<PathBuf> = out2
        .primary_image
        .layer_refs
        .iter()
        .map(|l| match l {
            LayerRef::Local { path, .. } => path.clone(),
            _ => panic!("expected local OverlayBD layer"),
        })
        .collect();
    let ro2 = nai_storage::OverlayBdBackend::open_read_only(&layer_paths2, 512, None).unwrap();
    let mut buf2 = vec![0u8; 8192];
    ro2.read_at(0, &mut buf2).unwrap();
    assert!(buf2[0..4096].iter().all(|&b| b == 0xaa));
    assert!(buf2[4096..8192].iter().all(|&b| b == 0xcc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_kernel_dockerfile_zero_disk_rebuild_os_build_fail_fast_and_data_disk() {
    let data_dir = tempfile::tempdir().unwrap();
    let mut gui_base = hybrid_base_image();
    gui_base.lineage.os_version = Some("26.5".to_string());
    gui_base.lineage.os_build = Some("25F71".to_string());
    gui_base.devices = Devices::desktop();

    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: gui_base.clone(),
        }),
        Arc::new(executor),
    );

    // Register two kernels under `<data_dir>/kernels/<build>/naios/kernelcache.im4p`
    let good_kdir = data_dir.path().join("kernels/25F71/naios");
    std::fs::create_dir_all(&good_kdir).unwrap();
    std::fs::write(good_kdir.join("kernelcache.im4p"), b"IM4P-25F71-NAIOS").unwrap();

    let bad_kdir = data_dir.path().join("kernels/25E99/wrongkernel");
    std::fs::create_dir_all(&bad_kdir).unwrap();
    std::fs::write(bad_kdir.join("kernelcache.im4p"), b"IM4P-25E99-WRONG").unwrap();

    // 1. Orthogonal `--kernel naios` via FROM scratch zero-disk-rebuild inheritance
    let df_rebind = r#"# syntax=ghcr.io/nai-vm/syntax:1
FROM scratch AS custom
IMPORT --from=macos:26.5-gui-base
LABEL org.naios.boot_args="naios.free_page_report=1 serial=3"
"#;
    let out = orch
        .execute(
            BuildJob {
                build_id: "m3-kern-ok".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_rebind.to_string()),
                    tags: vec!["macos:26.5-gui-naios".to_string()],
                    kernel: Some("naios".to_string()),
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 0); // ZERO VMs!
    assert_eq!(out.primary_image.layer_refs, gui_base.layer_refs); // 100% shared disk layers!
    assert!(out.primary_image.kernel_path.is_some());
    assert_eq!(
        out.primary_image.lineage.kernel_type.as_deref(),
        Some("naios-xnu")
    );

    // 2. Mismatched `os_build` kernel (`25E99` vs `25F71`) MUST fail fast!
    let err = orch
        .execute(
            BuildJob {
                build_id: "m3-kern-bad".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_rebind.to_string()),
                    tags: vec!["macos:26.5-gui-bad".to_string()],
                    kernel: Some("wrongkernel".to_string()),
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .err()
        .expect("mismatched os_build kernel must fail fast");
    assert!(err.to_string().contains("25F71"), "{err}");

    // 3. Standalone `kind=data-disk` (`sim-disk.Dockerfile` pattern)
    let df_data = r#"# syntax=ghcr.io/nai-vm/syntax:1
FROM base:26.5 AS builder
RUN --mount=type=disk,id=sim,size=2M MOCK_WRITE_DISK:sim:0:dd

FROM scratch AS data-disk
IMPORT --from=builder disk=sim kind=data-disk
"#;
    let out_data = orch
        .execute(
            BuildJob {
                build_id: "m3-sim-disk".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df_data.to_string()),
                    tags: vec!["ios-sim:26.5".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out_data.primary_image.kind, ImageKind::DataDisk);
    assert!(out_data.primary_image.aux_path.is_none());
    assert!(out_data.primary_image.ecid.is_none());
    assert_eq!(out_data.primary_image.layer_refs.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rootfs_omitted_entry_does_not_falsely_satisfy_root_consuming_target() {
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    let df = r#"# syntax=ghcr.io/nai-vm/syntax:1
FROM base:26.5 AS producer
RUN echo write-root-file
RUN --mount=type=disk,id=outdisk,size=2M MOCK_WRITE_DISK:outdisk:0:aa

FROM scratch AS disk-out
IMPORT --from=producer disk=outdisk kind=data-disk
"#;

    // 1. Build `--target disk-out`: `producer`'s root disk is NOT consumed, so its root seal is
    //    skipped (`rootfs_omitted = true`).
    let out1 = orch
        .execute(
            BuildJob {
                build_id: "omit-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    target: Some("disk-out".to_string()),
                    tags: vec!["disk-out:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out1.primary_image.layer_refs.len(), 1);
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 1);

    // 2. Build `--target producer`: now `producer`'s root disk IS consumed! It MUST NOT falsely
    //    cache-hit the `rootfs_omitted` entry as an empty layer; it must re-run and seal a real layer!
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "omit-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    target: Some("producer".to_string()),
                    tags: vec!["producer:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        exec_state.sessions_started.load(Ordering::SeqCst),
        2,
        "building root-consuming target after rootfs_omitted cache must miss and execute VM"
    );
    assert_eq!(
        out2.primary_image.layer_refs.len(),
        3,
        "producer must now include its newly sealed rootfs delta layer on top of base's 2 layers"
    );

    // 3. Re-building `--target producer` now hits the sealed non-omitted cache entry (0 VM!).
    let _out3 = orch
        .execute(
            BuildJob {
                build_id: "omit-3".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    target: Some("producer".to_string()),
                    tags: vec!["producer:v2".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn zero_copy_stage_bind_copy_from_skips_host_export_and_deduplicates_slots() {
    struct BindCopyState {
        sessions_started: AtomicUsize,
        host_exports: AtomicUsize,
        bind_copies: Mutex<Vec<(String, Vec<String>, String)>>,
        observed_bind_slots: Mutex<Vec<Vec<String>>>,
    }
    struct BindCopyExecutor(Arc<BindCopyState>);
    struct BindCopySession {
        state: Arc<BindCopyState>,
        dirty: Vec<u8>,
    }

    #[async_trait]
    impl BuildExecutor for BindCopyExecutor {
        fn rootfs_fs(&self) -> RootfsFsKind {
            RootfsFsKind::Apfs
        }
        fn host_abi(&self) -> String {
            "darwin-arm64-bindcopy-v1".to_string()
        }
        fn supports_stage_bind_copy(&self) -> bool {
            true
        }
        async fn start_session(
            &self,
            req: SessionStartReq,
            _cancel: CancellationToken,
        ) -> Result<Box<dyn BuildSession>> {
            self.0.sessions_started.fetch_add(1, Ordering::SeqCst);
            let slots: Vec<String> = req.bind_mounts.iter().map(|b| b.id.clone()).collect();
            self.0.observed_bind_slots.lock().unwrap().push(slots);
            Ok(Box::new(BindCopySession {
                state: Arc::clone(&self.0),
                dirty: Vec::new(),
            }))
        }
    }

    #[async_trait]
    impl BuildSession for BindCopySession {
        async fn apply_copy(
            &mut self,
            _op: &CopyOp,
            _staged_host_dir: &Path,
            _ctx: &StepExecCtx,
        ) -> Result<()> {
            panic!("stage-bind COPY --from must not fall back to host-staged apply_copy")
        }
        async fn apply_copy_from_stage_bind(
            &mut self,
            op: &CopyOp,
            slot_id: &str,
            src_paths: &[String],
            _ctx: &StepExecCtx,
        ) -> Result<()> {
            self.state.bind_copies.lock().unwrap().push((
                slot_id.to_string(),
                src_paths.to_vec(),
                op.dest.clone(),
            ));
            self.dirty.extend_from_slice(
                format!("bindcopy:{slot_id}:{:?}->{}", src_paths, op.dest).as_bytes(),
            );
            Ok(())
        }
        async fn apply_run(
            &mut self,
            op: &RunOp,
            _ctx: &StepExecCtx,
            _observer: &dyn BuildObserver,
            _cancel: CancellationToken,
        ) -> Result<RunOutcome> {
            self.dirty
                .extend_from_slice(format!("{:?}", op.command).as_bytes());
            Ok(RunOutcome {
                exit_code: 0,
                signal: None,
            })
        }
        async fn export_stage_files(
            &mut self,
            _guest_paths: &[String],
            _host_dest_dir: &Path,
        ) -> Result<()> {
            self.state.host_exports.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn commit_layer(
            &mut self,
            blob_store: &BlobStore,
            opts: CommitLayerOpts,
        ) -> Result<CommittedLayer> {
            if opts.skip_root_seal || self.dirty.is_empty() {
                self.dirty.clear();
                return Ok(CommittedLayer {
                    empty: true,
                    digest: None,
                    size_bytes: 0,
                    blob_path: None,
                    builder_snapshot_id: None,
                    host_abi: Some("darwin-arm64-bindcopy-v1".to_string()),
                    captured_aux: None,
                });
            }
            let payload = std::mem::take(&mut self.dirty);
            let (digest, size_bytes, blob_path) =
                blob_store.ingest_bytes(&mock_layer(&opts.compression, &payload))?;
            Ok(CommittedLayer {
                empty: false,
                digest: Some(digest),
                size_bytes,
                blob_path: Some(blob_path),
                builder_snapshot_id: None,
                host_abi: Some("darwin-arm64-bindcopy-v1".to_string()),
                captured_aux: None,
            })
        }
        async fn finish(self: Box<Self>, _keep_vm: bool) -> Result<Option<String>> {
            Ok(None)
        }
    }

    let data_dir = tempfile::tempdir().unwrap();
    let state = Arc::new(BindCopyState {
        sessions_started: AtomicUsize::new(0),
        host_exports: AtomicUsize::new(0),
        bind_copies: Mutex::new(Vec::new()),
        observed_bind_slots: Mutex::new(Vec::new()),
    });
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(BindCopyExecutor(Arc::clone(&state))),
    );

    let df = r#"
FROM base:26.5 AS clt
RUN echo install-clt

FROM base:26.5 AS final
COPY --from=clt /Library/Developer/CommandLineTools /Library/Developer/CommandLineTools
COPY --from=clt /Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.plist /Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.plist
"#;

    let out1 = orch
        .execute(
            BuildJob {
                build_id: "bc-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["bc:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out1.executed_steps, 3);
    assert_eq!(
        state.host_exports.load(Ordering::SeqCst),
        0,
        "zero-copy COPY --from must NOT invoke host tar export_stage_files"
    );
    let slots = state.observed_bind_slots.lock().unwrap().clone();
    assert_eq!(slots.len(), 2);
    assert!(slots[0].is_empty());
    assert_eq!(
        slots[1],
        vec!["bind-stg-0".to_string()],
        "two COPY --from=clt steps must share 1 deduplicated RO virtio-blk bind slot"
    );
    assert_eq!(state.bind_copies.lock().unwrap().len(), 2);

    // Second build with identical inputs hits cache cleanly with 0 VMs!
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "bc-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["bc:v2".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out2.executed_steps, 0);
    assert_eq!(state.sessions_started.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn compression_precedence_aliases_and_cache_isolation() {
    let data = tempfile::tempdir().unwrap();
    let (executor, state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );
    for (idx, (header, flag, wanted, executed)) in [
        ("", None, "zstd", 1),
        ("# nai-compression=compressed", None, "zstd", 0),
        ("# nai-compression=lz4", None, "lz4", 1),
        ("# nai-compression=raw", Some("lz4"), "lz4", 0),
        ("# nai-compression=lz4", Some("none"), "raw", 1),
        ("# nai-compression=raw", None, "raw", 0),
        ("# nai-compression=raw", Some("zstd"), "zstd", 0),
    ]
    .into_iter()
    .enumerate()
    {
        let out = orch
            .execute(
                BuildJob {
                    build_id: format!("codec-{idx}"),
                    node_id: "local".into(),
                    data_dir: data.path().to_path_buf(),
                    request: BuildRequest {
                        dockerfile_inline: Some(format!(
                            "{header}\nFROM base:26.5\nRUN echo codec\n"
                        )),
                        tags: vec![format!("test:codec{idx}")],
                        compression: flag.map(str::to_owned),
                        ..Default::default()
                    },
                    context_dir: None,
                    secret_values: BTreeMap::new(),
                },
                CollectingObserver::new(),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(out.executed_steps, executed, "case {idx}");
        assert!(out.primary_image.layers[0]
            .to_string_lossy()
            .ends_with(&format!(".{wanted}.obd")));
        let dir = out.primary_image.layers[0].parent().unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
        assert_eq!(
            config["nai"]["compression"],
            if wanted == "zstd" { "zstd" } else { "mixed" }
        );
        if executed == 1 {
            assert_eq!(
                state.commits.lock().unwrap().last().unwrap().compression,
                wanted
            );
        }
    }
}

#[test]
fn effective_build_options_priority_and_clamp_warnings() {
    use nai_build::{
        resolve_effective_build_options, BuildDirectives, BuildNetworkMode, BuildResourceLimits,
        StartupManifestMode,
    };

    let directives = BuildDirectives {
        compression: Some("lz4".to_string()),
        squash: Some(true),
        snapshot: Some(true),
        capture_aux: Some(true),
        startup_manifest: Some(StartupManifestMode::None),
        build_cpus: Some(16),
        build_memory_mb: Some(32 * 1024),
        build_network: Some(BuildNetworkMode::None),
        build_timeout_secs: Some(7200),
    };
    let limits = BuildResourceLimits {
        max_cpus: 8,
        max_memory_mib: 16 * 1024,
        max_timeout_secs: 3600,
    };

    // 1. CLI unset -> inherits directives and clamps resource directives with WARN messages
    let (eff, warns) =
        resolve_effective_build_options(&BuildRequest::default(), &directives, &limits).unwrap();
    assert_eq!(eff.compression, "lz4");
    assert!(eff.squash);
    assert!(eff.save_warm_snapshot);
    assert!(eff.capture_aux);
    assert!(eff.no_startup_manifest);
    assert_eq!(eff.build_network, BuildNetworkMode::None);
    assert_eq!(eff.cpus, 8);
    assert_eq!(eff.memory_mib, 16 * 1024);
    assert_eq!(eff.step_timeout_secs, Some(3600));
    assert_eq!(warns.len(), 3);
    assert!(warns[0].contains("build-cpus=16") && warns[0].contains("clamped to 8"));
    assert!(warns[1].contains("build-memory=32768MiB") && warns[1].contains("clamped to 16384MiB"));
    assert!(warns[2].contains("build-timeout=7200s") && warns[2].contains("clamped to 3600s"));

    // 2. Reverse CLI flags (`Some(false)`) override `true` directives cleanly
    let req_override = BuildRequest {
        compression: Some("raw".to_string()),
        squash: Some(false),
        save_warm_snapshot: Some(false),
        capture_aux: Some(false),
        no_startup_manifest: Some(false),
        network_mode: Some("nat".to_string()),
        cpus: Some(4),
        memory_mib: Some(4096),
        step_timeout_secs: Some(600),
        profile: Some("gui".to_string()),
        ..Default::default()
    };
    let (eff2, warns2) =
        resolve_effective_build_options(&req_override, &directives, &limits).unwrap();
    assert_eq!(eff2.compression, "raw");
    assert!(!eff2.squash);
    assert!(!eff2.save_warm_snapshot);
    assert!(!eff2.capture_aux);
    assert!(!eff2.no_startup_manifest);
    assert_eq!(eff2.build_network, BuildNetworkMode::Nat);
    assert_eq!(eff2.cpus, 4);
    assert_eq!(eff2.memory_mib, 4096);
    assert_eq!(eff2.step_timeout_secs, Some(600));
    assert_eq!(eff2.profile_override, Some(Devices::desktop()));
    assert!(warns2.is_empty());
}

#[tokio::test]
async fn multistage_recommend_labels_inherit_override_and_persist_to_manifest() {
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, _state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    let df = "\
FROM base:26.5 AS base
RUN echo base
LABEL org.nai-vm.devices=[] \\
      org.nai-vm.recommend.cpus=\"4\" \\
      org.nai-vm.recommend.memory=\"8G\" \\
      org.nai-vm.boot-args=\"-v keepsyms=1\"

FROM base AS gui
RUN echo gui
LABEL org.nai-vm.devices='[{\"type\":\"display\",\"width\":1920,\"height\":1080,\"scale\":2},{\"type\":\"gpu\"}]' \\
      org.nai-vm.recommend.cpus=\"8\" \\
      org.nai-vm.boot-args=\"\"
";

    // Build `base` target -> gets 4c / 8G / headless / boot-args="-v keepsyms=1"
    let out_base = orch
        .execute(
            BuildJob {
                build_id: "b-rec-base".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    target: Some("base".to_string()),
                    tags: vec!["rec:base".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out_base.primary_image.devices, Devices::default());
    assert_eq!(
        out_base.primary_image.boot_args.as_deref(),
        Some("-v keepsyms=1")
    );
    let rec_base = out_base.primary_image.recommend.as_ref().unwrap();
    assert_eq!(rec_base.cpus, Some(4));
    assert_eq!(rec_base.memory_mb, Some(8192));

    // Build `gui` target -> inherits memory=8G, overrides cpus=8 & profile=gui, adds display, clears boot-args
    let out_gui = orch
        .execute(
            BuildJob {
                build_id: "b-rec-gui".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    target: Some("gui".to_string()),
                    tags: vec!["rec:gui".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out_gui.primary_image.devices.display_size(), (1920, 1080));
    assert_eq!(out_gui.primary_image.boot_args, None);
    let rec_gui = out_gui.primary_image.recommend.as_ref().unwrap();
    assert_eq!(rec_gui.cpus, Some(8));
    assert_eq!(rec_gui.memory_mb, Some(8192));
    assert!(out_gui.primary_image.devices.hidpi());

    // Verify OCI config.json on disk carries `nai.recommend`
    let dir = out_gui.primary_image.layers[0].parent().unwrap();
    let cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(
        cfg["nai"]["devices"],
        serde_json::json!(out_gui.primary_image.devices)
    );
    assert_eq!(cfg["nai"]["recommend"]["cpus"], 8);
    assert_eq!(cfg["nai"]["recommend"]["memoryMb"], 8192);
    assert!(cfg["nai"]["recommend"].get("display").is_none());

    // CLI `--profile headless` overrides `LABEL org.nai-vm.devices`
    let out_cli_override = orch
        .execute(
            BuildJob {
                build_id: "b-rec-cli".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    target: Some("gui".to_string()),
                    profile: Some("headless".to_string()),
                    tags: vec!["rec:cli".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out_cli_override.primary_image.devices, Devices::default());
}

#[tokio::test]
async fn run_cache_tracks_boot_inputs_on_an_unchanged_disk() {
    let data = tempfile::tempdir().unwrap();
    let mut base = hybrid_base_image();
    for (i, expected) in [1, 0, 1, 1, 0, 1, 0, 0].into_iter().enumerate() {
        match i {
            2 => base.lineage.kernel_digest = Some(format!("sha256:{}", "a".repeat(64))),
            3 => base.boot_args = Some("-v serial=3".into()),
            // An unknown version and an explicit 26.5 must have separate cache entries.
            5 => base.os_version = None,
            7 => base.os_version = Some("26.5".into()),
            _ => {}
        }
        let (executor, _) = MockBuildExecutor::new();
        let orch = BuildOrchestrator::new(
            Arc::new(MockResolver { base: base.clone() }),
            Arc::new(executor),
        );
        let result = orch
            .execute(
                BuildJob {
                    build_id: format!("boot-{i}"),
                    node_id: "local".into(),
                    data_dir: data.path().to_owned(),
                    request: BuildRequest {
                        dockerfile_inline: Some("FROM base:26.5\nRUN uname -a > /release\n".into()),
                        tags: vec!["cache:boot".into()],
                        ..Default::default()
                    },
                    context_dir: None,
                    secret_values: BTreeMap::new(),
                },
                CollectingObserver::new(),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(result.executed_steps, expected, "build {i}");
    }
}

#[tokio::test]
async fn build_resource_directives_do_not_bust_cache_while_network_directive_does() {
    let data_dir = tempfile::tempdir().unwrap();
    let (executor, _state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(executor),
    );

    // 1. Initial build with 4c/8G/10m
    let out1 = orch
        .execute(
            BuildJob {
                build_id: "b-cache-1".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(
                        "# nai-build-cpus=4\n# nai-build-memory=8G\n# nai-build-timeout=10m\nFROM base:26.5\nRUN echo hello\n"
                            .to_string(),
                    ),
                    tags: vec!["cache:v1".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out1.executed_steps, 1);

    // 2. Changing only build-cpus / build-memory / build-timeout must 100% hit cache!
    let out2 = orch
        .execute(
            BuildJob {
                build_id: "b-cache-2".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(
                        "# nai-build-cpus=8\n# nai-build-memory=16G\n# nai-build-timeout=30m\nFROM base:26.5\nRUN echo hello\n"
                            .to_string(),
                    ),
                    tags: vec!["cache:v2".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out2.executed_steps, 0);
    assert_eq!(out2.cached_steps, 1);

    // 3. Changing `# nai-build-network=none` changes effective RunOp.network -> cache miss!
    let out3 = orch
        .execute(
            BuildJob {
                build_id: "b-cache-3".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(
                        "# nai-build-network=none\nFROM base:26.5\nRUN echo hello\n".to_string(),
                    ),
                    tags: vec!["cache:v3".to_string()],
                    ..Default::default()
                },
                context_dir: None,
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out3.executed_steps, 1);
    assert_eq!(out3.cached_steps, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_scratch_direct_kernel_ext4_imports_from_context_without_macos_or_aux_leak() {
    let data_dir = tempfile::tempdir().unwrap();
    let ctx_dir = tempfile::tempdir().unwrap();

    // Synthesize a 2 MiB raw disk whose GPT p1 carries BASIC_DATA GUID (as an ext4 rootfs might).
    // DirectKernel + Ext4 sealing MUST NOT rewrite p1 GUID to Apple_APFS_ISC!
    let mut raw_disk = vec![0u8; 2 * 1024 * 1024];
    const GPT_GUID_BASIC_DATA: [u8; 16] = [
        0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99,
        0xc7,
    ];
    raw_disk[512..520].copy_from_slice(b"EFI PART");
    raw_disk[1024..1040].copy_from_slice(&GPT_GUID_BASIC_DATA);
    std::fs::write(ctx_dir.path().join("puredarwin-minimal.raw"), &raw_disk).unwrap();
    std::fs::write(
        ctx_dir.path().join("kc-arm64.macho"),
        b"\xcf\xfa\xed\xfefake-puredarwin-kc",
    )
    .unwrap();

    let (exec, exec_state) = MockBuildExecutor::new();
    let orch = BuildOrchestrator::new(
        Arc::new(MockResolver {
            base: hybrid_base_image(),
        }),
        Arc::new(exec),
    );

    let df = r#"# syntax=ghcr.io/nai-vm/syntax:1
FROM scratch AS puredarwin-base
IMPORT machine=nai-virt-arm64-v1 fs=ext4 disk=puredarwin-minimal.raw kernel=kc-arm64.macho
LABEL org.naios.boot_args="serial=3 -nogzalloc_mode no_interrupt_masked_debug=1"
"#;

    let out = orch
        .execute(
            BuildJob {
                build_id: "pd-scratch-0".to_string(),
                node_id: "local".to_string(),
                data_dir: data_dir.path().to_path_buf(),
                request: BuildRequest {
                    dockerfile_inline: Some(df.to_string()),
                    tags: vec!["puredarwin:minimal".to_string()],
                    ..Default::default()
                },
                context_dir: Some(ctx_dir.path().to_path_buf()),
                secret_values: BTreeMap::new(),
            },
            CollectingObserver::new(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(exec_state.sessions_started.load(Ordering::SeqCst), 0); // Zero macOS VMs!
    assert_eq!(
        out.primary_image.machine_type,
        nai_protocol::MachineType::NaiVirtArm64V1
    );
    assert_eq!(
        out.primary_image.rootfs_fs,
        nai_protocol::RootfsFsKind::Ext4
    );
    assert!(out.primary_image.aux_path.is_none());
    assert!(out.primary_image.ecid.is_none());
    assert!(out.primary_image.kernel_path.is_some());
    assert!(out.primary_image.lineage.os_version.is_none());
    let image_dir = data_dir.path().join("images/puredarwin_minimal");
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(image_dir.join("config.json")).unwrap()).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(image_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(config["os"], "darwin");
    assert!(config.get("os.version").is_none());
    assert!(manifest["annotations"]
        .get("org.naios.os.version")
        .is_none());
    assert_eq!(out.primary_image.layer_refs.len(), 1);
    assert_eq!(
        out.primary_image.boot_args.as_deref(),
        Some("serial=3 -nogzalloc_mode no_interrupt_masked_debug=1")
    );

    // Verify GPT partition 1 GUID inside the sealed OverlayBD layer was NOT mutated to Apple_APFS_ISC.
    let layer_path = match &out.primary_image.layer_refs[0] {
        LayerRef::Local { path, .. } => path.clone(),
        other => panic!("expected local layer, got {other:?}"),
    };
    let obd =
        nai_storage::OverlayBdBackend::open_read_only(std::slice::from_ref(&layer_path), 512, None)
            .unwrap();
    let mut sector2 = [0u8; 512];
    nai_storage::BlockBackend::read_at(&obd, 1024, &mut sector2).unwrap();
    assert_eq!(
        &sector2[0..16],
        &GPT_GUID_BASIC_DATA,
        "DirectKernel+Ext4 sealing MUST preserve GPT p1 GUID verbatim"
    );
}

#[tokio::test]
async fn stage_cannot_boot_data_or_use_replaced_assets_in_place() {
    for (kind, steps, expected) in [
        (
            ImageKind::System,
            "IMPORT kernel=kernel\nRUN uname -a",
            "new FROM",
        ),
        (ImageKind::DataDisk, "WORKDIR /workspace", "data-disk"),
        (ImageKind::DataDisk, "RUN true", "data-disk"),
    ] {
        let data = tempfile::tempdir().unwrap();
        let mut base = hybrid_base_image();
        base.image_kind = kind;
        let (executor, state) = MockBuildExecutor::new();
        let orch = BuildOrchestrator::new(Arc::new(MockResolver { base }), Arc::new(executor));
        let result = orch
            .execute(
                BuildJob {
                    build_id: "invalid-stage".into(),
                    node_id: "local".into(),
                    data_dir: data.path().to_owned(),
                    request: BuildRequest {
                        dockerfile_inline: Some(format!(
                            "# syntax=ghcr.io/nai-vm/syntax:1\nFROM base:26.5\n{steps}\n"
                        )),
                        tags: vec!["invalid:test".into()],
                        ..Default::default()
                    },
                    context_dir: None,
                    secret_values: BTreeMap::new(),
                },
                CollectingObserver::new(),
                CancellationToken::new(),
            )
            .await;
        let err = result.err().expect("invalid build must fail");
        assert!(format!("{err:#}").contains(expected), "{err:#}");
        assert_eq!(state.sessions_started.load(Ordering::SeqCst), 0);
    }
}
