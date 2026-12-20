//! End-to-end `BuildOrchestrator` implementing the Stage-DAG build state machine (§6.1):
//! Longest Cached Prefix matching, 0-VM full-hit shortcut, multi-stage `COPY --from=<stage>`,
//! `--squash`, `--no-cache`, `BuildLease` GC protection, cancellation, `--keep-failed-vm`, and
//! hybrid OCI image assembly.

use crate::cache::{
    compute_copy_content_hash, compute_inline_content_hash, compute_step_cache_key, BuildCache,
    BuildLease, CacheEntry, CacheKeyInput,
};
use crate::dockerfile::{parse_dockerfile, ParseOptions};
use crate::dockerignore::{collect_context_entries, stage_entries_to_dir, ContextEntry, DockerIgnore};
use crate::executor::{
    BaseImageResolver, BuildExecutor, BuildObserver, CommitLayerOpts, ResolvedBaseImage,
    SessionBindBacking, SessionBindMount, SessionStartReq, StepExecCtx,
};
use crate::manifest::{
    assemble_image, utc_rfc3339_now, AssembleImageInput, AssembledImage, OciHistoryEntry,
};
use crate::plan::{BaseSource, BindSource, BuildStep, CopySource, MetaOp, RunMount};
use anyhow::{anyhow, bail, Context, Result};
use nai_protocol::{
    BuildEvent, BuildRequest, BuildSummary, ImageBuildProvenance, ImageRecord, ImageRuntimeConfig,
    LayerRef,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// Completed build outcome returned by [`BuildOrchestrator::execute`].
pub struct BuildOutcome {
    pub build_id: String,
    pub primary_image: ImageRecord,
    pub tagged_images: Vec<ImageRecord>,
    pub manifest_digest: String,
    pub cached_steps: usize,
    pub executed_steps: usize,
    pub total_duration_ms: u64,
}

/// Inputs to [`BuildOrchestrator::execute`].
pub struct BuildJob {
    pub build_id: String,
    pub node_id: String,
    pub data_dir: PathBuf,
    pub request: BuildRequest,
    /// Optional unpacked build context directory on host (required if Dockerfile has context `COPY`).
    pub context_dir: Option<PathBuf>,
    /// Secret bytes indexed by secret `id` (held in-memory only; never written to disk/history).
    pub secret_values: BTreeMap<String, Vec<u8>>,
}

struct StageResult {
    base_digest: String,
    last_cache_key: String,
    image_kind: nai_protocol::ImageKind,
    rootfs_fs: nai_protocol::RootfsFsKind,
    boot_contract: nai_protocol::BootContractKind,
    profile: nai_protocol::MachineProfile,
    os_version: Option<String>,
    lineage: nai_protocol::ImageLineage,
    kernel_path: Option<PathBuf>,
    virtual_size: u64,
    layer_refs: Vec<LayerRef>,
    aux_path: Option<PathBuf>,
    aux_digest: Option<String>,
    storage_block_size: Option<u64>,
    storage_prefetch: Option<String>,
    startup_manifest_path: Option<PathBuf>,
    startup_manifest_digest: Option<String>,
    boot_args: Option<String>,
    ecid: Option<u64>,
    runtime_config: ImageRuntimeConfig,
    history: Vec<OciHistoryEntry>,
    warm_snapshot_id: Option<String>,
    /// Exported directory on host containing isolated `p{idx}/` slots for downstream `COPY --from=<this_stage>`.
    exported_stage_dir: Option<tempfile::TempDir>,
    /// Map of exact guest source path -> isolated host slot directory (`export_tmp/p{idx}`).
    exported_stage_slots: HashMap<String, PathBuf>,
}

/// High-level build engine orchestrating Dockerfile parsing, caching, multi-stage execution, and
/// OCI image assembly over any [`BuildExecutor`].
pub struct BuildOrchestrator {
    resolver: Arc<dyn BaseImageResolver>,
    executor: Arc<dyn BuildExecutor>,
}

impl BuildOrchestrator {
    pub fn new(resolver: Arc<dyn BaseImageResolver>, executor: Arc<dyn BuildExecutor>) -> Self {
        Self { resolver, executor }
    }

    pub async fn execute(
        &self,
        job: BuildJob,
        observer: Arc<dyn BuildObserver>,
        cancel: CancellationToken,
    ) -> Result<BuildOutcome> {
        let start_time = Instant::now();
        let req = &job.request;

        // Resolve Dockerfile path (for per-Dockerfile `<dockerfile>.dockerignore` lookup) and text.
        let resolved_df_path: Option<PathBuf> = req.dockerfile.as_deref().map(|rel| {
            let p = Path::new(rel);
            if p.is_absolute() {
                p.to_path_buf()
            } else if let Some(ctx) = job.context_dir.as_deref() {
                ctx.join(p)
            } else {
                p.to_path_buf()
            }
        });
        let dockerfile_text = if let Some(ref inline) = req.dockerfile_inline {
            inline.clone()
        } else {
            let df_path = resolved_df_path.clone().unwrap_or_else(|| match job.context_dir.as_deref() {
                Some(ctx) => ctx.join("Dockerfile"),
                None => PathBuf::from("Dockerfile"),
            });
            std::fs::read_to_string(&df_path)
                .with_context(|| format!("read Dockerfile '{}'", df_path.display()))?
        };

        // Decode any base64 secrets passed inside `BuildRequest.secrets` (merged with `job.secret_values`).
        let mut secrets = job.secret_values.clone();
        for (id, b64_val) in &req.secrets {
            if !secrets.contains_key(id) {
                use base64::Engine as _;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(b64_val)
                    .unwrap_or_else(|_| b64_val.as_bytes().to_vec());
                secrets.insert(id.clone(), decoded);
            }
        }

        // 1. Parse Dockerfile into Stage-DAG BuildPlan
        let plan = parse_dockerfile(
            &dockerfile_text,
            &ParseOptions {
                build_args: req.build_args.clone(),
                target: req.target.clone(),
            },
        )?;
        let required_stages = plan.required_stages();
        let total_steps: usize = required_stages
            .iter()
            .map(|&s| plan.stages[s].steps.len())
            .sum();

        // Collect guest paths that downstream stages need via `COPY --from=<stage_idx>`
        let mut stage_export_paths: HashMap<usize, Vec<String>> = HashMap::new();
        for &s_idx in &required_stages {
            for step in &plan.stages[s_idx].steps {
                if let BuildStep::Copy(cp) = step {
                    if let CopySource::Stage { stage_idx, paths } = &cp.source {
                        let slot = stage_export_paths.entry(*stage_idx).or_default();
                        for p in paths {
                            if !slot.contains(p) {
                                slot.push(p.clone());
                            }
                        }
                    }
                }
            }
        }

        // Load `<dockerfile>.dockerignore` (BuildKit multi-Dockerfile convention) or fallback to `.dockerignore`
        let docker_ignore = match job.context_dir.as_deref() {
            Some(dir) => DockerIgnore::for_dockerfile(dir, resolved_df_path.as_deref())?,
            None => DockerIgnore::default(),
        };

        // 2. Open BuildCache & acquire crash-safe BuildLease lock
        let cache = BuildCache::open(&job.data_dir)?;
        let mut lease = BuildLease::acquire(&job.data_dir, &job.build_id)?;

        observer.on_event(BuildEvent::Started {
            build_id: job.build_id.clone(),
            total_steps,
            stage: plan.stages[plan.target_stage].name.clone(),
        });

        let mut stage_results: HashMap<usize, StageResult> = HashMap::new();
        let mut resolved_bind_images: HashMap<String, ResolvedBaseImage> = HashMap::new();
        let mut global_step_cursor = 0usize;
        let mut cached_steps = 0usize;
        let mut executed_steps = 0usize;
        let host_abi = self.executor.host_abi();
        let compression = req
            .compression
            .clone()
            .unwrap_or_else(|| "zstd".to_string());

        // 3. Execute required stages in topological order
        for &stage_idx in &required_stages {
            if cancel.is_cancelled() {
                observer.on_event(BuildEvent::Error {
                    message: "build cancelled by client".to_string(),
                    step_index: Some(global_step_cursor),
                    exit_code: None,
                    kept_vm_id: None,
                });
                bail!("build cancelled by client");
            }
            let stage = &plan.stages[stage_idx];
            let stage_label = stage
                .name
                .clone()
                .unwrap_or_else(|| format!("stage-{stage_idx}"));

            // Resolve base image or parent stage
            let base: ResolvedBaseImage = match &stage.base {
                BaseSource::ImageRef { reference } => {
                    self.resolver.resolve_base_image(reference).await?
                }
                BaseSource::Stage(parent_idx) => {
                    let parent = stage_results.get(parent_idx).ok_or_else(|| {
                        anyhow!("parent stage {parent_idx} missing from topological order")
                    })?;
                    ResolvedBaseImage {
                        base_digest: parent.last_cache_key.clone(),
                        image_kind: parent.image_kind,
                        rootfs_fs: parent.rootfs_fs,
                        boot_contract: parent.boot_contract,
                        profile: parent.profile,
                        os_version: parent.os_version.clone(),
                        lineage: parent.lineage.clone(),
                        kernel_path: parent.kernel_path.clone(),
                        virtual_size: parent.virtual_size,
                        layer_refs: parent.layer_refs.clone(),
                        aux_path: parent.aux_path.clone(),
                        aux_digest: parent.aux_digest.clone(),
                        storage_block_size: parent.storage_block_size,
                        storage_prefetch: parent.storage_prefetch.clone(),
                        startup_manifest_path: parent.startup_manifest_path.clone(),
                        startup_manifest_digest: parent.startup_manifest_digest.clone(),
                        boot_args: parent.boot_args.clone(),
                        ecid: parent.ecid,
                        runtime_config: parent.runtime_config.clone(),
                        warm_snapshot_id: parent.warm_snapshot_id.clone(),
                    }
                }
            };

            // Validate executor compatibility (`rootfs_fs` gate per §6.1)
            if base.rootfs_fs != self.executor.rootfs_fs() {
                bail!(
                    "base image rootfs_fs {:?} is incompatible with build executor {:?}",
                    base.rootfs_fs,
                    self.executor.rootfs_fs()
                );
            }

            // Pin base local blobs + warm snapshot in BuildLease immediately!
            for lref in &base.layer_refs {
                if !lref.is_external() {
                    if let Some(d) = lref.digest() {
                        lease.pin_blob(d)?;
                    }
                }
            }
            if let Some(ref snap) = base.warm_snapshot_id {
                lease.pin_snapshot(snap)?;
            }

            // Pre-compute deterministic CacheKey & collected COPY entries for every step in this stage
            struct PreparedStep {
                global_idx: usize,
                cache_key: String,
                workdir: String,
                user: Option<String>,
                env: BTreeMap<String, String>,
                copy_entries: Vec<ContextEntry>,
            }

            let mut runtime_cfg = base.runtime_config.clone();
            let mut active_env = runtime_cfg.env.clone();
            let mut active_args: BTreeMap<String, String> = BTreeMap::new();
            let mut cur_workdir = runtime_cfg
                .workdir
                .clone()
                .unwrap_or_else(|| "/".to_string());
            let mut cur_user = runtime_cfg.user.clone();
            let mut parent_key = base.base_digest.clone();
            let os_ver = base.os_version.as_deref().unwrap_or("26.5");

            let mut prepared = Vec::with_capacity(stage.steps.len());
            for (local_idx, step) in stage.steps.iter().enumerate() {
                let mut copy_entries = Vec::new();
                let copy_hash = match step {
                    BuildStep::Copy(cp) => match &cp.source {
                        CopySource::Context { paths } => {
                            let ctx_dir = job.context_dir.as_deref().ok_or_else(|| {
                                anyhow!(
                                    "Dockerfile contains COPY from context ({:?}) but no build context was uploaded",
                                    paths
                                )
                            })?;
                            copy_entries =
                                collect_context_entries(ctx_dir, &docker_ignore, paths)?;
                            Some(compute_copy_content_hash(&copy_entries)?)
                        }
                        CopySource::Inline { filename, content } => {
                            Some(compute_inline_content_hash(filename, content))
                        }
                        CopySource::Stage { stage_idx: src_s, paths } => {
                            let dep = stage_results.get(src_s).ok_or_else(|| {
                                anyhow!("COPY --from stage {src_s} has not been built")
                            })?;
                            let _export_root = dep
                                .exported_stage_dir
                                .as_ref()
                                .ok_or_else(|| {
                                    anyhow!("COPY --from stage {src_s} had no exported artifacts")
                                })?;
                            // Each exported guest path lives in its own isolated slot directory (`p{idx}`)
                            // so distinct paths sharing a basename (e.g. `/a/foo` and `/b/foo`) never collide!
                            let mut merged: BTreeMap<String, ContextEntry> = BTreeMap::new();
                            for gp in paths {
                                let slot_dir = dep.exported_stage_slots.get(gp).ok_or_else(|| {
                                    anyhow!(
                                        "COPY --from stage {src_s} missing exported slot for '{gp}'"
                                    )
                                })?;
                                let rel_name = Path::new(gp)
                                    .file_name()
                                    .map(|f| f.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| ".".to_string());
                                let slot_entries = collect_context_entries(
                                    slot_dir,
                                    &DockerIgnore::default(),
                                    &[rel_name],
                                )?;
                                for e in slot_entries {
                                    merged.insert(e.staged_rel_path.clone(), e);
                                }
                            }
                            copy_entries = merged.into_values().collect();
                            Some(compute_copy_content_hash(&copy_entries)?)
                        }
                        CopySource::Image { reference, .. } => {
                            bail!(
                                "COPY --from=<external image '{}'> is not yet supported in Stage 1",
                                reference
                            );
                        }
                    },
                    BuildStep::Run(run) => {
                        let mut bind_digest_parts: Vec<String> = Vec::new();
                        for m in &run.mounts {
                            if let RunMount::Bind {
                                from,
                                source,
                                target,
                                readonly,
                            } = m
                            {
                                match from {
                                    BindSource::Context => {
                                        let ctx_dir = job.context_dir.as_deref().ok_or_else(|| {
                                            anyhow!(
                                                "RUN --mount=type=bind,source={source},target={target} requires a build context"
                                            )
                                        })?;
                                        let rel = source.trim_start_matches('/');
                                        let rel_arg = if rel.is_empty() { "." } else { rel };
                                        let entries = collect_context_entries(
                                            ctx_dir,
                                            &docker_ignore,
                                            &[rel_arg.to_string()],
                                        )?;
                                        let h = compute_copy_content_hash(&entries)?;
                                        bind_digest_parts.push(format!(
                                            "bind:ctx:{source}:{target}:{readonly}:{h}"
                                        ));
                                    }
                                    BindSource::Stage { stage_idx: src_s } => {
                                        let dep = stage_results.get(src_s).ok_or_else(|| {
                                            anyhow!(
                                                "RUN --mount=type=bind,from=stage:{src_s} has not been built"
                                            )
                                        })?;
                                        let top = dep
                                            .layer_refs
                                            .last()
                                            .and_then(|l| l.digest())
                                            .unwrap_or("stage-empty");
                                        bind_digest_parts.push(format!(
                                            "bind:stage:{src_s}:{top}:{source}:{target}"
                                        ));
                                    }
                                    BindSource::Image { reference } => {
                                        if !resolved_bind_images.contains_key(reference) {
                                            let img =
                                                self.resolver.resolve_base_image(reference).await?;
                                            resolved_bind_images.insert(reference.clone(), img);
                                        }
                                        let img = &resolved_bind_images[reference];
                                        bind_digest_parts.push(format!(
                                            "bind:image:{reference}:{}:{source}:{target}",
                                            img.base_digest
                                        ));
                                    }
                                }
                            }
                        }
                        if bind_digest_parts.is_empty() {
                            None
                        } else {
                            use sha2::{Digest, Sha256};
                            let mut h = Sha256::new();
                            for part in &bind_digest_parts {
                                h.update(part.as_bytes());
                                h.update(b"\n");
                            }
                            Some(format!("sha256:{}", hex::encode(h.finalize())))
                        }
                    }
                    _ => None,
                };

                let step_key = compute_step_cache_key(&CacheKeyInput {
                    parent_key: &parent_key,
                    arch: "arm64",
                    os_version: os_ver,
                    rootfs_fs: base.rootfs_fs,
                    step,
                    active_env: &active_env,
                    active_args: &active_args,
                    workdir: &cur_workdir,
                    user: cur_user.as_deref(),
                    copy_content_hash: copy_hash.as_deref(),
                    capture_aux: req.capture_aux,
                });

                // Execution env = in-scope ARG + ENV (ENV overrides ARG)
                let mut exec_env = active_args.clone();
                for (k, v) in &active_env {
                    exec_env.insert(k.clone(), v.clone());
                }

                if let BuildStep::Meta(meta) = step {
                    match meta {
                        MetaOp::Arg { name, value } => {
                            if let Some(v) = value {
                                active_args.insert(name.clone(), v.clone());
                            }
                        }
                        MetaOp::Env { pairs } => {
                            for (k, v) in pairs {
                                active_env.insert(k.clone(), v.clone());
                            }
                        }
                        MetaOp::Workdir { path } => {
                            cur_workdir = path.clone();
                        }
                        MetaOp::User { user } => {
                            cur_user = Some(user.clone());
                        }
                        _ => {}
                    }
                }

                prepared.push(PreparedStep {
                    global_idx: global_step_cursor + local_idx,
                    cache_key: step_key.clone(),
                    workdir: cur_workdir.clone(),
                    user: cur_user.clone(),
                    env: exec_env,
                    copy_entries,
                });
                parent_key = step_key;
            }

            // 4. Longest Cached Prefix matching!
            let mut layer_refs = base.layer_refs.clone();
            let mut effective_aux_path = base.aux_path.clone();
            let mut effective_aux_digest = base.aux_digest.clone();
            let mut history: Vec<OciHistoryEntry> = Vec::new();
            let mut warm_snapshot_candidate = base.warm_snapshot_id.clone();
            let mut first_miss_idx = stage.steps.len();
            // Track `WORKDIR` paths (with active user) that have not yet been materialized on disk
            // by a subsequent cached disk-mutating step (or a cached workdir-only commit).
            let mut unmaterialized_workdirs: Vec<(String, Option<String>, String)> = Vec::new();

            if req.no_cache || req.squash {
                first_miss_idx = 0;
            } else {
                for (i, step) in stage.steps.iter().enumerate() {
                    let prep = &prepared[i];
                    if !step.mutates_disk() {
                        observer.on_event(BuildEvent::StepStart {
                            stage: stage_label.clone(),
                            step_index: prep.global_idx,
                            total_steps,
                            instruction: step.display_instruction(),
                        });
                        if let BuildStep::Meta(meta) = step {
                            meta.apply_to_runtime_config(&mut runtime_cfg);
                            if let MetaOp::Workdir { path } = meta {
                                if path != "/" {
                                    // If a prior build already materialized & cached this workdir-only step, reuse it!
                                    if let Some(entry) = cache.lookup(&prep.cache_key)? {
                                        if !entry.empty_layer {
                                            if let Some(ref d) = entry.layer_digest {
                                                let bp = cache.blob_store().blob_path(d)?;
                                                lease.pin_blob(d)?;
                                                layer_refs.push(LayerRef::Local {
                                                    path: bp,
                                                    digest: Some(d.clone()),
                                                    size_bytes: Some(entry.layer_size_bytes),
                                                });
                                            }
                                        }
                                        if let Some(ref sid) = entry.builder_snapshot_id {
                                            if entry.host_abi.as_deref() == Some(host_abi.as_str()) {
                                                lease.pin_snapshot(sid)?;
                                                warm_snapshot_candidate = Some(sid.clone());
                                            }
                                        }
                                        unmaterialized_workdirs.clear();
                                    } else {
                                        unmaterialized_workdirs.push((
                                            path.clone(),
                                            prep.user.clone(),
                                            prep.cache_key.clone(),
                                        ));
                                    }
                                }
                            }
                        }
                        history.push(OciHistoryEntry {
                            created: utc_rfc3339_now(),
                            created_by: step.display_instruction(),
                            empty_layer: true,
                        });
                        observer.on_event(BuildEvent::StepCached {
                            step_index: prep.global_idx,
                            cache_key: prep.cache_key.clone(),
                            layer_digest: None,
                        });
                        observer.on_event(BuildEvent::StepDone {
                            step_index: prep.global_idx,
                            duration_ms: 0,
                            cached: true,
                        });
                        cached_steps += 1;
                        continue;
                    }

                    if let Some(entry) = cache.lookup(&prep.cache_key)? {
                        observer.on_event(BuildEvent::StepStart {
                            stage: stage_label.clone(),
                            step_index: prep.global_idx,
                            total_steps,
                            instruction: step.display_instruction(),
                        });
                        if !entry.empty_layer {
                            if let Some(ref d) = entry.layer_digest {
                                let bp = cache.blob_store().blob_path(d)?;
                                lease.pin_blob(d)?;
                                layer_refs.push(LayerRef::Local {
                                    path: bp,
                                    digest: Some(d.clone()),
                                    size_bytes: Some(entry.layer_size_bytes),
                                });
                            }
                        }
                        if let Some(ref sid) = entry.builder_snapshot_id {
                            if entry.host_abi.as_deref() == Some(host_abi.as_str()) {
                                lease.pin_snapshot(sid)?;
                                warm_snapshot_candidate = Some(sid.clone());
                            }
                        }
                        if let Some(ref ad) = entry.aux_digest {
                            let abp = cache.blob_store().blob_path(ad)?;
                            lease.pin_blob(ad)?;
                            effective_aux_path = Some(abp);
                            effective_aux_digest = Some(ad.clone());
                        }
                        // Any prior WORKDIRs were already materialized on disk by this cached step.
                        unmaterialized_workdirs.clear();
                        history.push(OciHistoryEntry {
                            created: utc_rfc3339_now(),
                            created_by: step.display_instruction(),
                            empty_layer: entry.empty_layer,
                        });
                        observer.on_event(BuildEvent::StepCached {
                            step_index: prep.global_idx,
                            cache_key: prep.cache_key.clone(),
                            layer_digest: entry.layer_digest.clone(),
                        });
                        observer.on_event(BuildEvent::StepDone {
                            step_index: prep.global_idx,
                            duration_ms: 0,
                            cached: true,
                        });
                        cached_steps += 1;
                    } else {
                        first_miss_idx = i;
                        break;
                    }
                }
            }

            let needs_export = stage_export_paths
                .get(&stage_idx)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let remaining_has_disk_mutation = stage.steps[first_miss_idx..]
                .iter()
                .any(|s| s.mutates_disk());

            let mut exported_stage_dir: Option<tempfile::TempDir> = None;
            let mut exported_stage_slots: HashMap<String, PathBuf> = HashMap::new();

            if !remaining_has_disk_mutation && !needs_export {
                // ZERO-VM FAST PATH: only MetaOps remain (or 100% cache hit)!
                for i in first_miss_idx..stage.steps.len() {
                    let step = &stage.steps[i];
                    let prep = &prepared[i];
                    observer.on_event(BuildEvent::StepStart {
                        stage: stage_label.clone(),
                        step_index: prep.global_idx,
                        total_steps,
                        instruction: step.display_instruction(),
                    });
                    if let BuildStep::Meta(meta) = step {
                        meta.apply_to_runtime_config(&mut runtime_cfg);
                    }
                    history.push(OciHistoryEntry {
                        created: utc_rfc3339_now(),
                        created_by: step.display_instruction(),
                        empty_layer: true,
                    });
                    observer.on_event(BuildEvent::StepCached {
                        step_index: prep.global_idx,
                        cache_key: prep.cache_key.clone(),
                        layer_digest: None,
                    });
                    observer.on_event(BuildEvent::StepDone {
                        step_index: prep.global_idx,
                        duration_ms: 0,
                        cached: true,
                    });
                    cached_steps += 1;
                }
            } else {
                let mut cache_mount_ids = Vec::new();
                let mut bind_mounts: Vec<SessionBindMount> = Vec::new();
                let mut seen_bind_ids: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                for step in &stage.steps[first_miss_idx..] {
                    if let BuildStep::Run(r) = step {
                        for m in &r.mounts {
                            match m {
                                RunMount::Cache { id, .. } => {
                                    if !cache_mount_ids.contains(id) {
                                        cache_mount_ids.push(id.clone());
                                    }
                                }
                                RunMount::Bind { from, readonly, .. } => {
                                    let slot_id = from.slot_id(*readonly);
                                    if !seen_bind_ids.insert(slot_id.clone()) {
                                        continue;
                                    }
                                    let backing = match from {
                                        BindSource::Context => {
                                            let ctx_dir = job.context_dir.as_deref().ok_or_else(|| {
                                                anyhow!("RUN --mount=type=bind from context requires build context")
                                            })?;
                                            SessionBindBacking::HostDir {
                                                path: ctx_dir.to_path_buf(),
                                                readonly: *readonly,
                                            }
                                        }
                                        BindSource::Stage { stage_idx: src_s } => {
                                            let dep = stage_results.get(src_s).ok_or_else(|| {
                                                anyhow!("RUN --mount=type=bind,from=stage:{src_s} missing stage output")
                                            })?;
                                            SessionBindBacking::ImageLayers {
                                                layers: dep.layer_refs.clone(),
                                                virtual_size: dep.virtual_size,
                                            }
                                        }
                                        BindSource::Image { reference } => {
                                            let img = resolved_bind_images.get(reference).ok_or_else(|| {
                                                anyhow!("RUN --mount=type=bind,from={reference} not resolved")
                                            })?;
                                            SessionBindBacking::ImageLayers {
                                                layers: img.layer_refs.clone(),
                                                virtual_size: img.virtual_size,
                                            }
                                        }
                                    };
                                    bind_mounts.push(SessionBindMount {
                                        id: slot_id,
                                        backing,
                                    });
                                }
                                RunMount::Secret { .. } => {}
                            }
                        }
                    }
                }

                // 5. Boot (or COW-fork) BuildSession at `[base_layers..., cached_layers...]`
                let mut session = self
                    .executor
                    .start_session(
                        SessionStartReq {
                            build_id: job.build_id.clone(),
                            stage_name: stage_label.clone(),
                            base_layers: layer_refs.clone(),
                            aux_path: base.aux_path.clone(),
                            kernel_path: base.kernel_path.clone(),
                            kernel_digest: base.lineage.kernel_digest.clone(),
                            boot_args: base.boot_args.clone(),
                            ecid: base.ecid,
                            virtual_size: base.virtual_size,
                            profile: base.profile,
                            cpus: req.cpus.unwrap_or(4),
                            memory_mib: req.memory_mib.unwrap_or(4096),
                            warm_snapshot_id: warm_snapshot_candidate.clone(),
                            cache_mount_ids,
                            bind_mounts,
                        },
                        cancel.clone(),
                    )
                    .await?;

                let last_disk_idx = (first_miss_idx..stage.steps.len())
                    .rev()
                    .find(|&idx| stage.steps[idx].mutates_disk());

                let mut step_failure: Option<(usize, Option<i32>, anyhow::Error)> = None;

                // Materialize any `WORKDIR` directories declared in the cached prefix before
                // `first_miss_idx` so the first uncached `RUN` finds the directory on disk.
                for (wd_path, wd_user, _) in &unmaterialized_workdirs {
                    if let Err(e) = session.ensure_workdir(wd_path, wd_user.as_deref()).await {
                        step_failure = Some((global_step_cursor, None, e));
                        break;
                    }
                }

                if step_failure.is_none() {
                    for i in first_miss_idx..stage.steps.len() {
                        if cancel.is_cancelled() {
                            step_failure = Some((
                                prepared[i].global_idx,
                                None,
                                anyhow!("build cancelled by client"),
                            ));
                            break;
                        }
                        let step = &stage.steps[i];
                        let prep = &prepared[i];
                        let step_start = Instant::now();

                        observer.on_event(BuildEvent::StepStart {
                            stage: stage_label.clone(),
                            step_index: prep.global_idx,
                            total_steps,
                            instruction: step.display_instruction(),
                        });

                        let ctx = StepExecCtx {
                            step_index: prep.global_idx,
                            workdir: prep.workdir.clone(),
                            user: prep.user.clone(),
                            env: prep.env.clone(),
                            secrets: secrets.clone(),
                        };

                        match step {
                            BuildStep::Meta(meta) => {
                                meta.apply_to_runtime_config(&mut runtime_cfg);
                                if let MetaOp::Workdir { path } = meta {
                                    if path != "/" {
                                        // Only call into guest if VM has not already powered off at `last_disk_idx`
                                        // (trailing WORKDIRs after `last_disk_idx` were already materialized before final seal).
                                        let already_powered_off =
                                            last_disk_idx.is_some_and(|ld| i > ld);
                                        if !already_powered_off {
                                            if let Err(e) = session
                                                .ensure_workdir(path, prep.user.as_deref())
                                                .await
                                            {
                                                step_failure = Some((prep.global_idx, None, e));
                                                break;
                                            }
                                        }
                                    }
                                }
                                history.push(OciHistoryEntry {
                                    created: utc_rfc3339_now(),
                                    created_by: step.display_instruction(),
                                    empty_layer: true,
                                });
                                observer.on_event(BuildEvent::StepDone {
                                    step_index: prep.global_idx,
                                    duration_ms: step_start.elapsed().as_millis() as u64,
                                    cached: true,
                                });
                                cached_steps += 1;
                                continue;
                            }
                            BuildStep::Copy(cp) => {
                                let staging_dir = tempfile::tempdir()?;
                                let stage_res = match &cp.source {
                                    CopySource::Inline { filename, content } => {
                                        std::fs::write(staging_dir.path().join(filename), content)
                                            .map_err(anyhow::Error::from)
                                    }
                                    CopySource::Context { .. } | CopySource::Stage { .. } => {
                                        stage_entries_to_dir(&prep.copy_entries, staging_dir.path())
                                    }
                                    CopySource::Image { reference, .. } => {
                                        Err(anyhow!("COPY --from image '{reference}' unsupported"))
                                    }
                                };
                                if let Err(e) = stage_res {
                                    step_failure = Some((prep.global_idx, None, e));
                                    break;
                                }
                                if let Err(e) =
                                    session.apply_copy(cp, staging_dir.path(), &ctx).await
                                {
                                    step_failure = Some((prep.global_idx, None, e));
                                    break;
                                }
                                executed_steps += 1;
                            }
                            BuildStep::Run(run_op) => {
                                let mut eff_run = run_op.clone();
                                if eff_run.timeout_secs.is_none() {
                                    eff_run.timeout_secs = req.step_timeout_secs;
                                }
                                match session
                                    .apply_run(&eff_run, &ctx, observer.as_ref(), cancel.clone())
                                    .await
                                {
                                    Ok(outcome) if outcome.success() => {
                                        executed_steps += 1;
                                    }
                                    Ok(outcome) => {
                                        step_failure = Some((
                                            prep.global_idx,
                                            Some(outcome.exit_code),
                                            anyhow!(
                                                "RUN command exited with non-zero code {}",
                                                outcome.exit_code
                                            ),
                                        ));
                                        break;
                                    }
                                    Err(e) => {
                                        step_failure = Some((prep.global_idx, None, e));
                                        break;
                                    }
                                }
                            }
                        }

                        // Layer sealing decision
                        let is_last_disk = last_disk_idx == Some(i);
                        let should_seal = is_last_disk || !req.squash;

                        // Materialize any trailing `WORKDIR` steps declared AFTER `last_disk_idx`
                        // before final clean Poweroff so they exist on disk in the sealed image!
                        if is_last_disk {
                            for j in (i + 1)..stage.steps.len() {
                                if let BuildStep::Meta(MetaOp::Workdir { path }) = &stage.steps[j] {
                                    if path != "/" {
                                        if let Err(e) = session
                                            .ensure_workdir(path, prepared[j].user.as_deref())
                                            .await
                                        {
                                            step_failure = Some((prepared[j].global_idx, None, e));
                                            break;
                                        }
                                    }
                                }
                            }
                            if step_failure.is_some() {
                                break;
                            }
                        }

                        // Export stage files right before final clean Poweroff if a downstream stage needs them!
                        if is_last_disk && needs_export {
                            if let Some(paths) = stage_export_paths.get(&stage_idx) {
                                let export_tmp = tempfile::tempdir()?;
                                if let Err(e) = session
                                    .export_stage_files(paths, export_tmp.path())
                                    .await
                                {
                                    step_failure = Some((prep.global_idx, None, e));
                                    break;
                                }
                                for (pidx, gp) in paths.iter().enumerate() {
                                    exported_stage_slots
                                        .insert(gp.clone(), export_tmp.path().join(format!("p{pidx}")));
                                }
                                exported_stage_dir = Some(export_tmp);
                            }
                        }

                        if should_seal {
                            let seal_start = Instant::now();
                            let tag_short = prep
                                .cache_key
                                .strip_prefix("sha256:")
                                .unwrap_or(&prep.cache_key)
                                .chars()
                                .take(12)
                                .collect::<String>();
                            let save_ckpt = (!req.squash && !is_last_disk)
                                || (is_last_disk && (req.save_warm_snapshot || !req.squash));
                            let committed = match session
                                .commit_layer(
                                    cache.blob_store(),
                                    CommitLayerOpts {
                                        final_clean: is_last_disk,
                                        save_builder_checkpoint: save_ckpt,
                                        capture_aux: req.capture_aux && is_last_disk,
                                        compression: compression.clone(),
                                        checkpoint_tag: Some(tag_short),
                                    },
                                )
                                .await
                            {
                                Ok(c) => c,
                                Err(e) => {
                                    step_failure = Some((prep.global_idx, None, e));
                                    break;
                                }
                            };
                            let seal_ms = seal_start.elapsed().as_millis() as u64;
                            observer.on_event(BuildEvent::StepSeal {
                                step_index: prep.global_idx,
                                layer_digest: committed.digest.clone(),
                                size_bytes: committed.size_bytes,
                                empty: committed.empty,
                                duration_ms: seal_ms,
                            });
                            if !committed.empty {
                                if let (Some(d), Some(bp)) =
                                    (committed.digest.clone(), committed.blob_path.clone())
                                {
                                    lease.pin_blob(&d)?;
                                    layer_refs.push(LayerRef::Local {
                                        path: bp,
                                        digest: Some(d),
                                        size_bytes: Some(committed.size_bytes),
                                    });
                                }
                            }
                            if let Some((ref ad, ref abp)) = committed.captured_aux {
                                lease.pin_blob(ad)?;
                                effective_aux_path = Some(abp.clone());
                                effective_aux_digest = Some(ad.clone());
                            }
                            if let Some(ref sid) = committed.builder_snapshot_id {
                                lease.pin_snapshot(sid)?;
                                warm_snapshot_candidate = Some(sid.clone());
                            }
                            history.push(OciHistoryEntry {
                                created: utc_rfc3339_now(),
                                created_by: step.display_instruction(),
                                empty_layer: committed.empty,
                            });
                            if !req.squash {
                                cache.put(CacheEntry {
                                    cache_key: prep.cache_key.clone(),
                                    layer_digest: committed.digest,
                                    layer_size_bytes: committed.size_bytes,
                                    empty_layer: committed.empty,
                                    builder_snapshot_id: committed.builder_snapshot_id,
                                    host_abi: committed.host_abi.or_else(|| Some(host_abi.clone())),
                                    aux_digest: committed.captured_aux.map(|(d, _)| d),
                                    created_at: 0,
                                    last_used_at: 0,
                                    instruction: step.display_instruction(),
                                })?;
                            }
                        } else {
                            history.push(OciHistoryEntry {
                                created: utc_rfc3339_now(),
                                created_by: step.display_instruction(),
                                empty_layer: true,
                            });
                        }

                        observer.on_event(BuildEvent::StepDone {
                            step_index: prep.global_idx,
                            duration_ms: step_start.elapsed().as_millis() as u64,
                            cached: false,
                        });
                    }
                }

                // Stage had 0 uncached disk mutations yet a downstream stage needs `COPY --from`!
                if step_failure.is_none() && needs_export && exported_stage_dir.is_none() {
                    if let Some(paths) = stage_export_paths.get(&stage_idx) {
                        let export_tmp = tempfile::tempdir()?;
                        if let Err(e) = session.export_stage_files(paths, export_tmp.path()).await {
                            step_failure = Some((global_step_cursor, None, e));
                        } else {
                            for (pidx, gp) in paths.iter().enumerate() {
                                exported_stage_slots
                                    .insert(gp.clone(), export_tmp.path().join(format!("p{pidx}")));
                            }
                            exported_stage_dir = Some(export_tmp);
                        }
                    }
                }

                if let Some((fail_step, exit_code, err)) = step_failure {
                    let kept_vm_id = session.finish(req.keep_failed_vm).await.unwrap_or(None);
                    observer.on_event(BuildEvent::Error {
                        message: format!("{err:#}"),
                        step_index: Some(fail_step),
                        exit_code,
                        kept_vm_id,
                    });
                    return Err(err);
                }

                let _ = session.finish(false).await?;
            }

            let effective_boot_args = runtime_cfg
                .labels
                .get("io.nai.boot-args")
                .cloned()
                .or(base.boot_args.clone());

            let last_key = prepared
                .last()
                .map(|p| p.cache_key.clone())
                .unwrap_or_else(|| base.base_digest.clone());

            stage_results.insert(
                stage_idx,
                StageResult {
                    base_digest: base.base_digest,
                    last_cache_key: last_key,
                    image_kind: self.executor.image_kind(),
                    rootfs_fs: base.rootfs_fs,
                    boot_contract: base.boot_contract,
                    profile: base.profile,
                    os_version: base.os_version,
                    lineage: base.lineage,
                    kernel_path: base.kernel_path,
                    virtual_size: base.virtual_size,
                    layer_refs,
                    aux_path: effective_aux_path,
                    aux_digest: effective_aux_digest,
                    storage_block_size: base.storage_block_size,
                    storage_prefetch: base.storage_prefetch,
                    startup_manifest_path: base.startup_manifest_path,
                    startup_manifest_digest: base.startup_manifest_digest,
                    boot_args: effective_boot_args,
                    ecid: base.ecid,
                    runtime_config: runtime_cfg,
                    history,
                    warm_snapshot_id: warm_snapshot_candidate,
                    exported_stage_dir,
                    exported_stage_slots,
                },
            );

            global_step_cursor += stage.steps.len();
        }

        // 6. Assemble final target stage image for every requested tag
        let target_res = stage_results
            .remove(&plan.target_stage)
            .ok_or_else(|| anyhow!("target stage {} was not produced", plan.target_stage))?;

        let tags: Vec<String> = if req.tags.is_empty() {
            vec![format!("build-{}", &job.build_id[..job.build_id.len().min(12)])]
        } else {
            req.tags.clone()
        };

        let built_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let provenance = ImageBuildProvenance {
            built_at_unix_ms,
            base_image: target_res.base_digest.clone(),
            target_stage: req.target.clone(),
            step_count: total_steps,
            cache_hits: cached_steps,
        };

        let mut assembled_records = Vec::with_capacity(tags.len());
        let mut final_manifest_digest = String::new();
        for tag in &tags {
            let assembled: AssembledImage = assemble_image(AssembleImageInput {
                image_name: tag.clone(),
                data_dir: job.data_dir.clone(),
                image_kind: target_res.image_kind,
                rootfs_fs: target_res.rootfs_fs,
                boot_contract: target_res.boot_contract,
                profile: target_res.profile,
                os_version: target_res.os_version.clone(),
                lineage: target_res.lineage.clone(),
                kernel_path: target_res.kernel_path.clone(),
                virtual_size: target_res.virtual_size,
                layer_refs: target_res.layer_refs.clone(),
                aux_path: target_res.aux_path.clone(),
                aux_digest: target_res.aux_digest.clone(),
                storage_block_size: target_res.storage_block_size,
                storage_prefetch: if req.no_startup_manifest {
                    target_res
                        .storage_prefetch
                        .clone()
                        .filter(|p| p != "startup-manifest")
                } else {
                    target_res.storage_prefetch.clone()
                },
                startup_manifest_path: if req.no_startup_manifest {
                    None
                } else {
                    target_res.startup_manifest_path.clone()
                },
                startup_manifest_digest: if req.no_startup_manifest {
                    None
                } else {
                    target_res.startup_manifest_digest.clone()
                },
                boot_args: target_res.boot_args.clone(),
                ecid: target_res.ecid,
                runtime_config: target_res.runtime_config.clone(),
                history: target_res.history.clone(),
                build_provenance: Some(provenance.clone()),
                warm_snapshot_id: if req.save_warm_snapshot {
                    target_res.warm_snapshot_id.clone()
                } else {
                    None
                },
            })?;
            final_manifest_digest = assembled.manifest_digest;
            assembled_records.push(assembled.record);
        }

        let total_duration_ms = start_time.elapsed().as_millis() as u64;
        let primary_image = assembled_records[0].clone();

        observer.on_event(BuildEvent::Done {
            summary: BuildSummary {
                build_id: job.build_id.clone(),
                image_names: tags.clone(),
                layer_count: primary_image.layer_refs.len(),
                cache_hits: cached_steps,
                steps_executed: executed_steps,
                total_duration_ms,
                manifest_digest: Some(final_manifest_digest.clone()),
                warm_snapshot_id: primary_image.warm_snapshot_id.clone(),
            },
        });

        drop(lease);

        Ok(BuildOutcome {
            build_id: job.build_id,
            primary_image,
            tagged_images: assembled_records,
            manifest_digest: final_manifest_digest,
            cached_steps,
            executed_steps,
            total_duration_ms,
        })
    }
}
