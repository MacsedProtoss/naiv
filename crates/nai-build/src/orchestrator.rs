//! End-to-end `BuildOrchestrator` implementing the Stage-DAG build state machine (§6.1):
//! Longest Cached Prefix matching, 0-VM full-hit shortcut, multi-stage `COPY --from=<stage>`,
//! `--squash`, `--no-cache`, `BuildLease` GC protection, cancellation, `--keep-failed-vm`, and
//! hybrid OCI image assembly.

use crate::cache::{
    compute_copy_content_hash, compute_inline_content_hash, compute_step_cache_key, BuildCache,
    BuildLease, CacheEntry, CacheKeyInput,
};
use crate::dockerfile::{
    normalize_compression, parse_build_network_mode, parse_dockerfile, parse_profile_value,
    parse_recommend_labels, ParseOptions,
};
use crate::dockerignore::{
    collect_context_entries, stage_entries_to_dir, ContextEntry, DockerIgnore,
};
use crate::executor::{
    BaseImageResolver, BuildExecutor, BuildObserver, CommitLayerOpts, ResolvedBaseImage,
    SessionBindBacking, SessionBindMount, SessionDiskMount, SessionStartReq, StepExecCtx,
};
use crate::manifest::{
    assemble_image, utc_rfc3339_now, AssembleImageInput, AssembledImage, OciHistoryEntry,
};
use crate::plan::{
    BaseSource, BindSource, BuildDirectives, BuildNetworkMode, BuildStep, CopySource,
    DiskMountAccess, DiskMountSource, ImportOp, ImportSource, MetaOp, RunMount, RunNetworkMode,
    StartupManifestMode,
};
use anyhow::{anyhow, bail, Context, Result};
use nai_protocol::{
    BuildEvent, BuildRequest, BuildSummary, Devices, ImageBuildProvenance, ImageKind, ImageLineage,
    ImageRecommendConfig, ImageRecord, ImageRuntimeConfig, LayerRef, MachineType, RootfsFsKind,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// Node-side upper bounds for build VM resource clamping (`clamp + WARN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildResourceLimits {
    pub max_cpus: u32,
    pub max_memory_mib: u64,
    pub max_timeout_secs: u64,
}

fn host_total_memory_mib() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
        let mut bytes: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                &mut bytes as *mut u64 as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && bytes > 0 {
            return Some(bytes / (1024 * 1024));
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

impl BuildResourceLimits {
    /// Conservative host-derived resource limits when no explicit cluster quota is configured.
    /// Caps build VM memory at 75% of real host physical RAM (clamped to `512 MiB ..= 128 GiB`).
    pub fn host_default() -> Self {
        let host_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(64)
            .clamp(1, 64);
        let max_memory_mib = host_total_memory_mib()
            .map(|total| (total * 3 / 4).clamp(512, 128 * 1024))
            .unwrap_or(128 * 1024);
        Self {
            max_cpus: host_cpus,
            max_memory_mib,
            max_timeout_secs: 24 * 3600,
        }
    }
}

/// Effective build-time options resolved via `CLI/API > Dockerfile # nai-* > System Default`,
/// with node resource limits applied via `clamp + WARN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveBuildOptions {
    pub compression: String,
    pub squash: bool,
    pub save_warm_snapshot: bool,
    pub capture_aux: bool,
    pub no_startup_manifest: bool,
    pub cpus: u32,
    pub memory_mib: u64,
    pub build_network: BuildNetworkMode,
    pub step_timeout_secs: Option<u64>,
    pub profile_override: Option<Devices>,
}

/// Resolve effective build options from `BuildRequest` (CLI/API) + `BuildDirectives` (`# nai-*`)
/// + `BuildResourceLimits` (node clamp policy). Returns `(effective, clamp_warnings)`.
pub fn resolve_effective_build_options(
    req: &BuildRequest,
    directives: &BuildDirectives,
    limits: &BuildResourceLimits,
) -> Result<(EffectiveBuildOptions, Vec<String>)> {
    let mut warnings = Vec::new();

    let compression = normalize_compression(
        req.compression
            .as_deref()
            .or(directives.compression.as_deref())
            .unwrap_or("zstd"),
    )?
    .to_owned();

    let squash = req.squash.or(directives.squash).unwrap_or(false);
    let save_warm_snapshot = req
        .save_warm_snapshot
        .or(directives.snapshot)
        .unwrap_or(false);
    let capture_aux = req.capture_aux.or(directives.capture_aux).unwrap_or(false);
    let directive_no_sm = directives
        .startup_manifest
        .map(|m| m == StartupManifestMode::None);
    let no_startup_manifest = req.no_startup_manifest.or(directive_no_sm).unwrap_or(false);

    let build_network = match req.network_mode.as_deref() {
        Some(raw) => parse_build_network_mode(raw)?,
        None => directives.build_network.unwrap_or(BuildNetworkMode::Nat),
    };

    let raw_cpus = req.cpus.or(directives.build_cpus).unwrap_or(4).max(1);
    let cpus = if raw_cpus > limits.max_cpus {
        warnings.push(format!(
            "WARN: build-cpus={raw_cpus} exceeds node limit ({}), clamped to {}",
            limits.max_cpus, limits.max_cpus
        ));
        limits.max_cpus
    } else {
        raw_cpus
    };

    let raw_mem = req
        .memory_mib
        .or(directives.build_memory_mb)
        .unwrap_or(4096)
        .max(512);
    let memory_mib = if raw_mem > limits.max_memory_mib {
        warnings.push(format!(
            "WARN: build-memory={raw_mem}MiB exceeds node limit ({}MiB), clamped to {}MiB",
            limits.max_memory_mib, limits.max_memory_mib
        ));
        limits.max_memory_mib
    } else {
        raw_mem
    };

    let raw_timeout = req.step_timeout_secs.or(directives.build_timeout_secs);
    let step_timeout_secs = match raw_timeout {
        Some(t) if t > limits.max_timeout_secs => {
            warnings.push(format!(
                "WARN: build-timeout={t}s exceeds node limit ({}s), clamped to {}s",
                limits.max_timeout_secs, limits.max_timeout_secs
            ));
            Some(limits.max_timeout_secs)
        }
        other => other,
    };

    let profile_override = match req.profile.as_deref() {
        Some(raw) => Some(parse_profile_value(raw)?),
        None => None,
    };

    Ok((
        EffectiveBuildOptions {
            compression,
            squash,
            save_warm_snapshot,
            capture_aux,
            no_startup_manifest,
            cpus,
            memory_mib,
            build_network,
            step_timeout_secs,
            profile_override,
        },
        warnings,
    ))
}

/// Completed build outcome returned by [`BuildOrchestrator::execute`].
pub struct BuildOutcome {
    pub build_id: String,
    pub primary_image: ImageRecord,
    pub tagged_images: Vec<ImageRecord>,
    pub manifest_digest: String,
    pub cached_steps: usize,
    pub executed_steps: usize,
    pub total_duration_ms: u64,
    /// Effective warm snapshot opt-in resolved from CLI/API and `# nai-snapshot`.
    pub save_warm_snapshot: bool,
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
    machine_type: nai_protocol::MachineType,
    devices: nai_protocol::Devices,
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
    recommend: Option<ImageRecommendConfig>,
    history: Vec<OciHistoryEntry>,
    warm_snapshot_id: Option<String>,
    /// Exported directory on host containing isolated `p{idx}/` slots for downstream `COPY --from=<this_stage>`.
    exported_stage_dir: Option<tempfile::TempDir>,
    /// Map of exact guest source path -> isolated host slot directory (`export_tmp/p{idx}`).
    exported_stage_slots: HashMap<String, PathBuf>,
    /// Host raw disk artifacts produced by `# syntax=ghcr.io/nai-vm/syntax:1` `RUN --mount=type=disk,id=<id>`.
    exported_disks: HashMap<String, (PathBuf, u64)>,
}

fn cow_clone_raw_disk(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        let _ = std::fs::remove_file(dst);
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) {
            let rc = unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            if rc == 0 {
                return Ok(());
            }
        }
    }
    std::fs::copy(src, dst)
        .with_context(|| format!("copy raw disk '{}' -> '{}'", src.display(), dst.display()))?;
    Ok(())
}

fn cached_disk_path(data_dir: &Path, cache_key: &str, disk_id: &str) -> PathBuf {
    let clean = cache_key.strip_prefix("sha256:").unwrap_or(cache_key);
    let prefix = &clean[..clean.len().min(24)];
    data_dir
        .join("build-cache")
        .join("disks")
        .join(format!("{prefix}-{disk_id}.raw"))
}

fn cached_export_dir(data_dir: &Path, cache_key: &str) -> PathBuf {
    let clean = cache_key.strip_prefix("sha256:").unwrap_or(cache_key);
    let prefix = &clean[..clean.len().min(24)];
    data_dir.join("build-cache").join("exports").join(prefix)
}

fn exported_file_in_slot(slot_dir: &Path, guest_path: &str) -> Result<PathBuf> {
    let base = Path::new(guest_path)
        .file_name()
        .ok_or_else(|| anyhow!("invalid exported guest path '{guest_path}'"))?;
    let direct = slot_dir.join(base);
    if direct.is_file() {
        return Ok(direct);
    }
    // Fallback: pick first regular file inside slot_dir
    for ent in std::fs::read_dir(slot_dir)?.flatten() {
        let p = ent.path();
        if p.is_file() {
            return Ok(p);
        }
    }
    bail!(
        "exported file for '{guest_path}' not found inside slot '{}'",
        slot_dir.display()
    )
}

/// Resolve a kernel override spec (`NAME` under `<data_dir>/kernels/<build>/<name>/kernelcache.im4p`
/// or explicit `.im4p` file path) and fail fast if its declared `os_build` disagrees with `target_build`.
fn resolve_and_validate_kernel_spec(
    data_dir: &Path,
    spec: &str,
    target_build: Option<&str>,
) -> Result<(PathBuf, Option<String>)> {
    let direct = PathBuf::from(spec);
    if direct.is_file() {
        let meta_build = direct
            .parent()
            .map(|p| p.join("metadata.json"))
            .filter(|m| m.is_file())
            .and_then(|m| std::fs::read(&m).ok())
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| {
                v.get("os_build")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            });
        validate_kernel_os_build(spec, meta_build.as_deref(), target_build)?;
        return Ok((direct, meta_build));
    }

    let kernels_root = data_dir.join("kernels");
    if let Some(tb) = target_build {
        let exact = kernels_root.join(tb).join(spec).join("kernelcache.im4p");
        if exact.is_file() {
            return Ok((exact, Some(tb.to_string())));
        }
    }

    // Scan registered kernels across all builds so we can produce an exact mismatch error!
    let mut found_other_builds = Vec::new();
    let mut single_hit: Option<(PathBuf, String)> = None;
    if kernels_root.is_dir() {
        for ent in std::fs::read_dir(&kernels_root)?.flatten() {
            let b = ent.file_name().to_string_lossy().to_string();
            let cand = ent.path().join(spec).join("kernelcache.im4p");
            if cand.is_file() {
                found_other_builds.push(b.clone());
                single_hit = Some((cand, b));
            }
        }
    }
    if let Some(tb) = target_build {
        if !found_other_builds.is_empty() {
            bail!(
                "kernel '{spec}' is registered for macOS Build(s) [{}], which does not match target image Build '{tb}'",
                found_other_builds.join(", ")
            );
        }
        bail!(
            "kernel '{spec}' not found for macOS Build '{tb}' (expected '{}')",
            kernels_root
                .join(tb)
                .join(spec)
                .join("kernelcache.im4p")
                .display()
        );
    }
    if let Some((path, b)) = single_hit {
        return Ok((path, Some(b)));
    }
    bail!(
        "kernel '{spec}' not found as file or under '{}'",
        kernels_root.display()
    )
}

fn validate_kernel_os_build(
    label: &str,
    kernel_build: Option<&str>,
    target_build: Option<&str>,
) -> Result<()> {
    if let (Some(kb), Some(tb)) = (kernel_build, target_build) {
        if !kb.is_empty() && !tb.is_empty() && !kb.eq_ignore_ascii_case(tb) {
            bail!(
                "kernel '{label}' targets macOS Build '{kb}', which does not match target image Build '{tb}' (fail-fast to prevent boot panic)"
            );
        }
    }
    Ok(())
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

        // Resolve Dockerfile path (for per-Dockerfile `<dockerfile>.dockerignore` lookup and
        // implicit `Dockerfile.nai` / `nai.Dockerfile` syntax detection) and text.
        let resolved_df_path: Option<PathBuf> = match req.dockerfile.as_deref() {
            Some(rel) => {
                let p = Path::new(rel);
                Some(if p.is_absolute() {
                    p.to_path_buf()
                } else if let Some(ctx) = job.context_dir.as_deref() {
                    ctx.join(p)
                } else {
                    p.to_path_buf()
                })
            }
            None => job
                .context_dir
                .as_deref()
                .map(crate::dockerfile::resolve_default_dockerfile),
        };
        let dockerfile_text = if let Some(ref inline) = req.dockerfile_inline {
            inline.clone()
        } else {
            let df_path = resolved_df_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("Dockerfile"));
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
                dockerfile_name: resolved_df_path.as_ref().map(|p| p.display().to_string()),
            },
        )?;
        let required_stages = plan.required_stages();
        let total_steps: usize = required_stages
            .iter()
            .map(|&s| plan.stages[s].steps.len())
            .sum();

        // Collect guest paths that downstream stages need via `COPY --from=<stage>` or `IMPORT --from=<stage>`,
        // plus stages whose root disk is actually consumed downstream (so disk-only producer stages
        // can skip compressing their disposable root-disk `upper.data` after clean poweroff).
        // When the executor supports zero-copy RO APFS `virtio-blk` mounts (`Stage1VmExecutor` on
        // APFS), route `COPY --from=<non-scratch stage>` directly through an attached RO disk +
        // `ditto` (preserving APFS `UF_COMPRESSED` / ResourceForks and skipping 15-min tar export)
        // as long as the stage stays within the safe PCIe mount-slot cap (<= 16 distinct sources).
        let mut stage_export_paths: HashMap<usize, Vec<String>> = HashMap::new();
        let mut stage_root_disk_consumed: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
        let mut stage_uses_bind_copy: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
        stage_root_disk_consumed.insert(plan.target_stage);
        let executor_supports_bind_copy = self.executor.supports_stage_bind_copy();

        for &s_idx in &required_stages {
            if let BaseSource::Stage(dep) = plan.stages[s_idx].base {
                stage_root_disk_consumed.insert(dep);
            }
            let mut copy_from_sources: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            let mut has_scratch_copy_source = false;
            for step in &plan.stages[s_idx].steps {
                if let BuildStep::Copy(cp) = step {
                    if let CopySource::Stage {
                        stage_idx: src_s, ..
                    } = &cp.source
                    {
                        if matches!(plan.stages[*src_s].base, BaseSource::Scratch) {
                            has_scratch_copy_source = true;
                        } else {
                            copy_from_sources.insert(*src_s);
                        }
                    }
                }
            }
            let bind_copy_for_stage = executor_supports_bind_copy
                && !has_scratch_copy_source
                && !copy_from_sources.is_empty()
                && copy_from_sources.len() <= 16;
            if bind_copy_for_stage {
                stage_uses_bind_copy.insert(s_idx);
            }

            for step in &plan.stages[s_idx].steps {
                match step {
                    BuildStep::Run(r) => {
                        for m in &r.mounts {
                            if let RunMount::Bind {
                                from: BindSource::Stage { stage_idx: dep },
                                ..
                            } = m
                            {
                                stage_root_disk_consumed.insert(*dep);
                            }
                        }
                    }
                    BuildStep::Copy(cp) => {
                        if let CopySource::Stage {
                            stage_idx: src_s,
                            paths,
                        } = &cp.source
                        {
                            if bind_copy_for_stage {
                                stage_root_disk_consumed.insert(*src_s);
                            } else {
                                let slot = stage_export_paths.entry(*src_s).or_default();
                                for p in paths {
                                    if !slot.contains(p) {
                                        slot.push(p.clone());
                                    }
                                }
                            }
                        }
                    }
                    BuildStep::Import(imp) => {
                        if let ImportSource::Stage(stage_idx) = imp.from {
                            if imp.disk.is_none() {
                                stage_root_disk_consumed.insert(stage_idx);
                            }
                            let slot = stage_export_paths.entry(stage_idx).or_default();
                            for p in [&imp.lineage, &imp.aux, &imp.kernel].into_iter().flatten() {
                                if !slot.contains(p) {
                                    slot.push(p.clone());
                                }
                            }
                        }
                    }
                    _ => {}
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
        let limits = BuildResourceLimits::host_default();
        let (eff, clamp_warnings) =
            resolve_effective_build_options(req, &plan.directives, &limits)?;
        for warn in clamp_warnings {
            tracing::warn!(build_id = %job.build_id, "{warn}");
            observer.on_event(BuildEvent::StepProgress {
                step_index: 0,
                phase: "config".to_string(),
                message: warn,
                bytes_done: None,
                bytes_total: None,
                done: true,
            });
        }
        let compression = eff.compression.clone();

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

            // Zero-VM Host-Side Assembly Stage (`FROM scratch` under `# syntax=ghcr.io/nai-vm/syntax:1`)
            if matches!(stage.base, BaseSource::Scratch) {
                let scratch_res = self
                    .execute_scratch_stage(
                        stage,
                        &stage_label,
                        global_step_cursor,
                        total_steps,
                        &job,
                        &stage_results,
                        cache.blob_store(),
                        &mut lease,
                        &compression,
                        observer.as_ref(),
                    )
                    .await?;
                executed_steps += stage.steps.len();
                stage_results.insert(stage_idx, scratch_res);
                global_step_cursor += stage.steps.len();
                continue;
            }

            // Resolve base image or parent stage
            let base: ResolvedBaseImage = match &stage.base {
                BaseSource::ImageRef { reference } => {
                    observer.on_event(BuildEvent::StepProgress {
                        step_index: global_step_cursor,
                        phase: "base".to_string(),
                        message: format!("Pulling base image {reference}"),
                        bytes_done: None,
                        bytes_total: None,
                        done: false,
                    });
                    let resolved = self.resolver.resolve_base_image(reference).await?;
                    observer.on_event(BuildEvent::StepProgress {
                        step_index: global_step_cursor,
                        phase: "base".to_string(),
                        message: format!(
                            "Base image {reference} ready ({} layer(s), {:.1} GiB)",
                            resolved.layer_refs.len(),
                            resolved.virtual_size as f64 / 1_073_741_824.0
                        ),
                        bytes_done: None,
                        bytes_total: None,
                        done: true,
                    });
                    resolved
                }
                BaseSource::Stage(parent_idx) => {
                    let parent = stage_results.get(parent_idx).ok_or_else(|| {
                        anyhow!("parent stage {parent_idx} missing from topological order")
                    })?;
                    ResolvedBaseImage {
                        base_digest: parent.last_cache_key.clone(),
                        image_kind: parent.image_kind,
                        rootfs_fs: parent.rootfs_fs,
                        machine_type: parent.machine_type,
                        devices: parent.devices.clone(),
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
                        recommend: parent.recommend.clone(),
                        warm_snapshot_id: parent.warm_snapshot_id.clone(),
                    }
                }
                BaseSource::Scratch => unreachable!("handled above"),
            };

            // A session always boots the FROM image, even on a partial cache hit.
            let mut attached = false;
            for step in &stage.steps {
                if step.mutates_disk()
                    || matches!(step,BuildStep::Meta(MetaOp::Workdir{path}) if path!="/")
                {
                    if attached {
                        bail!("start a new FROM stage after IMPORT kernel/aux before executing guest steps");
                    }
                    if base.image_kind == ImageKind::DataDisk {
                        bail!("cannot boot a data-disk build stage");
                    }
                }
                attached |= matches!(step, BuildStep::Import(_));
            }
            if stage_export_paths
                .get(&stage_idx)
                .is_some_and(|p| !p.is_empty())
                && base.image_kind == ImageKind::DataDisk
            {
                bail!("cannot boot a data-disk for guest export");
            }
            // Validate executor compatibility (`rootfs_fs` gate per §6.1)
            if !self.executor.supports_rootfs_fs(base.rootfs_fs) {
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
            let mut parent_key = execution_base_key(&base)?;
            let os_ver = base.os_version.as_deref().unwrap_or_default();
            let stage_capture_aux = job
                .request
                .capture_aux
                .or(plan.directives.capture_aux)
                .unwrap_or(base.machine_type == nai_protocol::MachineType::Vphone600apV1);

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
                            copy_entries = collect_context_entries(ctx_dir, &docker_ignore, paths)?;
                            Some(compute_copy_content_hash(&copy_entries)?)
                        }
                        CopySource::Inline { filename, content } => {
                            Some(compute_inline_content_hash(filename, content))
                        }
                        CopySource::Stage {
                            stage_idx: src_s,
                            paths,
                        } => {
                            let dep = stage_results.get(src_s).ok_or_else(|| {
                                anyhow!("COPY --from stage {src_s} has not been built")
                            })?;
                            if stage_uses_bind_copy.contains(&stage_idx) {
                                // Zero-copy RO APFS bind path: deterministic content hash derived
                                // directly from the source stage's sealed `.obd` layer digests + paths.
                                Some(compute_layer_paths_hash(&dep.layer_refs, paths))
                            } else {
                                let _export_root =
                                    dep.exported_stage_dir.as_ref().ok_or_else(|| {
                                        anyhow!(
                                            "COPY --from stage {src_s} had no exported artifacts"
                                        )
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
                            match m {
                                RunMount::Disk { id, source, mode } => match source {
                                    DiskMountSource::NewSparse { size_bytes } => {
                                        bind_digest_parts
                                            .push(format!("disk:new:{id}:{size_bytes}:{mode:?}"));
                                    }
                                    DiskMountSource::FromStage {
                                        stage_idx: src_s,
                                        disk_id,
                                    } => {
                                        let dep = stage_results.get(src_s).ok_or_else(|| {
                                            anyhow!(
                                                "RUN --mount=type=disk,from=stage:{src_s}:{disk_id} has not been built"
                                            )
                                        })?;
                                        bind_digest_parts.push(format!(
                                            "disk:stage:{src_s}:{disk_id}:{}:{mode:?}",
                                            dep.last_cache_key
                                        ));
                                    }
                                },
                                RunMount::Bind {
                                    from,
                                    source,
                                    target,
                                    readonly,
                                } => match from {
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
                                },
                                _ => {}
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

                let effective_step = match step {
                    BuildStep::Run(run_op)
                        if eff.build_network == BuildNetworkMode::None
                            && run_op.network == RunNetworkMode::Default =>
                    {
                        let mut cloned = run_op.clone();
                        cloned.network = RunNetworkMode::None;
                        Some(BuildStep::Run(cloned))
                    }
                    _ => None,
                };
                let step_for_cache = effective_step.as_ref().unwrap_or(step);

                let step_key = compute_step_cache_key(&CacheKeyInput {
                    parent_key: &parent_key,
                    compression: &compression,
                    arch: "arm64",
                    os_version: os_ver,
                    rootfs_fs: base.rootfs_fs,
                    step: step_for_cache,
                    active_env: &active_env,
                    active_args: &active_args,
                    workdir: &cur_workdir,
                    user: cur_user.as_deref(),
                    copy_content_hash: copy_hash.as_deref(),
                    capture_aux: stage_capture_aux,
                });

                // Execution env = in-scope ARG + ENV (ENV overrides ARG)
                let mut exec_env = active_args.clone();
                for (k, v) in &active_env {
                    exec_env.insert(k.clone(), v.clone());
                }

                if let BuildStep::Meta(meta) = step {
                    match meta {
                        MetaOp::Arg {
                            name,
                            value: Some(v),
                        } => {
                            active_args.insert(name.clone(), v.clone());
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
            let mut effective_kernel_path = base.kernel_path.clone();
            let mut effective_lineage = base.lineage.clone();
            let mut history: Vec<OciHistoryEntry> = Vec::new();
            let mut warm_snapshot_candidate = base.warm_snapshot_id.clone();
            let mut first_miss_idx = stage.steps.len();
            let mut exported_disks: HashMap<String, (PathBuf, u64)> = HashMap::new();
            // Track `WORKDIR` paths (with active user) that have not yet been materialized on disk
            // by a subsequent cached disk-mutating step (or a cached workdir-only commit).
            let mut unmaterialized_workdirs: Vec<(String, Option<String>, String)> = Vec::new();

            let root_disk_consumed = stage_root_disk_consumed.contains(&stage_idx);
            if req.no_cache || eff.squash {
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
                                    if let Some(entry) = cache
                                        .lookup(&prep.cache_key)?
                                        .filter(|e| !(e.rootfs_omitted && root_disk_consumed))
                                    {
                                        if !entry.empty_layer {
                                            if let Some(ref d) = entry.layer_digest {
                                                let bp = cache.blob_store().blob_path(d)?;
                                                lease.pin_blob(d)?;
                                                layer_refs.push(LayerRef::Local {
                                                    path: bp,
                                                    digest: Some(d.clone()),
                                                    size_bytes: Some(entry.layer_size_bytes),
                                                });
                                                warm_snapshot_candidate = None;
                                            }
                                        }
                                        if let Some(ref sid) = entry.builder_snapshot_id {
                                            if entry.host_abi.as_deref() == Some(host_abi.as_str())
                                            {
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
                        } else if let BuildStep::Import(imp) = step {
                            apply_non_scratch_import(
                                imp,
                                &job,
                                &stage_results,
                                cache.blob_store(),
                                &mut lease,
                                &mut effective_kernel_path,
                                &mut effective_aux_path,
                                &mut effective_aux_digest,
                                &mut effective_lineage,
                                &mut warm_snapshot_candidate,
                            )?;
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

                    // For `RUN --mount=type=disk` steps, a cache hit requires BOTH the BuildCache
                    // entry AND all cached host raw disk files `<data_dir>/build-cache/disks/<key>-<id>.raw`.
                    let mut step_cached_disks: Vec<(String, PathBuf, u64)> = Vec::new();
                    let mut disks_ready_in_cache = true;
                    if let BuildStep::Run(r) = step {
                        for m in &r.mounts {
                            if let RunMount::Disk { id, .. } = m {
                                let p = cached_disk_path(&job.data_dir, &prep.cache_key, id);
                                if let Ok(md) = std::fs::metadata(&p) {
                                    step_cached_disks.push((id.clone(), p, md.len()));
                                } else {
                                    disks_ready_in_cache = false;
                                    break;
                                }
                            }
                        }
                    }

                    if disks_ready_in_cache {
                        if let Some(entry) = cache
                            .lookup(&prep.cache_key)?
                            .filter(|e| !(e.rootfs_omitted && root_disk_consumed))
                        {
                            observer.on_event(BuildEvent::StepStart {
                                stage: stage_label.clone(),
                                step_index: prep.global_idx,
                                total_steps,
                                instruction: step.display_instruction(),
                            });
                            for (did, dp, dsz) in step_cached_disks {
                                exported_disks.insert(did, (dp, dsz));
                            }
                            if !entry.empty_layer {
                                if let Some(ref d) = entry.layer_digest {
                                    let bp = cache.blob_store().blob_path(d)?;
                                    lease.pin_blob(d)?;
                                    layer_refs.push(LayerRef::Local {
                                        path: bp,
                                        digest: Some(d.clone()),
                                        size_bytes: Some(entry.layer_size_bytes),
                                    });
                                    warm_snapshot_candidate = None;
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
                            continue;
                        }
                    }
                    first_miss_idx = i;
                    break;
                }
            }

            let stage_last_key_for_exports = parent_key.clone();
            let mut needs_export = stage_export_paths
                .get(&stage_idx)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let mut remaining_has_disk_mutation = stage.steps[first_miss_idx..]
                .iter()
                .any(|s| s.mutates_disk());
            if remaining_has_disk_mutation && !root_disk_consumed && first_miss_idx > 0 {
                // Disposable stages skip intermediate root-disk sealing, so partial prefix hits
                // have empty layers; replay from step 0 in one VM.
                first_miss_idx = 0;
            }

            let mut exported_stage_dir: Option<tempfile::TempDir> = None;
            let mut exported_stage_slots: HashMap<String, PathBuf> = HashMap::new();

            // If 100% of disk steps hit cache AND cached exported files exist on disk, reuse them
            // directly without booting a VM!
            if !remaining_has_disk_mutation && needs_export && !req.no_cache {
                if let Some(paths) = stage_export_paths.get(&stage_idx) {
                    let cdir = cached_export_dir(&job.data_dir, &stage_last_key_for_exports);
                    let mut all_present = true;
                    let mut slots = HashMap::new();
                    for (pidx, gp) in paths.iter().enumerate() {
                        let slot = cdir.join(format!("p{pidx}"));
                        if slot.is_dir() {
                            slots.insert(gp.clone(), slot);
                        } else {
                            all_present = false;
                            break;
                        }
                    }
                    if all_present {
                        exported_stage_slots = slots;
                        needs_export = false;
                    } else if !stage_root_disk_consumed.contains(&stage_idx) {
                        // Stage skipped sealing its disposable root disk; regenerate exports cleanly.
                        first_miss_idx = 0;
                        remaining_has_disk_mutation = stage.steps.iter().any(|s| s.mutates_disk());
                    }
                }
            }

            if !remaining_has_disk_mutation && !needs_export {
                // ZERO-VM FAST PATH: only MetaOps/Imports remain (or 100% cache hit)!
                for (step, prep) in stage.steps.iter().zip(prepared.iter()).skip(first_miss_idx) {
                    observer.on_event(BuildEvent::StepStart {
                        stage: stage_label.clone(),
                        step_index: prep.global_idx,
                        total_steps,
                        instruction: step.display_instruction(),
                    });
                    if let BuildStep::Meta(meta) = step {
                        meta.apply_to_runtime_config(&mut runtime_cfg);
                    } else if let BuildStep::Import(imp) = step {
                        apply_non_scratch_import(
                            imp,
                            &job,
                            &stage_results,
                            cache.blob_store(),
                            &mut lease,
                            &mut effective_kernel_path,
                            &mut effective_aux_path,
                            &mut effective_aux_digest,
                            &mut effective_lineage,
                            &mut warm_snapshot_candidate,
                        )?;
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
                let mut disk_mounts: Vec<SessionDiskMount> = Vec::new();
                // Track `(disk_id, tmp_path, final_cached_path, size_bytes)` to publish on stage success
                let mut pending_disk_commits: Vec<(String, PathBuf, PathBuf, u64)> = Vec::new();
                let mut seen_disk_ids: std::collections::HashSet<String> =
                    std::collections::HashSet::new();

                for (rel_i, step) in stage.steps[first_miss_idx..].iter().enumerate() {
                    let step_prep = &prepared[first_miss_idx + rel_i];
                    if let BuildStep::Run(r) = step {
                        for m in &r.mounts {
                            match m {
                                RunMount::Cache { id, .. } => {
                                    if !cache_mount_ids.contains(id) {
                                        cache_mount_ids.push(id.clone());
                                    }
                                }
                                RunMount::Disk { id, source, mode } => {
                                    if !seen_disk_ids.insert(id.clone()) {
                                        continue;
                                    }
                                    let final_path =
                                        cached_disk_path(&job.data_dir, &step_prep.cache_key, id);
                                    let tmp_path = final_path.with_extension(format!(
                                        "raw.tmp.{}",
                                        &job.build_id[..job.build_id.len().min(8)]
                                    ));
                                    if let Some(p) = tmp_path.parent() {
                                        std::fs::create_dir_all(p)?;
                                    }
                                    let (host_raw, size_bytes, readonly) = match source {
                                        DiskMountSource::NewSparse { size_bytes } => {
                                            let f = std::fs::OpenOptions::new()
                                                .create(true)
                                                .write(true)
                                                .truncate(true)
                                                .open(&tmp_path)?;
                                            f.set_len(*size_bytes)?;
                                            pending_disk_commits.push((
                                                id.clone(),
                                                tmp_path.clone(),
                                                final_path,
                                                *size_bytes,
                                            ));
                                            (tmp_path, *size_bytes, false)
                                        }
                                        DiskMountSource::FromStage {
                                            stage_idx: src_s,
                                            disk_id: src_id,
                                        } => {
                                            let dep =
                                                stage_results.get(src_s).ok_or_else(|| {
                                                    anyhow!("disk source stage {src_s} missing")
                                                })?;
                                            let (src_path, src_sz) =
                                                dep.exported_disks.get(src_id).ok_or_else(|| {
                                                    anyhow!(
                                                        "stage {src_s} did not produce disk '{src_id}'"
                                                    )
                                                })?;
                                            match mode {
                                                DiskMountAccess::ReadOnly => {
                                                    (src_path.clone(), *src_sz, true)
                                                }
                                                DiskMountAccess::Cow
                                                | DiskMountAccess::ReadWrite => {
                                                    cow_clone_raw_disk(src_path, &tmp_path)?;
                                                    pending_disk_commits.push((
                                                        id.clone(),
                                                        tmp_path.clone(),
                                                        final_path,
                                                        *src_sz,
                                                    ));
                                                    (tmp_path, *src_sz, false)
                                                }
                                            }
                                        }
                                    };
                                    let _ = size_bytes;
                                    disk_mounts.push(SessionDiskMount {
                                        id: id.clone(),
                                        serial: RunMount::disk_serial(id),
                                        host_raw_path: host_raw,
                                        readonly,
                                    });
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
                                                rootfs_fs: dep.rootfs_fs,
                                            }
                                        }
                                        BindSource::Image { reference } => {
                                            let img = resolved_bind_images.get(reference).ok_or_else(|| {
                                                anyhow!("RUN --mount=type=bind,from={reference} not resolved")
                                            })?;
                                            SessionBindBacking::ImageLayers {
                                                layers: img.layer_refs.clone(),
                                                virtual_size: img.virtual_size,
                                                rootfs_fs: img.rootfs_fs,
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
                    } else if let BuildStep::Copy(cp) = step {
                        if stage_uses_bind_copy.contains(&stage_idx) {
                            if let CopySource::Stage {
                                stage_idx: src_s, ..
                            } = &cp.source
                            {
                                let slot_id = BindSource::Stage { stage_idx: *src_s }.slot_id(true);
                                if seen_bind_ids.insert(slot_id.clone()) {
                                    let dep = stage_results.get(src_s).ok_or_else(|| {
                                        anyhow!(
                                            "COPY --from=stage:{src_s} missing built stage output"
                                        )
                                    })?;
                                    bind_mounts.push(SessionBindMount {
                                        id: slot_id,
                                        backing: SessionBindBacking::ImageLayers {
                                            layers: dep.layer_refs.clone(),
                                            virtual_size: dep.virtual_size,
                                            rootfs_fs: dep.rootfs_fs,
                                        },
                                    });
                                }
                            }
                        }
                    }
                }

                let stage_has_disk_mounts = !disk_mounts.is_empty();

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
                            machine_type: base.machine_type,
                            rootfs_fs: base.rootfs_fs,
                            devices: base.devices.clone(),
                            cpus: eff.cpus,
                            memory_mib: eff.memory_mib,
                            warm_snapshot_id: warm_snapshot_candidate.clone(),
                            cache_mount_ids,
                            bind_mounts,
                            disk_mounts,
                            observer: Some(Arc::clone(&observer)),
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
                            BuildStep::Import(imp) => {
                                if let Err(e) = apply_non_scratch_import(
                                    imp,
                                    &job,
                                    &stage_results,
                                    cache.blob_store(),
                                    &mut lease,
                                    &mut effective_kernel_path,
                                    &mut effective_aux_path,
                                    &mut effective_aux_digest,
                                    &mut effective_lineage,
                                    &mut warm_snapshot_candidate,
                                ) {
                                    step_failure = Some((prep.global_idx, None, e));
                                    break;
                                }
                                history.push(OciHistoryEntry {
                                    created: utc_rfc3339_now(),
                                    created_by: step.display_instruction(),
                                    empty_layer: true,
                                });
                                observer.on_event(BuildEvent::StepDone {
                                    step_index: prep.global_idx,
                                    duration_ms: step_start.elapsed().as_millis() as u64,
                                    cached: false,
                                });
                                executed_steps += 1;
                                continue;
                            }
                            BuildStep::Copy(cp) => {
                                if stage_uses_bind_copy.contains(&stage_idx) {
                                    if let CopySource::Stage {
                                        stage_idx: src_s,
                                        paths,
                                    } = &cp.source
                                    {
                                        let slot_id =
                                            BindSource::Stage { stage_idx: *src_s }.slot_id(true);
                                        if let Err(e) = session
                                            .apply_copy_from_stage_bind(cp, &slot_id, paths, &ctx)
                                            .await
                                        {
                                            step_failure = Some((prep.global_idx, None, e));
                                            break;
                                        }
                                        executed_steps += 1;
                                    } else {
                                        let staging_dir = tempfile::tempdir()?;
                                        let stage_res = match &cp.source {
                                            CopySource::Inline { filename, content } => {
                                                std::fs::write(
                                                    staging_dir.path().join(filename),
                                                    content,
                                                )
                                                .map_err(anyhow::Error::from)
                                            }
                                            CopySource::Context { .. } => stage_entries_to_dir(
                                                &prep.copy_entries,
                                                staging_dir.path(),
                                            ),
                                            CopySource::Stage { .. } => unreachable!(),
                                            CopySource::Image { reference, .. } => Err(anyhow!(
                                                "COPY --from image '{reference}' unsupported"
                                            )),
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
                                } else {
                                    let staging_dir = tempfile::tempdir()?;
                                    let stage_res = match &cp.source {
                                        CopySource::Inline { filename, content } => std::fs::write(
                                            staging_dir.path().join(filename),
                                            content,
                                        )
                                        .map_err(anyhow::Error::from),
                                        CopySource::Context { .. } | CopySource::Stage { .. } => {
                                            stage_entries_to_dir(
                                                &prep.copy_entries,
                                                staging_dir.path(),
                                            )
                                        }
                                        CopySource::Image { reference, .. } => Err(anyhow!(
                                            "COPY --from image '{reference}' unsupported"
                                        )),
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
                            }
                            BuildStep::Run(run_op) => {
                                let mut eff_run = run_op.clone();
                                if eff_run.timeout_secs.is_none() {
                                    eff_run.timeout_secs = eff.step_timeout_secs;
                                }
                                if eff.build_network == BuildNetworkMode::None
                                    && eff_run.network == RunNetworkMode::Default
                                {
                                    eff_run.network = RunNetworkMode::None;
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
                        let should_seal = is_last_disk || (!eff.squash && root_disk_consumed);

                        // Materialize any trailing `WORKDIR` steps declared AFTER `last_disk_idx`
                        // before final clean Poweroff so they exist on disk in the sealed image!
                        if is_last_disk {
                            for (step, prep) in stage.steps.iter().zip(prepared.iter()).skip(i + 1)
                            {
                                if let BuildStep::Meta(MetaOp::Workdir { path }) = step {
                                    if path != "/" {
                                        if let Err(e) =
                                            session.ensure_workdir(path, prep.user.as_deref()).await
                                        {
                                            step_failure = Some((prep.global_idx, None, e));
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
                                if let Err(e) =
                                    session.export_stage_files(paths, export_tmp.path()).await
                                {
                                    step_failure = Some((prep.global_idx, None, e));
                                    break;
                                }
                                for (pidx, gp) in paths.iter().enumerate() {
                                    exported_stage_slots.insert(
                                        gp.clone(),
                                        export_tmp.path().join(format!("p{pidx}")),
                                    );
                                }
                                exported_stage_dir = Some(export_tmp);
                            }
                        }

                        if should_seal {
                            let seal_start = Instant::now();
                            observer.on_event(BuildEvent::StepProgress {
                                step_index: prep.global_idx,
                                phase: "seal".to_string(),
                                message: format!("Sealing layer ({compression} delta)"),
                                bytes_done: None,
                                bytes_total: None,
                                done: true,
                            });
                            let tag_short = prep
                                .cache_key
                                .strip_prefix("sha256:")
                                .unwrap_or(&prep.cache_key)
                                .chars()
                                .take(12)
                                .collect::<String>();
                            // Align with Docker/BuildKit & AgentENV: build steps cache `.obd` disk
                            // layers only and NEVER capture per-step `builder-*` VM RAM snapshots
                            // (which bloat disk by 2-5 GiB per step and create fragile parent_id
                            // chains). When `--snapshot` (`save_warm_snapshot: true`) is explicitly
                            // requested, `nai-manager` runs a clean standalone `warm_image` on the
                            // final registered image after build completion.
                            let _ = stage_has_disk_mounts;
                            let skip_root_seal =
                                is_last_disk && !stage_root_disk_consumed.contains(&stage_idx);
                            let committed = match session
                                .commit_layer(
                                    cache.blob_store(),
                                    CommitLayerOpts {
                                        final_clean: is_last_disk,
                                        skip_root_seal,
                                        save_builder_checkpoint: false,
                                        capture_aux: stage_capture_aux && is_last_disk,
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
                                    warm_snapshot_candidate = None;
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
                            if !eff.squash {
                                cache.put(CacheEntry {
                                    cache_key: prep.cache_key.clone(),
                                    layer_digest: committed.digest,
                                    layer_size_bytes: committed.size_bytes,
                                    empty_layer: committed.empty,
                                    rootfs_omitted: skip_root_seal,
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
                            if !eff.squash && !root_disk_consumed {
                                cache.put(CacheEntry {
                                    cache_key: prep.cache_key.clone(),
                                    layer_digest: None,
                                    layer_size_bytes: 0,
                                    empty_layer: true,
                                    rootfs_omitted: true,
                                    builder_snapshot_id: None,
                                    host_abi: Some(host_abi.clone()),
                                    aux_digest: None,
                                    created_at: 0,
                                    last_used_at: 0,
                                    instruction: step.display_instruction(),
                                })?;
                            }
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
                    for (_, tmp_p, _, _) in &pending_disk_commits {
                        let _ = std::fs::remove_file(tmp_p);
                    }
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

                // Publish flushed host raw disks into durable BuildCache & StageResult.exported_disks!
                for (did, tmp_p, final_p, sz) in pending_disk_commits {
                    if tmp_p.is_file() {
                        if let Some(par) = final_p.parent() {
                            std::fs::create_dir_all(par)?;
                        }
                        std::fs::rename(&tmp_p, &final_p).with_context(|| {
                            format!(
                                "publish cached disk '{}' -> '{}'",
                                tmp_p.display(),
                                final_p.display()
                            )
                        })?;
                        exported_disks.insert(did, (final_p, sz));
                    }
                }

                // Persist exported stage slots into durable `<data_dir>/build-cache/exports/<key>/`
                // so future rebuilds with 100% cache hits can serve `IMPORT lineage=` / `kernel=`
                // with 0 VMs started!
                if !exported_stage_slots.is_empty() && !req.no_cache {
                    if let Some(paths) = stage_export_paths.get(&stage_idx) {
                        let cdir = cached_export_dir(&job.data_dir, &stage_last_key_for_exports);
                        let _ = std::fs::remove_dir_all(&cdir);
                        if std::fs::create_dir_all(&cdir).is_ok() {
                            for (pidx, gp) in paths.iter().enumerate() {
                                if let Some(src_slot) = exported_stage_slots.get(gp) {
                                    let dst_slot = cdir.join(format!("p{pidx}"));
                                    let _ = copy_dir_recursive_simple(src_slot, &dst_slot);
                                }
                            }
                        }
                    }
                }
            }

            let effective_boot_args = runtime_cfg
                .labels
                .get("io.nai.boot-args")
                .or_else(|| runtime_cfg.labels.get("org.naios.boot_args"))
                .cloned()
                .or(base.boot_args.clone());

            let last_key = parent_key;

            let parsed_labels = parse_recommend_labels(&runtime_cfg.labels)?;
            let stage_profile = parsed_labels.devices.unwrap_or(base.devices);
            let stage_recommend = base
                .recommend
                .as_ref()
                .cloned()
                .unwrap_or_default()
                .merged_with(&parsed_labels.recommend);
            let stage_boot_args = match parsed_labels.boot_args {
                Some(override_val) => override_val,
                None => effective_boot_args,
            };

            stage_results.insert(
                stage_idx,
                StageResult {
                    base_digest: base.base_digest,
                    last_cache_key: last_key,
                    image_kind: base.image_kind,
                    rootfs_fs: base.rootfs_fs,
                    machine_type: base.machine_type,
                    devices: stage_profile.clone(),
                    os_version: base.os_version,
                    lineage: effective_lineage,
                    kernel_path: effective_kernel_path,
                    virtual_size: base.virtual_size,
                    layer_refs,
                    aux_path: effective_aux_path,
                    aux_digest: effective_aux_digest,
                    storage_block_size: base.storage_block_size,
                    storage_prefetch: base.storage_prefetch,
                    startup_manifest_path: base.startup_manifest_path,
                    startup_manifest_digest: base.startup_manifest_digest,
                    boot_args: stage_boot_args,
                    ecid: base.ecid,
                    runtime_config: runtime_cfg,
                    recommend: stage_recommend,
                    history,
                    warm_snapshot_id: warm_snapshot_candidate,
                    exported_stage_dir,
                    exported_stage_slots,
                    exported_disks,
                },
            );

            global_step_cursor += stage.steps.len();
        }

        // 6. Assemble final target stage image for every requested tag
        let mut target_res = stage_results
            .remove(&plan.target_stage)
            .ok_or_else(|| anyhow!("target stage {} was not produced", plan.target_stage))?;

        if let Some(p) = eff.profile_override {
            target_res.devices = p;
        }

        // Orthogonal CLI/API `--kernel <NAME|PATH>` override (never invalidates upstream disk Stage BuildCache!)
        if let Some(ref kspec) = req.kernel {
            let (kpath, _kbuild) = resolve_and_validate_kernel_spec(
                &job.data_dir,
                kspec,
                target_res.lineage.os_build.as_deref(),
            )?;
            let (kdigest, _ksz, kblob) =
                cache.blob_store().ingest_copy_or_existing(&kpath, None)?;
            lease.pin_blob(&kdigest)?;
            if target_res.lineage.kernel_digest.as_deref() != Some(kdigest.as_str()) {
                // Kernel digest changed -> invalidate any inherited warm snapshot from prior kernel!
                target_res.warm_snapshot_id = None;
            }
            target_res.kernel_path = Some(kblob);
            target_res.lineage.kernel_digest = Some(kdigest);
            target_res.lineage.kernel_type = Some("naios-xnu".to_string());
        }

        let tags: Vec<String> = if req.tags.is_empty() {
            vec![format!(
                "build-{}",
                &job.build_id[..job.build_id.len().min(12)]
            )]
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
                machine_type: target_res.machine_type,
                devices: target_res.devices.clone(),
                os_version: target_res.os_version.clone(),
                lineage: target_res.lineage.clone(),
                kernel_path: target_res.kernel_path.clone(),
                virtual_size: target_res.virtual_size,
                layer_refs: target_res.layer_refs.clone(),
                aux_path: target_res.aux_path.clone(),
                aux_digest: target_res.aux_digest.clone(),
                storage_block_size: target_res.storage_block_size,
                storage_prefetch: if eff.no_startup_manifest {
                    target_res
                        .storage_prefetch
                        .clone()
                        .filter(|p| p != "startup-manifest")
                } else {
                    target_res.storage_prefetch.clone()
                },
                startup_manifest_path: if eff.no_startup_manifest {
                    None
                } else {
                    target_res.startup_manifest_path.clone()
                },
                startup_manifest_digest: if eff.no_startup_manifest {
                    None
                } else {
                    target_res.startup_manifest_digest.clone()
                },
                boot_args: target_res.boot_args.clone(),
                ecid: target_res.ecid,
                runtime_config: target_res.runtime_config.clone(),
                recommend: target_res.recommend.clone(),
                history: target_res.history.clone(),
                build_provenance: Some(provenance.clone()),
                warm_snapshot_id: None,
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
            save_warm_snapshot: eff.save_warm_snapshot,
        })
    }

    /// Zero-VM Host-Side Assembly Stage (`FROM scratch` under `# syntax=ghcr.io/nai-vm/syntax:1`).
    ///
    /// Assembles OverlayBD layers directly on the host using full host CPU (`import_raw_to_layer` /
    /// `import_raw_diff_to_layer`), inherits disk stacks (`IMPORT --from=<image>`), imports
    /// `lineage.json`, `aux.img`, and detached `kernelcache.im4p` (with strict `os_build` validation).
    #[allow(clippy::too_many_arguments)]
    async fn execute_scratch_stage(
        &self,
        stage: &crate::plan::BuildStage,
        stage_label: &str,
        global_step_cursor: usize,
        total_steps: usize,
        job: &BuildJob,
        stage_results: &HashMap<usize, StageResult>,
        blob_store: &crate::cache::BlobStore,
        lease: &mut BuildLease,
        compression: &str,
        observer: &dyn BuildObserver,
    ) -> Result<StageResult> {
        let mut image_kind = ImageKind::System;
        let mut rootfs_fs = RootfsFsKind::Apfs;
        let mut machine_type = MachineType::VmappleV1;
        let mut profile = Devices::default();
        let mut os_version: Option<String> = None;
        let mut lineage = ImageLineage::default();
        let mut kernel_path: Option<PathBuf> = None;
        let mut virtual_size: u64 = 0;
        let mut layer_refs: Vec<LayerRef> = Vec::new();
        let mut aux_path: Option<PathBuf> = None;
        let mut aux_digest: Option<String> = None;
        let mut boot_args: Option<String> = None;
        let mut ecid: Option<u64> = None;
        let mut runtime_cfg = ImageRuntimeConfig::default();
        let mut history: Vec<OciHistoryEntry> = Vec::new();
        let mut base_digest = "scratch".to_string();
        let mut inherited_builder_meta = false;

        let scratch_tmp = tempfile::tempdir().context("create scratch assembly tempdir")?;

        for (local_idx, step) in stage.steps.iter().enumerate() {
            let step_idx = global_step_cursor + local_idx;
            let step_start = Instant::now();
            observer.on_event(BuildEvent::StepStart {
                stage: stage_label.to_string(),
                step_index: step_idx,
                total_steps,
                instruction: step.display_instruction(),
            });

            match step {
                BuildStep::Meta(meta) => {
                    meta.apply_to_runtime_config(&mut runtime_cfg);
                    if let MetaOp::Label { pairs } = meta {
                        for (k, v) in pairs {
                            match k.as_str() {
                                "org.naios.variant" => lineage.variant = Some(v.clone()),
                                "org.naios.kernel.type" => lineage.kernel_type = Some(v.clone()),
                                "org.naios.boot_args" | "io.nai.boot-args" => {
                                    boot_args = Some(v.clone());
                                }
                                _ => {}
                            }
                        }
                    }
                    history.push(OciHistoryEntry {
                        created: utc_rfc3339_now(),
                        created_by: step.display_instruction(),
                        empty_layer: true,
                    });
                }
                BuildStep::Import(imp) => {
                    if let Some(k) = imp.kind {
                        image_kind = k;
                    }
                    if let Some(b) = imp.boot {
                        machine_type = b;
                    }
                    if let Some(f) = imp.fs {
                        rootfs_fs = f;
                    }

                    // 1. Whole-image inheritance: `IMPORT --from=<image>` (zero disk rebuild!)
                    if let ImportSource::Image(ref img_ref) = imp.from {
                        if imp.disk.is_none()
                            && imp.kernel.is_none()
                            && imp.aux.is_none()
                            && imp.lineage.is_none()
                        {
                            let resolved = self.resolver.resolve_base_image(img_ref).await?;
                            base_digest = resolved.base_digest;
                            image_kind = imp.kind.unwrap_or(resolved.image_kind);
                            rootfs_fs = imp.fs.unwrap_or(resolved.rootfs_fs);
                            machine_type = imp.boot.unwrap_or(resolved.machine_type);
                            profile = resolved.devices;
                            os_version = resolved.os_version;
                            lineage = resolved.lineage;
                            kernel_path = resolved.kernel_path;
                            virtual_size = resolved.virtual_size;
                            layer_refs = resolved.layer_refs;
                            aux_path = resolved.aux_path;
                            aux_digest = resolved.aux_digest;
                            boot_args = resolved.boot_args;
                            ecid = resolved.ecid;
                            runtime_cfg = resolved.runtime_config;
                            inherited_builder_meta = true;
                        }
                    }

                    // 2. Host-side OverlayBD layer import from an upstream stage disk artifact OR
                    //    directly from the build context (`FROM scratch` zero-macOS bootstrap!).
                    if let Some(ref disk_id) = imp.disk {
                        let (target_raw, target_sz): (PathBuf, u64) = match &imp.from {
                            ImportSource::Stage(src_s) => {
                                let dep = stage_results.get(src_s).ok_or_else(|| {
                                    anyhow!("IMPORT source stage {src_s} missing")
                                })?;
                                let (p, sz) = dep.exported_disks.get(disk_id).ok_or_else(|| {
                                    anyhow!(
                                        "IMPORT: stage {src_s} did not produce disk '{disk_id}'"
                                    )
                                })?;
                                // Only `VmappleDirect` (Ambrosia/macOS) images inherit Apple aux/ecid defaults.
                                if !inherited_builder_meta
                                    && image_kind != ImageKind::DataDisk
                                    && machine_type == MachineType::VmappleV1
                                {
                                    if aux_path.is_none() {
                                        aux_path = dep.aux_path.clone();
                                        aux_digest = dep.aux_digest.clone();
                                    }
                                    if ecid.is_none() {
                                        ecid = dep.ecid;
                                    }
                                    if os_version.is_none() {
                                        os_version = dep.os_version.clone();
                                    }
                                    if lineage.os_version.is_none() {
                                        lineage.os_version = dep.lineage.os_version.clone();
                                    }
                                    if lineage.os_build.is_none() {
                                        lineage.os_build = dep.lineage.os_build.clone();
                                    }
                                    inherited_builder_meta = true;
                                }
                                (p.clone(), *sz)
                            }
                            ImportSource::Context => {
                                let host_raw = resolve_import_file_path(
                                    &ImportSource::Context,
                                    disk_id,
                                    job,
                                    stage_results,
                                )?;
                                let sz = std::fs::metadata(&host_raw)
                                    .with_context(|| {
                                        format!("stat IMPORT context disk '{}'", host_raw.display())
                                    })?
                                    .len();
                                if sz == 0 {
                                    bail!("IMPORT context disk '{}' is empty", host_raw.display());
                                }
                                (host_raw, sz)
                            }
                            ImportSource::Image(_) => {
                                bail!("IMPORT disk='{disk_id}' requires --from=<stage> or build context");
                            }
                        };
                        if virtual_size == 0 {
                            virtual_size = target_sz;
                        }

                        let tmp_obd = scratch_tmp
                            .path()
                            .join(format!("import-{local_idx}-{disk_id}.obd"));
                        let tmp_obd = if tmp_obd.parent() != Some(scratch_tmp.path()) {
                            scratch_tmp.path().join(format!("import-{local_idx}.obd"))
                        } else {
                            tmp_obd
                        };
                        // Restore GPT `p1` from `BASIC_DATA` back to `Apple_APFS_ISC` ONLY for
                        // Apple `VmappleDirect` + `Apfs` boot disks — never touch ext4 / DirectKernel / DataDisk!
                        let needs_isc_restore = image_kind == ImageKind::System
                            && machine_type == MachineType::VmappleV1
                            && rootfs_fs == RootfsFsKind::Apfs;
                        let restore_isc_clone = |raw: &Path, tag: &str| -> Result<PathBuf> {
                            if !needs_isc_restore {
                                return Ok(raw.to_path_buf());
                            }
                            let safe_tag = tag.replace(['/', '\\'], "_");
                            let c = scratch_tmp
                                .path()
                                .join(format!("isc-restored-{local_idx}-{safe_tag}.raw"));
                            cow_clone_raw_disk(raw, &c)?;
                            let _ = restore_gpt_p1_apple_apfs_isc(&c);
                            Ok(c)
                        };
                        let eff_target_raw = restore_isc_clone(&target_raw, disk_id)?;
                        if let Some((base_s, ref base_id)) = imp.diff_base {
                            let base_dep = stage_results.get(&base_s).ok_or_else(|| {
                                anyhow!("IMPORT diff-base stage {base_s} missing")
                            })?;
                            let (base_raw, _) =
                                base_dep.exported_disks.get(base_id).ok_or_else(|| {
                                    anyhow!(
                                        "IMPORT diff-base: stage {base_s} did not produce disk '{base_id}'"
                                    )
                                })?;
                            let eff_base_raw = restore_isc_clone(base_raw, base_id)?;
                            // NOTE: `import_raw_diff_to_layer(target_raw, base_raw, dest_obd, compression)`
                            nai_storage::import_raw_diff_to_layer(
                                &eff_target_raw,
                                &eff_base_raw,
                                &tmp_obd,
                                compression,
                            )
                            .with_context(|| {
                                format!("host import_raw_diff_to_layer for disk '{disk_id}'")
                            })?;
                        } else {
                            nai_storage::import_raw_to_layer(
                                &eff_target_raw,
                                &tmp_obd,
                                compression,
                            )
                            .with_context(|| {
                                format!("host import_raw_to_layer for disk '{disk_id}'")
                            })?;
                        }
                        let (digest, size_bytes, blob_path) =
                            blob_store.ingest_file(&tmp_obd, None)?;
                        lease.pin_blob(&digest)?;
                        layer_refs.push(LayerRef::Local {
                            path: blob_path,
                            digest: Some(digest),
                            size_bytes: Some(size_bytes),
                        });
                    }

                    // 3. Lineage JSON import (`IMPORT --from=<stage> lineage=/out/lineage.json`)
                    if let Some(ref lin_path) = imp.lineage {
                        let host_lin =
                            resolve_import_file_path(&imp.from, lin_path, job, stage_results)?;
                        let bytes = std::fs::read(&host_lin).with_context(|| {
                            format!("read IMPORT lineage JSON '{}'", host_lin.display())
                        })?;
                        let val: serde_json::Value = serde_json::from_slice(&bytes)?;
                        if let Some(v) = val.get("os_version").and_then(|s| s.as_str()) {
                            os_version = Some(v.to_string());
                            lineage.os_version = Some(v.to_string());
                        }
                        if let Some(b) = val.get("os_build").and_then(|s| s.as_str()) {
                            lineage.os_build = Some(b.to_string());
                        }
                        if let Some(u) = val.get("dyld_uuid").and_then(|s| s.as_str()) {
                            lineage.dyld_uuid = Some(u.to_string());
                        }
                    }

                    // 4. Optional NVRAM `aux.img` import
                    if let Some(ref ap) = imp.aux {
                        let host_aux = resolve_import_file_path(&imp.from, ap, job, stage_results)?;
                        let (ad, _asz, ablob) =
                            blob_store.ingest_copy_or_existing(&host_aux, None)?;
                        lease.pin_blob(&ad)?;
                        aux_path = Some(ablob);
                        aux_digest = Some(ad);
                    }

                    // 5. Detached `kernelcache.im4p` import with strict `os_build` fail-fast validation!
                    if let Some(ref kp) = imp.kernel {
                        let host_k = resolve_import_file_path(&imp.from, kp, job, stage_results)?;
                        let kbuild = read_companion_kernel_build(&host_k);
                        validate_kernel_os_build(
                            kp,
                            kbuild.as_deref(),
                            lineage.os_build.as_deref(),
                        )?;
                        let (kd, _ksz, kblob) =
                            blob_store.ingest_copy_or_existing(&host_k, None)?;
                        lease.pin_blob(&kd)?;
                        kernel_path = Some(kblob);
                        lineage.kernel_digest = Some(kd);
                        if lineage.kernel_type.is_none() {
                            lineage.kernel_type = Some("naios-xnu".to_string());
                        }
                    }

                    history.push(OciHistoryEntry {
                        created: utc_rfc3339_now(),
                        created_by: step.display_instruction(),
                        empty_layer: imp.disk.is_none(),
                    });
                }
                BuildStep::Copy(_) | BuildStep::Run(_) => {
                    bail!("unexpected non-IMPORT disk step inside FROM scratch stage");
                }
            }

            observer.on_event(BuildEvent::StepDone {
                step_index: step_idx,
                duration_ms: step_start.elapsed().as_millis() as u64,
                cached: false,
            });
        }

        if layer_refs.is_empty() {
            bail!("FROM scratch stage '{stage_label}' produced zero layers");
        }

        let last_cache_key = layer_refs
            .last()
            .and_then(|l| l.digest().map(str::to_string))
            .unwrap_or_else(|| "scratch".to_string());

        let parsed_labels = parse_recommend_labels(&runtime_cfg.labels)?;
        let final_profile = parsed_labels.devices.unwrap_or(profile);
        let final_boot_args = match parsed_labels.boot_args {
            Some(override_val) => override_val,
            None => boot_args,
        };
        let final_recommend = if parsed_labels.recommend.is_empty() {
            None
        } else {
            Some(parsed_labels.recommend)
        };

        image_kind
            .validate_boot(
                machine_type,
                kernel_path.is_some(),
                aux_path.is_some(),
                ecid,
                final_boot_args.as_deref(),
                &final_profile,
            )
            .map_err(anyhow::Error::msg)?;
        Ok(StageResult {
            base_digest,
            last_cache_key,
            image_kind,
            rootfs_fs,
            machine_type,
            devices: final_profile.clone(),
            os_version,
            lineage,
            kernel_path,
            virtual_size,
            layer_refs,
            aux_path,
            aux_digest,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            boot_args: final_boot_args,
            ecid,
            runtime_config: runtime_cfg,
            recommend: final_recommend,
            history,
            warm_snapshot_id: None,
            exported_stage_dir: None,
            exported_stage_slots: HashMap::new(),
            exported_disks: HashMap::new(),
        })
    }
}

// IMPORT and locally registered images can share a disk digest while booting
// different kernels. RUN observes both the ordered disk layers and the boot contract.
fn execution_base_key(base: &ResolvedBaseImage) -> Result<String> {
    use sha2::Digest;
    let inputs = serde_json::to_vec(&(
        "nai-build-base-v1",
        &base.base_digest,
        compute_layer_paths_hash(&base.layer_refs, &[]),
        base.virtual_size,
        base.machine_type,
        &base.devices,
        &base.lineage.kernel_digest,
        &base.aux_digest,
        base.ecid,
        &base.boot_args,
    ))?;
    Ok(format!(
        "sha256:{}",
        hex::encode(sha2::Sha256::digest(inputs))
    ))
}

fn compute_layer_paths_hash(layer_refs: &[LayerRef], paths: &[String]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"nai-stage-bind-copy-v1\0");
    for lr in layer_refs {
        if let Some(d) = lr.digest() {
            h.update(d.as_bytes());
        } else if let LayerRef::Local { path, .. } = lr {
            h.update(path.to_string_lossy().as_bytes());
        }
        h.update(b"\0");
    }
    h.update(b"paths\0");
    for p in paths {
        h.update(p.as_bytes());
        h.update(b"\0");
    }
    format!("sha256:{}", hex::encode(h.finalize()))
}

fn resolve_import_file_path(
    from: &ImportSource,
    rel_or_guest_path: &str,
    job: &BuildJob,
    stage_results: &HashMap<usize, StageResult>,
) -> Result<PathBuf> {
    match from {
        ImportSource::Stage(src_s) => {
            let dep = stage_results
                .get(src_s)
                .ok_or_else(|| anyhow!("IMPORT source stage {src_s} missing"))?;
            let slot = dep
                .exported_stage_slots
                .get(rel_or_guest_path)
                .ok_or_else(|| {
                    anyhow!("IMPORT: stage {src_s} did not export '{rel_or_guest_path}'")
                })?;
            exported_file_in_slot(slot, rel_or_guest_path)
        }
        ImportSource::Context => {
            let direct = PathBuf::from(rel_or_guest_path);
            if direct.is_absolute() && direct.is_file() {
                return Ok(direct);
            }
            let ctx = job.context_dir.as_deref().ok_or_else(|| {
                anyhow!("IMPORT '{rel_or_guest_path}' from context requires a build context")
            })?;
            let p = ctx.join(rel_or_guest_path.trim_start_matches("./"));
            if !p.is_file() {
                bail!("IMPORT context file '{}' not found", p.display());
            }
            Ok(p)
        }
        ImportSource::Image(img) => {
            bail!("IMPORT file '{rel_or_guest_path}' directly from image '{img}' is not supported (export from a stage or context)")
        }
    }
}

fn read_companion_kernel_build(kernel_path: &Path) -> Option<String> {
    let parent = kernel_path.parent()?;
    for cand in [
        parent.join("metadata.json"),
        kernel_path.with_extension("json"),
    ] {
        if cand.is_file() {
            if let Ok(bytes) = std::fs::read(&cand) {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if let Some(b) = val.get("os_build").and_then(|s| s.as_str()) {
                        return Some(b.to_string());
                    }
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn apply_non_scratch_import(
    imp: &ImportOp,
    job: &BuildJob,
    stage_results: &HashMap<usize, StageResult>,
    blob_store: &crate::cache::BlobStore,
    lease: &mut BuildLease,
    kernel_path: &mut Option<PathBuf>,
    aux_path: &mut Option<PathBuf>,
    aux_digest: &mut Option<String>,
    lineage: &mut ImageLineage,
    warm_snapshot_candidate: &mut Option<String>,
) -> Result<()> {
    if let Some(ref kp) = imp.kernel {
        let host_k = resolve_import_file_path(&imp.from, kp, job, stage_results)?;
        let kbuild = read_companion_kernel_build(&host_k);
        validate_kernel_os_build(kp, kbuild.as_deref(), lineage.os_build.as_deref())?;
        let (kd, _ksz, kblob) = blob_store.ingest_copy_or_existing(&host_k, None)?;
        lease.pin_blob(&kd)?;
        if lineage.kernel_digest.as_deref() != Some(kd.as_str()) {
            *warm_snapshot_candidate = None;
        }
        *kernel_path = Some(kblob);
        lineage.kernel_digest = Some(kd);
        if lineage.kernel_type.is_none() {
            lineage.kernel_type = Some("naios-xnu".to_string());
        }
    }
    if let Some(ref ap) = imp.aux {
        let host_a = resolve_import_file_path(&imp.from, ap, job, stage_results)?;
        let (ad, _asz, ablob) = blob_store.ingest_copy_or_existing(&host_a, None)?;
        lease.pin_blob(&ad)?;
        *aux_path = Some(ablob);
        *aux_digest = Some(ad);
    }
    Ok(())
}

fn copy_dir_recursive_simple(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for ent in std::fs::read_dir(src)?.flatten() {
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        let md = std::fs::symlink_metadata(&sp)?;
        if md.is_dir() {
            copy_dir_recursive_simple(&sp, &dp)?;
        } else if md.is_file() {
            std::fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

fn gpt_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Restore GPT Partition 1's Type GUID from `BASIC_DATA` (used to avoid `Apple_APFS_ISC` boot
/// collisions inside Builder VMs) back to `Apple_APFS_ISC` before final OverlayBD sealing.
fn restore_gpt_p1_apple_apfs_isc(raw_path: &Path) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    const GPT_GUID_APPLE_APFS_ISC: [u8; 16] = [
        0x61, 0x69, 0x64, 0x69, 0x00, 0x67, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec,
        0xac,
    ];
    const GPT_GUID_BASIC_DATA: [u8; 16] = [
        0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99,
        0xc7,
    ];

    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(raw_path)?;
    let len = f.metadata()?.len();
    if len < 68 * 512 {
        return Ok(());
    }
    let mut pri = vec![0u8; 33 * 512];
    f.seek(SeekFrom::Start(512))?;
    f.read_exact(&mut pri)?;
    if &pri[0..8] != b"EFI PART" || pri[512..528] != GPT_GUID_BASIC_DATA {
        return Ok(());
    }
    let backup_lba = u64::from_le_bytes(pri[32..40].try_into().unwrap());
    pri[512..528].copy_from_slice(&GPT_GUID_APPLE_APFS_ISC);
    let ecrc = gpt_crc32(&pri[512..512 + 128 * 128]);
    pri[88..92].copy_from_slice(&ecrc.to_le_bytes());
    pri[16..20].fill(0);
    let hcrc = gpt_crc32(&pri[0..92]);
    pri[16..20].copy_from_slice(&hcrc.to_le_bytes());

    f.seek(SeekFrom::Start(512))?;
    f.write_all(&pri)?;

    if backup_lba >= 33 && (backup_lba + 1) * 512 <= len {
        let mut bk = [0u8; 512];
        f.seek(SeekFrom::Start(backup_lba * 512))?;
        if f.read_exact(&mut bk).is_ok() && &bk[0..8] == b"EFI PART" {
            let bk_arr = backup_lba - 32;
            f.seek(SeekFrom::Start(bk_arr * 512))?;
            f.write_all(&pri[512..512 + 128 * 128])?;
            bk[88..92].copy_from_slice(&ecrc.to_le_bytes());
            bk[16..20].fill(0);
            let bcrc = gpt_crc32(&bk[0..92]);
            bk[16..20].copy_from_slice(&bcrc.to_le_bytes());
            f.seek(SeekFrom::Start(backup_lba * 512))?;
            f.write_all(&bk)?;
        }
    }
    let _ = f.sync_all();
    Ok(())
}
