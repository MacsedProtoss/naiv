//! `nai-build`: Dockerfile Stage-DAG frontend, `.dockerignore` filter, mtime-free content-addressed
//! build cache with `flock` + `BuildLease`, hybrid OCI manifest assembler, and Stage 1 `VmExecutor`.

#[cfg(feature = "engine")]
pub mod cache;
pub mod dockerfile;
pub mod dockerignore;
#[cfg(feature = "engine")]
pub mod executor;
#[cfg(feature = "engine")]
pub mod manifest;
#[cfg(feature = "engine")]
pub mod orchestrator;
pub mod plan;
#[cfg(feature = "engine")]
pub mod vm_executor;

#[cfg(feature = "engine")]
pub use cache::{
    compute_adaptive_cache_limits, compute_copy_content_hash, compute_step_cache_key,
    expand_protected_snapshot_closure, prune_unregistered_build_runs, resolve_auto_lru_limits,
    scan_active_leases, AutoLruThresholds, BlobStore, BuildCache, BuildLease, CacheEntry,
    CacheKeyInput,
};
pub use dockerfile::{
    is_nai_dockerfile_name, parse_build_network_mode, parse_display_spec, parse_dockerfile,
    parse_duration_secs, parse_explicit_size_mib, parse_nai_directives, parse_profile_value,
    parse_recommend_labels, resolve_default_dockerfile, ParseOptions, ParsedRecommendLabels,
    DEFAULT_DOCKERFILE_NAMES, NAI_SYNTAX_HEADER,
};
pub use dockerignore::{
    collect_context_entries, stage_entries_to_dir, ContextEntry, ContextEntryKind, DockerIgnore,
};
#[cfg(feature = "engine")]
pub use executor::{
    BaseImageResolver, BuildExecutor, BuildObserver, BuildSession, ChannelObserver,
    CommitLayerOpts, CommittedLayer, NullObserver, ResolvedBaseImage, RunOutcome,
    SessionBindBacking, SessionBindMount, SessionDiskMount, SessionStartReq, StepExecCtx,
};
#[cfg(feature = "engine")]
pub use manifest::{assemble_image, safe_image_dir_name, AssembleImageInput, AssembledImage};
#[cfg(feature = "engine")]
pub use orchestrator::{
    resolve_effective_build_options, BuildJob, BuildOrchestrator, BuildOutcome,
    BuildResourceLimits, EffectiveBuildOptions,
};
pub use plan::{
    BaseSource, BindSource, BuildDirectives, BuildNetworkMode, BuildPlan, BuildStage, BuildStep,
    CacheSharing, CopyOp, CopySource, DiskMountAccess, DiskMountSource, ImportOp, ImportSource,
    MetaOp, RunCommand, RunMount, RunNetworkMode, RunOp, StartupManifestMode,
};
#[cfg(feature = "engine")]
pub use vm_executor::{
    AgentEndpoint, AgentV2Client, LiveBindMount, LiveBuildVm, Stage1VmExecutor, VmRuntimeProvider,
    VmmControlClient,
};
