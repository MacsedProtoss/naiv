//! `nai-build`: Dockerfile Stage-DAG frontend, `.dockerignore` filter, mtime-free content-addressed
//! build cache with `flock` + `BuildLease`, hybrid OCI manifest assembler, and Stage 1 `VmExecutor`.

pub mod cache;
pub mod dockerfile;
pub mod dockerignore;
pub mod executor;
pub mod manifest;
pub mod orchestrator;
pub mod plan;
pub mod vm_executor;

pub use cache::{
    compute_copy_content_hash, compute_step_cache_key, scan_active_leases, BlobStore, BuildCache,
    BuildLease, CacheEntry, CacheKeyInput,
};
pub use dockerfile::{parse_dockerfile, ParseOptions};
pub use dockerignore::{
    collect_context_entries, stage_entries_to_dir, ContextEntry, ContextEntryKind, DockerIgnore,
};
pub use executor::{
    BaseImageResolver, BuildExecutor, BuildObserver, BuildSession, ChannelObserver,
    CommitLayerOpts, CommittedLayer, NullObserver, ResolvedBaseImage, RunOutcome, SessionStartReq,
    StepExecCtx,
};
pub use manifest::{assemble_image, safe_image_dir_name, AssembleImageInput, AssembledImage};
pub use orchestrator::{BuildJob, BuildOrchestrator, BuildOutcome};
pub use plan::{
    BaseSource, BuildPlan, BuildStage, BuildStep, CacheSharing, CopyOp, CopySource, MetaOp,
    RunCommand, RunMount, RunNetworkMode, RunOp,
};
pub use vm_executor::{
    AgentEndpoint, AgentV2Client, LiveBuildVm, Stage1VmExecutor, VmRuntimeProvider,
    VmmControlClient,
};
