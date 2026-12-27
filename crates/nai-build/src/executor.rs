//! `BuildExecutor`, `BuildSession`, `BuildObserver`, and `BaseImageResolver` trait boundaries
//! decoupling `BuildOrchestrator` from the concrete VM/container runtime (Stage 1 VM -> Stage 2
//! Hybrid -> Stage 3 XNU Container).

use crate::cache::BlobStore;
use crate::plan::{CopyOp, RunOp};
use anyhow::Result;
use async_trait::async_trait;
use nai_protocol::{
    BuildEvent, Devices, ImageKind, ImageRuntimeConfig, LayerRef, MachineType, RootfsFsKind,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Observer receiving structured `BuildEvent` notifications (for SSE streaming or CLI output).
pub trait BuildObserver: Send + Sync {
    fn on_event(&self, event: BuildEvent);
}

/// No-op observer for silent builds and unit tests.
pub struct NullObserver;

impl BuildObserver for NullObserver {
    fn on_event(&self, _event: BuildEvent) {}
}

/// Channel-backed observer forwarding `BuildEvent` items to an async SSE stream.
pub struct ChannelObserver {
    tx: mpsc::UnboundedSender<BuildEvent>,
}

impl ChannelObserver {
    pub fn new(tx: mpsc::UnboundedSender<BuildEvent>) -> Self {
        Self { tx }
    }
}

impl BuildObserver for ChannelObserver {
    fn on_event(&self, event: BuildEvent) {
        let _ = self.tx.send(event);
    }
}

/// Resolved metadata and layer chain of a `FROM` base image.
#[derive(Clone, Debug)]
pub struct ResolvedBaseImage {
    /// Canonical base digest or stable content hash used as root of `CacheKey` chains.
    pub base_digest: String,
    pub image_kind: ImageKind,
    pub rootfs_fs: RootfsFsKind,
    pub machine_type: MachineType,
    pub devices: Devices,
    pub os_version: Option<String>,
    pub lineage: nai_protocol::ImageLineage,
    pub kernel_path: Option<PathBuf>,
    pub virtual_size: u64,
    pub layer_refs: Vec<LayerRef>,
    pub aux_path: Option<PathBuf>,
    pub aux_digest: Option<String>,
    pub storage_block_size: Option<u64>,
    pub storage_prefetch: Option<String>,
    pub startup_manifest_path: Option<PathBuf>,
    pub startup_manifest_digest: Option<String>,
    pub boot_args: Option<String>,
    pub ecid: Option<u64>,
    pub runtime_config: ImageRuntimeConfig,
    pub recommend: Option<nai_protocol::ImageRecommendConfig>,
    pub warm_snapshot_id: Option<String>,
}

/// Resolves a `FROM <image>` reference (local `images.json` first, then remote OCI manifest/lazy).
#[async_trait]
pub trait BaseImageResolver: Send + Sync {
    async fn resolve_base_image(&self, reference: &str) -> Result<ResolvedBaseImage>;
}

/// Backing storage attached to a Build VM for a `RUN --mount=type=bind` instruction.
#[derive(Clone, Debug)]
pub enum SessionBindBacking {
    /// Host directory (from build context) attached as a `virtio-fs` mount.
    HostDir { path: PathBuf, readonly: bool },
    /// Resolved OCI image or upstream build stage attached as a zero-copy read-only OverlayBD
    /// `virtio-blk` disk (`rootfs_fs` selects the guest bind-mount strategy: APFS vs ext4).
    ImageLayers {
        layers: Vec<LayerRef>,
        virtual_size: u64,
        rootfs_fs: RootfsFsKind,
    },
}

/// One deduplicated `RUN --mount=type=bind` attachment passed in [`SessionStartReq`].
#[derive(Clone, Debug)]
pub struct SessionBindMount {
    /// Deterministic bind slot ID matching `RunMount::Bind` (`bind-ctx`, `bind-stage-0`, `bind-img-<hash>`).
    pub id: String,
    pub backing: SessionBindBacking,
}

/// Host sparse or CoW-cloned raw disk attached via `virtio-blk` for `# syntax=ghcr.io/nai-vm/syntax:1`
/// `RUN --mount=type=disk` steps.
#[derive(Clone, Debug)]
pub struct SessionDiskMount {
    /// Logical disk ID from Dockerfile (`id=<name>`).
    pub id: String,
    /// VirtIO-BLK serial (`<= 20` bytes, e.g. `disk-preboot`).
    pub serial: String,
    /// Host path to the raw disk file (sparse `.raw` or APFS `clonefile` CoW clone).
    pub host_raw_path: PathBuf,
    /// Whether attached read-only (`mode=ro`) vs direct read-write (`mode=rw|cow`).
    pub readonly: bool,
}

/// Parameters passed to [`BuildExecutor::start_session`] to materialize a build environment at a
/// specific layer stack or Warm Builder Snapshot.
#[derive(Clone)]
pub struct SessionStartReq {
    pub build_id: String,
    pub stage_name: String,
    pub base_layers: Vec<LayerRef>,
    pub aux_path: Option<PathBuf>,
    pub kernel_path: Option<PathBuf>,
    pub kernel_digest: Option<String>,
    pub boot_args: Option<String>,
    pub ecid: Option<u64>,
    pub virtual_size: u64,
    pub machine_type: MachineType,
    pub rootfs_fs: RootfsFsKind,
    pub devices: Devices,
    pub cpus: u32,
    pub memory_mib: u64,
    /// Optional local Warm Builder Snapshot ID (`builder-<short>`) for fast COW fork startup.
    pub warm_snapshot_id: Option<String>,
    /// Cache mount IDs required by `RUN --mount=type=cache` steps in this stage.
    pub cache_mount_ids: Vec<String>,
    /// Deduplicated `RUN --mount=type=bind` backings required by uncached `RUN` steps in this stage.
    pub bind_mounts: Vec<SessionBindMount>,
    /// Deduplicated `# syntax=ghcr.io/nai-vm/syntax:1` `RUN --mount=type=disk` raw block devices.
    pub disk_mounts: Vec<SessionDiskMount>,
    /// Observer used to emit `StepProgress` for slow session-level work (VM boot, `COPY` upload).
    /// `None` for silent/test executors.
    pub observer: Option<std::sync::Arc<dyn BuildObserver>>,
}

impl std::fmt::Debug for SessionStartReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionStartReq")
            .field("build_id", &self.build_id)
            .field("stage_name", &self.stage_name)
            .field("base_layers", &self.base_layers.len())
            .field("virtual_size", &self.virtual_size)
            .finish()
    }
}

/// Effective execution context for a single build step (`COPY` or `RUN`).
#[derive(Clone, Debug, Default)]
pub struct StepExecCtx {
    pub step_index: usize,
    pub workdir: String,
    pub user: Option<String>,
    /// Effective `ENV` + in-scope `ARG` map passed to the executed command.
    pub env: BTreeMap<String, String>,
    /// Secret values passed via `--secret id=...,src=...` (held ONLY in memory, never logged or
    /// serialized into `config.json` / `history`).
    pub secrets: BTreeMap<String, Vec<u8>>,
}

/// Numeric result of executing a `RUN` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    pub exit_code: i32,
    pub signal: Option<i32>,
}

impl RunOutcome {
    pub fn success(&self) -> bool {
        self.exit_code == 0 && self.signal.is_none()
    }
}

/// Options for [`BuildSession::commit_layer`].
#[derive(Clone, Debug)]
pub struct CommitLayerOpts {
    /// When true, perform final clean unmount/poweroff + offline seal (Stage 1).
    pub final_clean: bool,
    /// When true (with `final_clean`), still perform clean guest `poweroff` so attached raw
    /// `--mount=type=disk` volumes flush cleanly, but skip compressing/sealing the VM's own
    /// disposable root-disk `upper.data` because no downstream stage consumes this stage's rootfs.
    pub skip_root_seal: bool,
    /// When true, capture a local Warm Builder Snapshot for fast subsequent incremental builds.
    pub save_builder_checkpoint: bool,
    /// When true (with `final_clean`), capture the build VM's `aux.raw` (NVRAM / LocalPolicy) into
    /// `BlobStore` instead of inheriting `FROM`'s `aux.img` verbatim.
    pub capture_aux: bool,
    /// Layer compression codec (`"zstd"`, `"lz4"`, `"raw"`).
    pub compression: String,
    /// Optional human-readable cache key prefix used to name `builder-<short>` snapshots.
    pub checkpoint_tag: Option<String>,
}

/// Result returned by [`BuildSession::commit_layer`].
#[derive(Clone, Debug)]
pub struct CommittedLayer {
    pub empty: bool,
    pub digest: Option<String>,
    pub size_bytes: u64,
    pub blob_path: Option<PathBuf>,
    pub builder_snapshot_id: Option<String>,
    pub host_abi: Option<String>,
    /// Populated when `capture_aux == true` and the build VM had an `aux.raw` disk.
    /// Tuple of `(sha256_digest, blob_path)`.
    pub captured_aux: Option<(String, PathBuf)>,
}

/// Abstract build backend factory (Stage 1: `Stage1VmExecutor`; Stage 2: `HybridExecutor`; Stage 3: `RunnerContainerExecutor`).
#[async_trait]
pub trait BuildExecutor: Send + Sync {
    fn rootfs_fs(&self) -> RootfsFsKind;
    /// Whether this executor can drive build sessions on `fs` (extensible across `Apfs`, `Ext4`, and future rootfs kinds).
    fn supports_rootfs_fs(&self, fs: RootfsFsKind) -> bool {
        fs == self.rootfs_fs()
    }
    fn image_kind(&self) -> ImageKind;
    /// Current host ABI fingerprint used to verify whether cached Warm Builder Snapshots can fork.
    fn host_abi(&self) -> String;

    /// Whether this executor supports executing `COPY --from=<stage>` by attaching the source
    /// stage's sealed read-only APFS `.obd` stack via `virtio-blk` and copying directly inside the
    /// target VM (`ditto`), avoiding slow/lossy host tar export/upload round-trips.
    fn supports_stage_bind_copy(&self) -> bool {
        false
    }

    /// Boot or fork a build session positioned at `req.base_layers` (or `req.warm_snapshot_id`).
    async fn start_session(
        &self,
        req: SessionStartReq,
        cancel: CancellationToken,
    ) -> Result<Box<dyn BuildSession>>;
}

/// Live build session executing `COPY`, `RUN`, layer commits, and multi-stage file exports.
#[async_trait]
pub trait BuildSession: Send {
    /// Optional VM identifier exposed when `--keep-failed-vm` retains a failed session for debugging.
    fn vm_id(&self) -> Option<String> {
        None
    }

    /// Ensure a `WORKDIR` path exists inside the build environment (`mkdir -p` + optional ownership),
    /// matching Docker's requirement that `WORKDIR` creates missing directories.
    async fn ensure_workdir(&mut self, _workdir: &str, _user: Option<&str>) -> Result<()> {
        Ok(())
    }

    /// Execute a `COPY`/`ADD` instruction whose inputs have already been filtered & staged into
    /// `staged_host_dir`.
    async fn apply_copy(
        &mut self,
        op: &CopyOp,
        staged_host_dir: &Path,
        ctx: &StepExecCtx,
    ) -> Result<()>;

    /// Execute `COPY --from=<stage>` directly inside the target VM by mounting the source stage's
    /// attached read-only APFS `virtio-blk` (`slot_id`) and copying `src_paths` with `ditto`
    /// (preserving APFS compression, ResourceForks, xattrs, symlinks, and ownership).
    async fn apply_copy_from_stage_bind(
        &mut self,
        _op: &CopyOp,
        _slot_id: &str,
        _src_paths: &[String],
        _ctx: &StepExecCtx,
    ) -> Result<()> {
        anyhow::bail!("apply_copy_from_stage_bind is not supported by this BuildSession")
    }

    /// Execute a `RUN` instruction, streaming stdout/stderr chunks to `observer` and returning the
    /// exact POSIX exit code.
    async fn apply_run(
        &mut self,
        op: &RunOp,
        ctx: &StepExecCtx,
        observer: &dyn BuildObserver,
        cancel: CancellationToken,
    ) -> Result<RunOutcome>;

    /// Export guest paths from this stage into `host_dest_dir` so downstream stages can satisfy
    /// `COPY --from=<stage>`. Invoked BEFORE final `Poweroff` when downstream stages reference this stage.
    async fn export_stage_files(
        &mut self,
        guest_paths: &[String],
        host_dest_dir: &Path,
    ) -> Result<()>;

    /// Seal the active writable upper layer into `blob_store` (skipping empty uppers cleanly).
    async fn commit_layer(
        &mut self,
        blob_store: &BlobStore,
        opts: CommitLayerOpts,
    ) -> Result<CommittedLayer>;

    /// Tear down or retain the session (`keep_vm == true` leaves the debug VM running on failure).
    async fn finish(self: Box<Self>, keep_vm: bool) -> Result<Option<String>>;
}
