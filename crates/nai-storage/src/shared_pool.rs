//! Node-level shared OverlayBD remote layer cache pool (`SharedRemotePool`).
//!
//! Designed to live inside a single node-level daemon (`nai-storaged`) serving dozens of
//! concurrent `nai-vmm` processes on one Apple Silicon Mac host:
//! - Owns ONE shared upstream `FileCacheBackend` (global `RoaringBitmap`, `miss_fanouts`
//!   single-flight deduplication across concurrent VMs, global LRU & disk-pressure eviction,
//!   and node-level `BkDownloadScheduler`).
//! - Deduplicates opened read-only layer stacks (`LSMTReadOnlyFile`) by canonical SHA-256
//!   `stack_key` with single-flight open locks so 30 concurrent cold boots open/merge the
//!   LSMT stack once and share a single `Arc<SharedRoStack>`.
//! - Persists merged multi-layer LSMT indices via upstream `PremergedIndexCache`.

use crate::lazy_oci::{
    is_direct_oci_blob_uri, is_oci_uri, open_lazy_oci_layers_from_resolved,
    open_lazy_oci_layers_with_pool_and_hints, resolve_oci_manifest, LazyOciConfig,
    ResolvedOciManifest,
};
use crate::lazy_remote::{
    is_http_uri, is_s3_uri, lazy_cache_block_size, open_lazy_http_layers_with_pool,
    open_lazy_s3_layers_with_pool, LazyHttpConfig, LazyS3Config, OpenedRemoteLayer,
};
use crate::startup_manifest::{
    fetch_startup_manifest, resolve_effective_block_size, spawn_startup_manifest_prefetch,
    StartupPrefetchHandle, StartupTraceRecorder,
};
use ::overlaybd::{
    backend::{
        cache::{CachedFile, FileCacheBackend, FileCacheBackendOptions},
        local::LocalFile,
        switch::SwitchFile,
    },
    download_gate::notify_sandbox_ready,
    index_file::{open_files_ro_with_premerged_cache, LSMTReadOnlyFile, PremergedIndexCachePolicy},
    virtual_file::VirtualFile,
    zfile::{is_zfile, zfile_open_ro_vfile},
};
use anyhow::{bail, ensure, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

const DEFAULT_POOL_CAPACITY_GIB: u64 = 64;
const GIB: u64 = 1024 * 1024 * 1024;

/// Configuration for the node-level `SharedRemotePool`.
#[derive(Clone, Debug)]
pub struct SharedRemotePoolConfig {
    /// Root cache directory owned exclusively by this pool process.
    pub cache_dir: PathBuf,
    /// Global cache capacity limit in bytes (default: 64 GiB or `NAI_STORAGED_CACHE_GB`).
    pub capacity_bytes: u64,
    /// Block refill unit in bytes (power of two >= 4096; default: `NAI_LAZY_BLOCK_SIZE` or 256 KiB).
    pub block_size: u64,
    /// Directory for upstream `PremergedIndexCache` artifacts.
    pub premerged_index_dir: PathBuf,
    /// Directory for immutable APFS-cloned sealed layer materializations used by Phase 2
    /// `SwitchFile` + `SCM_RIGHTS` zero-IPC hot-swap (immune to `FileCacheBackend` hole-punching).
    pub sealed_dir: PathBuf,
    /// S3/OSS backend settings (`NAI_S3_*` / `AWS_*`).
    pub s3: LazyS3Config,
    /// HTTP/HTTPS Range backend settings (`NAI_HTTP_*`).
    pub http: LazyHttpConfig,
}

impl SharedRemotePoolConfig {
    pub fn from_env(cache_dir: impl Into<PathBuf>) -> Self {
        let cache_dir = cache_dir.into();
        let capacity_gb = std::env::var("NAI_STORAGED_CACHE_GB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&gb| gb > 0)
            .unwrap_or(DEFAULT_POOL_CAPACITY_GIB);
        let block_size = lazy_cache_block_size();
        // Keep metadata/sealed directories as siblings of `cache_dir` (not subdirectories) so
        // upstream `FileCachePool::new` never scans them as incomplete cache entries on restart.
        let sibling_dir = |suffix: &str| {
            let name = cache_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("storaged-cache");
            match cache_dir.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => {
                    parent.join(format!("{name}-{suffix}"))
                }
                _ => PathBuf::from(format!("{name}-{suffix}")),
            }
        };
        let premerged_index_dir = sibling_dir("premerged-index");
        let sealed_dir = sibling_dir("sealed");
        Self {
            s3: LazyS3Config::from_env(&cache_dir),
            http: LazyHttpConfig::from_env(&cache_dir),
            cache_dir,
            capacity_bytes: capacity_gb.saturating_mul(GIB),
            block_size,
            premerged_index_dir,
            sealed_dir,
        }
    }
}

/// Per-layer local materialization handle tracked inside `SharedRoStack` for Phase 2
/// `SwitchFile` + zero-IPC local hot-swap.
pub(crate) enum StackLayerBacking {
    /// Already an immutable local `.obd`/`.zstd.obd` file.
    Local(PathBuf),
    /// Remote layer backed by `FileCacheBackend` + `SwitchFile`.
    Remote {
        switch_file: Arc<SwitchFile>,
        cache_key: String,
        source_size: u64,
        pool_block_size: u64,
        pool_cache_dir: PathBuf,
        promoted: AtomicBool,
        sealed_path: Mutex<Option<PathBuf>>,
    },
}

/// Summary returned when `stop_trace` flushes a recorded `StartupManifestV1` to disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceStopReport {
    pub stack_key: String,
    pub output_path: PathBuf,
    pub digest: String,
    pub manifest_bytes: u64,
    pub ranges_count: usize,
    pub covered_bytes: u64,
    pub block_size: u64,
}

/// Metadata returned when every layer in a `SharedRoStack` is 100% materialized locally and safe
/// for direct zero-IPC `LocalFile` / `SCM_RIGHTS` FD reads inside `nai-vmm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PromotedLocalStack {
    pub layer_paths: Vec<PathBuf>,
    pub premerged_index_dir: PathBuf,
}

/// Result of inspecting/promoting all layers of a `SharedRoStack`.
///
/// Individual remote layers that reach 100% completion are immediately hot-swapped inside
/// `nai-storaged` (`SwitchFile::set_switch_file`) onto APFS-cloned sealed files even while sibling
/// layers are still streaming. `promoted` becomes `Some(...)` once `promoted_layers == total_layers`.
#[derive(Clone, Debug)]
pub struct PromoteStackStatus {
    pub promoted_layers: usize,
    pub total_layers: usize,
    pub promoted: Option<PromotedLocalStack>,
}

/// Shared read-only OverlayBD lower-layer stack managed by `SharedRemotePool`.
pub struct SharedRoStack {
    pub stack_key: String,
    pub layers: Vec<String>,
    pub cache_keys: Vec<String>,
    pub virtual_size: u64,
    pub block_size: u64,
    pub file: Arc<LSMTReadOnlyFile>,
    pub cached_files: Vec<Arc<CachedFile>>,
    pub trace_recorder: Arc<StartupTraceRecorder>,
    #[allow(dead_code)]
    pub(crate) startup_prefetch: Mutex<Option<StartupPrefetchHandle>>,
    pub(crate) backings: Vec<StackLayerBacking>,
    pub(crate) stack_promoted: AtomicBool,
}

impl SharedRoStack {
    /// Read from the shared read-only stack while recording first-touch byte ranges whenever
    /// Startup Manifest tracing is active (single relaxed atomic check when idle).
    pub async fn read_at_into_traced(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        self.trace_recorder.record_read(offset, dst.len());
        self.file.read_at_into(offset, dst).await
    }
}

/// Snapshot of node-level shared cache statistics.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SharedPoolStats {
    pub cache_entries: usize,
    pub bytes_used: u64,
    pub capacity_bytes: u64,
    pub mmap_bytes: u64,
    pub block_size: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_refills: u64,
    pub active_stacks: usize,
    pub total_stack_refs: usize,
    pub stack_opens: u64,
    pub stack_reuses: u64,
    #[serde(default)]
    pub vm_ready_notifications: u64,
    #[serde(default)]
    pub local_promotions: u64,
    #[serde(default)]
    pub layer_promotions: u64,
}

/// Per-layer cache summary returned for observability and cache-aware cluster scheduling.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedKeyInfo {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub bytes_used: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub complete: bool,
    pub hits: u64,
    pub misses: u64,
    pub refills: u64,
}

#[derive(Clone, Debug)]
struct KnownKeyMeta {
    digest: Option<String>,
    source_size: u64,
    block_size: u64,
}

struct ActiveStackEntry {
    stack: Arc<SharedRoStack>,
    refcount: usize,
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

/// Acquire a shared kernel advisory lease (`flock(LOCK_SH)`) on an open read-only layer file.
///
/// On POSIX/macOS, `flock(2)` locks bind to the open file description (OFD): acquiring `LOCK_SH`
/// before passing the FD via `SCM_RIGHTS` keeps the lease held in the kernel for as long as the
/// receiving `nai-vmm` keeps its FD open, even after `nai-storaged` closes its own FD.
pub(crate) fn flock_shared(file: &std::fs::File) -> Result<()> {
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err).context("flock(LOCK_SH) on promoted layer file");
    }
}

/// Non-blocking exclusive lock probe used by sealed-layer eviction to verify zero active VMs hold
/// a `LOCK_SH` FD lease on a sealed layer before unlinking it.
fn try_flock_exclusive(file: &std::fs::File) -> Result<bool> {
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        return Err(err).context("flock(LOCK_EX | LOCK_NB) on sealed layer file");
    }
}

/// Atomically materialize an immutable copy-on-write clone of a 100%-filled cache `data` file into
/// `sealed_dir`.
///
/// On Apple Silicon APFS, `clonefile(2)` is O(1) (<50 µs), consumes zero extra physical blocks
/// while untouched, and completely isolates Phase 2 zero-IPC readers from `FileCacheBackend`'s
/// open-entry idle hole-punching (`evict_open_entry_blocks`).
fn materialize_sealed_clone(src_data: &Path, dst_sealed: &Path, expected_size: u64) -> Result<()> {
    if let Ok(md) = std::fs::metadata(dst_sealed) {
        if md.is_file() && md.len() == expected_size {
            return Ok(());
        }
    }
    if let Some(parent) = dst_sealed.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        dst_sealed
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("layer"),
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    let tmp_path = dst_sealed.with_file_name(tmp_name);

    let cloned = {
        #[cfg(target_os = "macos")]
        {
            let c_src = CString::new(src_data.as_os_str().as_bytes())
                .context("nul byte in source cache path")?;
            let c_tmp = CString::new(tmp_path.as_os_str().as_bytes())
                .context("nul byte in temp sealed path")?;
            let rc = unsafe { libc::clonefile(c_src.as_ptr(), c_tmp.as_ptr(), 0) };
            rc == 0
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    };

    if !cloned {
        if let Err(e) = std::fs::copy(src_data, &tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e).with_context(|| {
                format!(
                    "copy materialized cache `{}` -> `{}`",
                    src_data.display(),
                    tmp_path.display()
                )
            });
        }
    }

    let md = match std::fs::metadata(&tmp_path) {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
    };
    if md.len() != expected_size {
        let _ = std::fs::remove_file(&tmp_path);
        bail!(
            "materialized sealed clone `{}` size mismatch ({} != expected {})",
            tmp_path.display(),
            md.len(),
            expected_size
        );
    }

    if let Err(e) = std::fs::rename(&tmp_path, dst_sealed) {
        let _ = std::fs::remove_file(&tmp_path);
        // Another concurrent worker may have raced and materialized `dst_sealed` first.
        if let Ok(existing) = std::fs::metadata(dst_sealed) {
            if existing.is_file() && existing.len() == expected_size {
                return Ok(());
            }
        }
        return Err(e).with_context(|| {
            format!(
                "publish sealed clone `{}` -> `{}`",
                tmp_path.display(),
                dst_sealed.display()
            )
        });
    }
    Ok(())
}

/// Node-level singleton storage pool hosting one shared `FileCacheBackend` and a refcounted
/// table of merged read-only OverlayBD lower stacks.
pub struct SharedRemotePool {
    config: SharedRemotePoolConfig,
    cache_pool: Arc<FileCacheBackend>,
    /// Additional per-`block_size` `FileCacheBackend` pools for images whose OCI manifest requests
    /// a non-default `org.naios.storage.block-size` (isolated in `<cache_dir>-bs<block_size>` to
    /// guarantee chunk bitmap safety).
    sized_pools: tokio::sync::Mutex<HashMap<u64, (PathBuf, Arc<FileCacheBackend>)>>,
    sized_pools_snap: Mutex<HashMap<u64, (PathBuf, Arc<FileCacheBackend>)>>,
    premerged_policy: PremergedIndexCachePolicy,
    active_stacks: Mutex<HashMap<String, ActiveStackEntry>>,
    /// Per-stack-key async mutex ensuring concurrent opens of the same image stack are
    /// single-flight deduplicated (first caller opens/merges, concurrent callers reuse).
    open_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// All known cache keys opened during this daemon's lifetime (for `list_cached_keys`).
    known_keys: Mutex<BTreeMap<String, KnownKeyMeta>>,
    /// When true, the next opened stack automatically begins Startup Manifest tracing from byte 0.
    armed_trace_next_open: AtomicBool,
    stack_opens: AtomicU64,
    stack_reuses: AtomicU64,
    vm_ready_notifications: AtomicU64,
    local_promotions: AtomicU64,
    layer_promotions: AtomicU64,
}

impl SharedRemotePool {
    /// Initialize the node-level shared pool and its single `FileCacheBackend`.
    pub async fn new(config: SharedRemotePoolConfig) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&config.cache_dir).with_context(|| {
            format!(
                "create SharedRemotePool cache_dir `{}`",
                config.cache_dir.display()
            )
        })?;
        std::fs::create_dir_all(&config.premerged_index_dir).with_context(|| {
            format!(
                "create SharedRemotePool premerged_index_dir `{}`",
                config.premerged_index_dir.display()
            )
        })?;
        std::fs::create_dir_all(&config.sealed_dir).with_context(|| {
            format!(
                "create SharedRemotePool sealed_dir `{}`",
                config.sealed_dir.display()
            )
        })?;

        let cache_pool = FileCacheBackend::with_options(FileCacheBackendOptions {
            cache_dir: config.cache_dir.clone(),
            capacity_bytes: config.capacity_bytes,
            block_size: config.block_size,
            ..Default::default()
        })
        .await
        .with_context(|| {
            format!(
                "initialize shared FileCacheBackend at `{}`",
                config.cache_dir.display()
            )
        })?;

        let cache_gb = ((config.capacity_bytes / GIB).max(1)).min(u32::MAX as u64) as u32;
        let premerged_policy = PremergedIndexCachePolicy::hybrid(cache_gb);

        tracing::info!(
            cache_dir = %config.cache_dir.display(),
            capacity_bytes = config.capacity_bytes,
            block_size = config.block_size,
            "initialized node-level SharedRemotePool"
        );

        Ok(Arc::new(Self {
            config,
            cache_pool: Arc::new(cache_pool),
            sized_pools: tokio::sync::Mutex::new(HashMap::new()),
            sized_pools_snap: Mutex::new(HashMap::new()),
            premerged_policy,
            active_stacks: Mutex::new(HashMap::new()),
            open_locks: Mutex::new(HashMap::new()),
            known_keys: Mutex::new(BTreeMap::new()),
            armed_trace_next_open: AtomicBool::new(false),
            stack_opens: AtomicU64::new(0),
            stack_reuses: AtomicU64::new(0),
            vm_ready_notifications: AtomicU64::new(0),
            local_promotions: AtomicU64::new(0),
            layer_promotions: AtomicU64::new(0),
        }))
    }

    async fn pool_for_block_size(
        &self,
        block_size: u64,
    ) -> Result<(PathBuf, Arc<FileCacheBackend>)> {
        if block_size == self.config.block_size {
            return Ok((self.config.cache_dir.clone(), Arc::clone(&self.cache_pool)));
        }
        let mut guard = self.sized_pools.lock().await;
        if let Some((dir, pool)) = guard.get(&block_size) {
            return Ok((dir.clone(), Arc::clone(pool)));
        }
        let name = self
            .config
            .cache_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("storaged-cache");
        let dir = match self.config.cache_dir.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                parent.join(format!("{name}-bs{block_size}"))
            }
            _ => PathBuf::from(format!("{name}-bs{block_size}")),
        };
        std::fs::create_dir_all(&dir)?;
        let pool = Arc::new(
            FileCacheBackend::with_options(FileCacheBackendOptions {
                cache_dir: dir.clone(),
                capacity_bytes: self.config.capacity_bytes,
                block_size,
                ..Default::default()
            })
            .await
            .with_context(|| {
                format!(
                    "initialize block_size={block_size} FileCacheBackend at `{}`",
                    dir.display()
                )
            })?,
        );
        guard.insert(block_size, (dir.clone(), Arc::clone(&pool)));
        self.sized_pools_snap
            .lock()
            .insert(block_size, (dir.clone(), Arc::clone(&pool)));
        tracing::info!(
            block_size = block_size,
            cache_dir = %dir.display(),
            "initialized per-block-size FileCacheBackend pool for manifest storage hint"
        );
        Ok((dir, pool))
    }

    fn pool_for_block_size_sync(&self, block_size: u64) -> Option<Arc<FileCacheBackend>> {
        if block_size == self.config.block_size {
            return Some(Arc::clone(&self.cache_pool));
        }
        self.sized_pools_snap
            .lock()
            .get(&block_size)
            .map(|(_, p)| Arc::clone(p))
    }

    pub fn cache_dir(&self) -> &Path {
        &self.config.cache_dir
    }

    pub fn premerged_index_dir(&self) -> &Path {
        &self.config.premerged_index_dir
    }

    pub fn sealed_dir(&self) -> &Path {
        &self.config.sealed_dir
    }

    /// Look up a currently active (refcount >= 1) shared stack by its canonical `stack_key`.
    pub fn get_active_stack(&self, stack_key: &str) -> Option<Arc<SharedRoStack>> {
        self.active_stacks
            .lock()
            .get(stack_key)
            .map(|e| Arc::clone(&e.stack))
    }

    /// Release held background downloads (`bk_download`) for `device_key` once its VM has booted
    /// and reached `nai-agent` readiness.
    pub fn notify_vm_ready(&self, device_key: &str) {
        let key = device_key.trim();
        if key.is_empty() {
            return;
        }
        notify_sandbox_ready(key);
        self.vm_ready_notifications.fetch_add(1, Ordering::Relaxed);
        tracing::info!(device_key = %key, "released QoS background download gate for ready VM");
    }

    /// Compute canonical deterministic stack key for an ordered list of lower layer specs.
    pub fn canonical_stack_key(layers: &[String]) -> String {
        let mut h = Sha256::new();
        h.update(b"nai-ro-stack-v1\0");
        for layer in layers {
            let t = layer.trim();
            h.update((t.len() as u64).to_le_bytes());
            h.update(t.as_bytes());
            h.update(b"\0");
        }
        format!("sha256:{:x}", h.finalize())
    }

    /// Acquire a refcounted shared read-only stack for `layers` (ordered bottom -> top).
    ///
    /// Returns `(stack, reused)` where `reused == true` when an existing active stack was shared
    /// (including when a concurrent cold-boot open finished while this caller waited).
    pub async fn acquire_stack(&self, layers: &[String]) -> Result<(Arc<SharedRoStack>, bool)> {
        self.acquire_stack_with_device(layers, None).await
    }

    /// Acquire a refcounted shared read-only stack for `layers`, tagging any background download
    /// tasks with `device_key` so `QosDomain` holds them until `notify_vm_ready(device_key)`.
    pub async fn acquire_stack_with_device(
        &self,
        layers: &[String],
        device_key: Option<&str>,
    ) -> Result<(Arc<SharedRoStack>, bool)> {
        self.acquire_stack_with_options(layers, device_key, None, None)
            .await
    }

    /// Acquire a refcounted shared read-only stack with optional explicit `block_size_override`
    /// and/or `startup_manifest_override` (file path or HTTP(S) URL). When omitted, OCI manifest
    /// `org.naios.storage.*` annotations are honored automatically.
    pub async fn acquire_stack_with_options(
        &self,
        layers: &[String],
        device_key: Option<&str>,
        block_size_override: Option<u64>,
        startup_manifest_override: Option<&str>,
    ) -> Result<(Arc<SharedRoStack>, bool)> {
        ensure!(
            !layers.is_empty(),
            "acquire_stack requires at least one layer"
        );
        let normalized: Vec<String> = layers.iter().map(|s| s.trim().to_string()).collect();
        let base_key = Self::canonical_stack_key(&normalized);
        let stack_key = match block_size_override {
            Some(bs) => format!("{base_key}-bs{bs}"),
            None => base_key,
        };

        // Fast path: already open in active_stacks.
        {
            let mut map = self.active_stacks.lock();
            if let Some(entry) = map.get_mut(&stack_key) {
                entry.refcount += 1;
                self.stack_reuses.fetch_add(1, Ordering::Relaxed);
                return Ok((Arc::clone(&entry.stack), true));
            }
        }

        // Single-flight lock per stack_key so 30 concurrent VM cold boots open once.
        let open_lock = {
            let mut locks = self.open_locks.lock();
            Arc::clone(
                locks
                    .entry(stack_key.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _guard = open_lock.lock().await;

        // Re-check after acquiring single-flight lock.
        {
            let mut map = self.active_stacks.lock();
            if let Some(entry) = map.get_mut(&stack_key) {
                entry.refcount += 1;
                self.stack_reuses.fetch_add(1, Ordering::Relaxed);
                return Ok((Arc::clone(&entry.stack), true));
            }
        }

        let (stack, key_metas) = self
            .open_stack_fresh(
                &stack_key,
                &normalized,
                device_key,
                block_size_override,
                startup_manifest_override,
            )
            .await?;
        let stack = Arc::new(stack);
        {
            let mut keys = self.known_keys.lock();
            for (k, meta) in key_metas {
                keys.insert(k, meta);
            }
        }
        {
            let mut map = self.active_stacks.lock();
            map.insert(
                stack_key.clone(),
                ActiveStackEntry {
                    stack: Arc::clone(&stack),
                    refcount: 1,
                },
            );
        }
        self.stack_opens.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            stack_key = %stack.stack_key,
            layers = stack.layers.len(),
            virtual_size = stack.virtual_size,
            block_size = stack.block_size,
            "opened new shared read-only OverlayBD stack"
        );
        Ok((stack, false))
    }

    /// Start first-touch Startup Manifest tracing.
    /// - If `stack_key` is `Some(k)`, starts tracing on that active stack immediately.
    /// - If `stack_key` is `None`, starts tracing on all currently active stacks AND arms tracing
    ///   for the next newly opened stack so byte-0 cold-boot reads are captured automatically!
    pub fn start_trace(&self, stack_key: Option<&str>) -> Result<Vec<String>> {
        let map = self.active_stacks.lock();
        let mut started = Vec::new();
        if let Some(k) = stack_key {
            let entry = map
                .get(k)
                .with_context(|| format!("unknown active stack_key `{k}`"))?;
            entry
                .stack
                .trace_recorder
                .start(Some(entry.stack.block_size), entry.stack.cache_keys.clone());
            started.push(k.to_string());
        } else {
            self.armed_trace_next_open.store(true, Ordering::Release);
            for (k, entry) in map.iter() {
                entry
                    .stack
                    .trace_recorder
                    .start(Some(entry.stack.block_size), entry.stack.cache_keys.clone());
                started.push(k.clone());
            }
        }
        Ok(started)
    }

    /// Stop first-touch Startup Manifest tracing and write the resulting `StartupManifestV1` JSON
    /// to `output_path`. When `stack_key` is `None`, picks the first active stack currently tracing
    /// (preferring the largest virtual_size, i.e. rootfs over small data disks).
    pub fn stop_trace(
        &self,
        stack_key: Option<&str>,
        output_path: &Path,
    ) -> Result<TraceStopReport> {
        self.armed_trace_next_open.store(false, Ordering::Release);
        let stack = {
            let map = self.active_stacks.lock();
            if let Some(k) = stack_key {
                map.get(k)
                    .map(|e| Arc::clone(&e.stack))
                    .with_context(|| format!("unknown active stack_key `{k}`"))?
            } else {
                map.values()
                    .filter(|e| e.stack.trace_recorder.is_active())
                    .max_by_key(|e| e.stack.virtual_size)
                    .map(|e| Arc::clone(&e.stack))
                    .ok_or_else(|| anyhow::anyhow!("no active stack is currently tracing"))?
            }
        };
        let manifest = stack.trace_recorder.stop();
        let ranges_count = manifest.ranges.len();
        let covered_bytes = manifest.total_covered_bytes();
        let (digest, manifest_bytes) = manifest.write_to_file(output_path)?;
        Ok(TraceStopReport {
            stack_key: stack.stack_key.clone(),
            output_path: output_path.to_path_buf(),
            digest,
            manifest_bytes,
            ranges_count,
            covered_bytes,
            block_size: stack.block_size,
        })
    }

    /// Release one reference to `stack_key`. Drops the `LSMTReadOnlyFile` when refcount reaches 0
    /// while leaving cached blocks warm inside `FileCacheBackend` for subsequent VMs.
    pub fn release_stack(&self, stack_key: &str) -> usize {
        let mut map = self.active_stacks.lock();
        let remaining = if let Some(entry) = map.get_mut(stack_key) {
            entry.refcount = entry.refcount.saturating_sub(1);
            if entry.refcount == 0 {
                map.remove(stack_key);
                0
            } else {
                entry.refcount
            }
        } else {
            0
        };
        drop(map);
        if remaining == 0 {
            // Best-effort cleanup of idle open lock entry.
            let mut locks = self.open_locks.lock();
            if let Some(l) = locks.get(stack_key) {
                if Arc::strong_count(l) == 1 {
                    locks.remove(stack_key);
                }
            }
        }
        remaining
    }

    /// Return current node-level cache & stack pool statistics (aggregated across default + per-block-size pools).
    pub fn stats(&self) -> SharedPoolStats {
        let cs = self.cache_pool.stats();
        let mut cache_entries = cs.entries;
        let mut bytes_used = cs.bytes_used;
        let mut mmap_bytes = cs.mmap_bytes;
        let mut cache_hits = cs.hits;
        let mut cache_misses = cs.misses;
        let mut cache_refills = cs.refills;
        for (_, pool) in self.sized_pools_snap.lock().values() {
            let s = pool.stats();
            cache_entries += s.entries;
            bytes_used = bytes_used.saturating_add(s.bytes_used);
            mmap_bytes = mmap_bytes.saturating_add(s.mmap_bytes);
            cache_hits = cache_hits.saturating_add(s.hits);
            cache_misses = cache_misses.saturating_add(s.misses);
            cache_refills = cache_refills.saturating_add(s.refills);
        }
        let (active_stacks, total_stack_refs) = {
            let map = self.active_stacks.lock();
            let refs: usize = map.values().map(|e| e.refcount).sum();
            (map.len(), refs)
        };
        SharedPoolStats {
            cache_entries,
            bytes_used,
            capacity_bytes: self.cache_pool.capacity_bytes(),
            mmap_bytes,
            block_size: self.config.block_size,
            cache_hits,
            cache_misses,
            cache_refills,
            active_stacks,
            total_stack_refs,
            stack_opens: self.stack_opens.load(Ordering::Relaxed),
            stack_reuses: self.stack_reuses.load(Ordering::Relaxed),
            vm_ready_notifications: self.vm_ready_notifications.load(Ordering::Relaxed),
            local_promotions: self.local_promotions.load(Ordering::Relaxed),
            layer_promotions: self.layer_promotions.load(Ordering::Relaxed),
        }
    }

    /// Return per-key cache statistics for all known layer keys currently tracked in the pool.
    /// Includes exact `total_bytes` and `complete` status for cache-aware cluster scheduling.
    pub fn list_cached_keys(&self) -> Vec<CachedKeyInfo> {
        let entries: Vec<(String, KnownKeyMeta)> = self
            .known_keys
            .lock()
            .iter()
            .map(|(k, m)| (k.clone(), m.clone()))
            .collect();
        let mut out = Vec::new();
        for (key, meta) in entries {
            let Some(pool) = self.pool_for_block_size_sync(meta.block_size) else {
                continue;
            };
            if let Some(st) = pool.file_stats_by_src_name(&key) {
                let total_bytes = meta.source_size;
                let complete = total_bytes > 0 && st.bytes_used >= total_bytes;
                out.push(CachedKeyInfo {
                    key: st.key,
                    digest: meta.digest,
                    bytes_used: st.bytes_used,
                    total_bytes,
                    complete,
                    hits: st.hits,
                    misses: st.misses,
                    refills: st.refills,
                });
            }
        }
        out
    }

    /// Inspect all layers in `stack` (bottom -> top) without short-circuiting.
    ///
    /// For EVERY remote layer whose `FileCacheBackend` bitmap is 100% filled (`bytes_used == source_size`
    /// and backing `<cache_dir>/<sha256(store_key)>/data` matches `source_size`):
    /// 1. Atomically materializes an immutable APFS copy-on-write clone (`clonefile(2)`) inside
    ///    `<sealed_dir>/<sha256(store_key)>.layer`, decoupling Phase 2 readers from
    ///    `FileCacheBackend`'s open-entry idle hole-punching (`evict_open_entry_blocks`).
    /// 2. Immediately hot-swaps that layer's daemon-side `SwitchFile` (`set_switch_file`) onto the
    ///    immutable sealed clone even while sibling layers are still streaming.
    ///
    /// Once ALL layers in `stack` are locally backed (`promoted_layers == total_layers`), returns
    /// `promoted: Some(PromotedLocalStack)` so `nai-vmm` clients can receive read-only `flock(LOCK_SH)`
    /// FDs over `SCM_RIGHTS` and switch to zero-IPC local reads.
    pub async fn try_promote_stack_layers(
        &self,
        stack: &SharedRoStack,
    ) -> Result<PromoteStackStatus> {
        let total_layers = stack.backings.len();
        let mut promoted_layers = 0usize;
        let mut layer_paths = Vec::with_capacity(total_layers);
        let mut all_ready = total_layers > 0;

        for backing in &stack.backings {
            match backing {
                StackLayerBacking::Local(path) => {
                    if path.is_file() {
                        promoted_layers += 1;
                        layer_paths.push(path.clone());
                    } else {
                        all_ready = false;
                    }
                }
                StackLayerBacking::Remote {
                    switch_file,
                    cache_key,
                    source_size,
                    pool_block_size,
                    pool_cache_dir,
                    promoted,
                    sealed_path,
                } => {
                    // Already promoted earlier onto an immutable sealed clone?
                    if promoted.load(Ordering::Acquire) {
                        if let Some(p) = sealed_path.lock().clone() {
                            if p.is_file() {
                                promoted_layers += 1;
                                layer_paths.push(p);
                                continue;
                            }
                        }
                    }

                    if *source_size == 0 {
                        all_ready = false;
                        continue;
                    }
                    let Some(pool) = self.pool_for_block_size_sync(*pool_block_size) else {
                        all_ready = false;
                        continue;
                    };
                    let Some(st) = pool.file_stats_by_src_name(cache_key) else {
                        all_ready = false;
                        continue;
                    };
                    if st.bytes_used < *source_size {
                        all_ready = false;
                        continue;
                    }

                    let store_hash = sha256_hex(&st.key);
                    let data_path = pool_cache_dir.join(&store_hash).join("data");
                    let Ok(md) = std::fs::metadata(&data_path) else {
                        all_ready = false;
                        continue;
                    };
                    if !md.is_file() || md.len() != *source_size {
                        all_ready = false;
                        continue;
                    }

                    let dst_sealed = self.config.sealed_dir.join(format!("{store_hash}.layer"));
                    materialize_sealed_clone(&data_path, &dst_sealed, *source_size)?;

                    if !promoted.swap(true, Ordering::AcqRel) {
                        if let Err(err) = switch_file.set_switch_file(&dst_sealed).await {
                            promoted.store(false, Ordering::Release);
                            return Err(err).with_context(|| {
                                format!(
                                    "hot-swap SwitchFile for cache_key `{cache_key}` onto `{}`",
                                    dst_sealed.display()
                                )
                            });
                        }
                        *sealed_path.lock() = Some(dst_sealed.clone());
                        self.layer_promotions.fetch_add(1, Ordering::Relaxed);
                        tracing::info!(
                            cache_key = %cache_key,
                            sealed_path = %dst_sealed.display(),
                            size_bytes = *source_size,
                            "promoted remote layer SwitchFile onto APFS-cloned sealed file"
                        );
                    } else {
                        *sealed_path.lock() = Some(dst_sealed.clone());
                    }

                    promoted_layers += 1;
                    layer_paths.push(dst_sealed);
                }
            }
        }

        let promoted = if all_ready && layer_paths.len() == total_layers {
            if !stack.stack_promoted.swap(true, Ordering::AcqRel) {
                self.local_promotions.fetch_add(1, Ordering::Relaxed);
            }
            Some(PromotedLocalStack {
                layer_paths,
                premerged_index_dir: self.config.premerged_index_dir.clone(),
            })
        } else {
            None
        };

        Ok(PromoteStackStatus {
            promoted_layers,
            total_layers,
            promoted,
        })
    }

    /// Convenience wrapper around [`Self::try_promote_stack_layers`] returning `Some(PromotedLocalStack)`
    /// once all layers in `stack` are locally materialized.
    pub async fn try_promote_stack_local(
        &self,
        stack: &SharedRoStack,
    ) -> Result<Option<PromotedLocalStack>> {
        Ok(self.try_promote_stack_layers(stack).await?.promoted)
    }

    /// Open read-only `flock(LOCK_SH)`-leased `std::fs::File` handles for every layer of `stack`
    /// once all layers are locally materialized, ready to be transferred to `nai-vmm` via `SCM_RIGHTS`.
    ///
    /// Because BSD/macOS `flock(2)` leases attach to the open file description, the `LOCK_SH` lease
    /// remains enforced by the kernel for as long as the receiving `nai-vmm` keeps its FD open —
    /// even after `nai-storaged` closes its copy and even under concurrent `evict_bytes` calls.
    pub async fn open_promoted_layer_fds(
        &self,
        stack: &SharedRoStack,
    ) -> Result<(usize, usize, Option<(Vec<std::fs::File>, PathBuf)>)> {
        let status = self.try_promote_stack_layers(stack).await?;
        let Some(promoted) = status.promoted else {
            return Ok((status.promoted_layers, status.total_layers, None));
        };

        let mut files = Vec::with_capacity(promoted.layer_paths.len());
        for path in &promoted.layer_paths {
            let file = OpenOptions::new()
                .read(true)
                .open(path)
                .with_context(|| format!("open promoted sealed layer `{}`", path.display()))?;
            flock_shared(&file)?;
            files.push(file);
        }
        Ok((
            status.promoted_layers,
            status.total_layers,
            Some((files, promoted.premerged_index_dir)),
        ))
    }

    /// Request eviction of up to `target_bytes` from the shared cache pool and unleased sealed clones.
    ///
    /// Active stack entries (`open_count > 0`) are protected inside `FileCacheBackend::evict_by_size`.
    /// Any `<sealed_dir>/*.layer` file currently referenced by an active stack OR holding a kernel
    /// `flock(LOCK_SH)` lease from a Phase 2 `nai-vmm` client is skipped safely.
    pub async fn evict_bytes(&self, target_bytes: u64) -> Result<u64> {
        let mut evicted = self.cache_pool.evict_by_size(target_bytes).await?;
        if evicted >= target_bytes {
            return Ok(evicted);
        }

        // Collect all sealed paths currently referenced by active stacks so we never touch them.
        let active_sealed: HashSet<PathBuf> = {
            let map = self.active_stacks.lock();
            let mut set = HashSet::new();
            for entry in map.values() {
                for b in &entry.stack.backings {
                    if let StackLayerBacking::Remote { sealed_path, .. } = b {
                        if let Some(p) = sealed_path.lock().clone() {
                            set.insert(p);
                        }
                    }
                }
            }
            set
        };

        // Reclaim idle, unleased `<sealed_dir>/*.layer` clones oldest-mtime-first.
        let Ok(rd) = std::fs::read_dir(&self.config.sealed_dir) else {
            return Ok(evicted);
        };
        let mut candidates: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("layer") {
                continue;
            }
            if active_sealed.contains(&path) {
                continue;
            }
            if let Ok(md) = entry.metadata() {
                if md.is_file() {
                    let mtime = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    candidates.push((path, md.len(), mtime));
                }
            }
        }
        candidates.sort_by_key(|(_, _, mtime)| *mtime);

        for (path, len, _) in candidates {
            if evicted >= target_bytes {
                break;
            }
            let Ok(f) = OpenOptions::new().read(true).open(&path) else {
                continue;
            };
            // Only unlink if ZERO running VMs hold a kernel `flock(LOCK_SH)` lease on this inode.
            match try_flock_exclusive(&f) {
                Ok(true) => {
                    if std::fs::remove_file(&path).is_ok() {
                        evicted = evicted.saturating_add(len);
                    }
                }
                Ok(false) => {
                    tracing::debug!(
                        path = %path.display(),
                        "skipping eviction of flock-leased sealed layer"
                    );
                }
                Err(_) => {}
            }
        }

        Ok(evicted)
    }

    async fn open_stack_fresh(
        &self,
        stack_key: &str,
        layers: &[String],
        device_key: Option<&str>,
        block_size_override: Option<u64>,
        startup_manifest_override: Option<&str>,
    ) -> Result<(SharedRoStack, Vec<(String, KnownKeyMeta)>)> {
        // Resolve per-image OCI storage hints (`org.naios.storage.block-size`, `prefetch`,
        // `startup-manifest.digest`) from the first OCI layer spec (if any) before selecting the
        // block-size-isolated `FileCacheBackend` pool.
        let mut manifest_hint_block_size: Option<u64> = block_size_override;
        let mut preresolved_manifests: HashMap<String, ResolvedOciManifest> = HashMap::new();
        if manifest_hint_block_size.is_none() {
            if let Some(first_oci) = layers
                .iter()
                .find(|s| is_oci_uri(s) && !is_direct_oci_blob_uri(s))
            {
                if let Ok(resolved) = resolve_oci_manifest(first_oci).await {
                    manifest_hint_block_size = resolved.hints.block_size;
                    preresolved_manifests.insert(first_oci.clone(), resolved);
                }
            }
        }
        let effective_block_size =
            resolve_effective_block_size(manifest_hint_block_size, self.config.block_size);
        let (pool_cache_dir, pool) = self.pool_for_block_size(effective_block_size).await?;

        let mut layer_vfs: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(layers.len());
        let mut cached_files: Vec<Arc<CachedFile>> = Vec::new();
        let mut cache_keys: Vec<String> = Vec::new();
        let mut backings: Vec<StackLayerBacking> = Vec::with_capacity(layers.len());
        let mut key_metas: Vec<(String, KnownKeyMeta)> = Vec::new();
        let mut discovered_startup_manifest: Option<(String, Option<String>, Option<String>)> =
            startup_manifest_override.map(|u| (u.to_string(), None, None));

        for spec in layers {
            let opened: Option<Vec<OpenedRemoteLayer>> = if is_oci_uri(spec) {
                let oci_cfg = LazyOciConfig::new(spec.clone(), pool_cache_dir.clone());
                let (oci_layers, oci_hints, oci_auth) =
                    if let Some(resolved) = preresolved_manifests.remove(spec) {
                        open_lazy_oci_layers_from_resolved(
                            resolved,
                            oci_cfg,
                            Some(pool.as_ref()),
                            device_key,
                        )
                        .await?
                    } else {
                        open_lazy_oci_layers_with_pool_and_hints(
                            oci_cfg,
                            Some(pool.as_ref()),
                            device_key,
                        )
                        .await?
                    };
                if discovered_startup_manifest.is_none()
                    && oci_hints.prefetch.as_deref() != Some("on-demand")
                {
                    if let Some(url) = oci_hints.startup_manifest_url {
                        discovered_startup_manifest =
                            Some((url, oci_hints.startup_manifest_digest, oci_auth));
                    }
                }
                Some(oci_layers)
            } else if is_s3_uri(spec) {
                let one = [spec.clone()];
                Some(
                    open_lazy_s3_layers_with_pool(
                        &one,
                        &self.config.s3,
                        Some(pool.as_ref()),
                        device_key,
                    )
                    .await?,
                )
            } else if is_http_uri(spec) {
                let one = [spec.clone()];
                Some(
                    open_lazy_http_layers_with_pool(
                        &one,
                        &self.config.http,
                        Some(pool.as_ref()),
                        device_key,
                    )
                    .await?,
                )
            } else {
                None
            };

            if let Some(opened) = opened {
                for layer in opened {
                    layer_vfs.push(layer.vf);
                    cached_files.push(layer.cached_file);
                    cache_keys.push(layer.cache_key.clone());
                    key_metas.push((
                        layer.cache_key.clone(),
                        KnownKeyMeta {
                            digest: layer.digest,
                            source_size: layer.source_size,
                            block_size: effective_block_size,
                        },
                    ));
                    backings.push(StackLayerBacking::Remote {
                        switch_file: layer.switch_file,
                        cache_key: layer.cache_key,
                        source_size: layer.source_size,
                        pool_block_size: effective_block_size,
                        pool_cache_dir: pool_cache_dir.clone(),
                        promoted: AtomicBool::new(false),
                        sealed_path: Mutex::new(None),
                    });
                }
            } else {
                // Local immutable `.obd` / `.zstd.obd` layer file.
                let path = PathBuf::from(spec);
                ensure!(
                    path.exists(),
                    "local OverlayBD layer does not exist: `{}`",
                    path.display()
                );
                let lf: Arc<dyn VirtualFile> = Arc::new(
                    LocalFile::open_ro(&path)
                        .with_context(|| format!("open local layer `{}`", path.display()))?,
                );
                let vf: Arc<dyn VirtualFile> = if is_zfile(Arc::clone(&lf)).await? == 1 {
                    zfile_open_ro_vfile(lf, false).await?
                } else {
                    lf
                };
                layer_vfs.push(vf);
                backings.push(StackLayerBacking::Local(path));
            }
        }

        if layer_vfs.is_empty() {
            bail!("resolved zero OverlayBD layers for stack `{stack_key}`");
        }

        let ro_file = open_files_ro_with_premerged_cache(
            &layer_vfs,
            &self.config.premerged_index_dir,
            self.premerged_policy,
        )
        .await
        .with_context(|| format!("open shared read-only LSMT stack `{stack_key}`"))?;

        let virtual_size = ro_file.size().await?;
        let ro_arc = Arc::new(ro_file);
        let trace_recorder = Arc::new(StartupTraceRecorder::new(virtual_size));
        if self.armed_trace_next_open.load(Ordering::Acquire) {
            trace_recorder.start(Some(effective_block_size), cache_keys.clone());
            tracing::info!(
                stack_key = %stack_key,
                virtual_size = virtual_size,
                "armed Startup Manifest first-touch trace from byte 0"
            );
        }

        // Launch asynchronous 8-worker Startup Manifest prefetch if configured and enabled at runtime.
        let startup_prefetch = Mutex::new(None);
        if crate::startup_manifest_consume_enabled() {
            if let Some((manifest_loc, expected_digest, auth_hdr)) = discovered_startup_manifest {
                let ro_for_pref = Arc::clone(&ro_arc);
                match fetch_startup_manifest(
                    &manifest_loc,
                    expected_digest.as_deref(),
                    auth_hdr.as_deref(),
                )
                .await
                {
                    Ok(sm) => {
                        tracing::info!(
                            stack_key = %stack_key,
                            ranges = sm.ranges.len(),
                            covered_bytes = sm.total_covered_bytes(),
                            "starting 8-worker Startup Manifest prefetch"
                        );
                        *startup_prefetch.lock() =
                            Some(spawn_startup_manifest_prefetch(ro_for_pref, sm));
                    }
                    Err(err) => {
                        tracing::warn!(
                            stack_key = %stack_key,
                            manifest = %manifest_loc,
                            error = %err,
                            "failed to fetch Startup Manifest; falling back to on-demand lazy reads"
                        );
                    }
                }
            }
        } else if discovered_startup_manifest.is_some() {
            tracing::info!(
                stack_key = %stack_key,
                "skipping Startup Manifest prefetch (NAI_STARTUP_MANIFEST disabled)"
            );
        }

        Ok((
            SharedRoStack {
                stack_key: stack_key.to_string(),
                layers: layers.to_vec(),
                cache_keys,
                virtual_size,
                block_size: effective_block_size,
                file: ro_arc,
                cached_files,
                trace_recorder,
                startup_prefetch,
                backings,
                stack_promoted: AtomicBool::new(false),
            },
            key_metas,
        ))
    }
}
