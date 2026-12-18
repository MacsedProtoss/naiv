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

use crate::lazy_oci::{is_oci_uri, open_lazy_oci_layers_with_pool, LazyOciConfig};
use crate::lazy_remote::{
    is_http_uri, is_s3_uri, lazy_cache_block_size, open_lazy_http_layers_with_pool,
    open_lazy_s3_layers_with_pool, LazyHttpConfig, LazyS3Config,
};
use ::overlaybd::{
    backend::{
        cache::{CachedFile, FileCacheBackend, FileCacheBackendOptions},
        local::LocalFile,
    },
    index_file::{
        open_files_ro_with_premerged_cache, LSMTReadOnlyFile, PremergedIndexCachePolicy,
    },
    virtual_file::VirtualFile,
    zfile::{is_zfile, zfile_open_ro_vfile},
};
use anyhow::{bail, ensure, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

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
        let premerged_index_dir = cache_dir.join("premerged-index");
        Self {
            s3: LazyS3Config::from_env(&cache_dir),
            http: LazyHttpConfig::from_env(&cache_dir),
            cache_dir,
            capacity_bytes: capacity_gb.saturating_mul(GIB),
            block_size,
            premerged_index_dir,
        }
    }
}

/// Shared read-only OverlayBD lower-layer stack managed by `SharedRemotePool`.
pub struct SharedRoStack {
    pub stack_key: String,
    pub layers: Vec<String>,
    pub cache_keys: Vec<String>,
    pub virtual_size: u64,
    pub file: Arc<LSMTReadOnlyFile>,
    pub cached_files: Vec<Arc<CachedFile>>,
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
}

/// Per-layer cache summary returned for observability and cache-aware cluster scheduling.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedKeyInfo {
    pub key: String,
    pub bytes_used: u64,
    pub hits: u64,
    pub misses: u64,
    pub refills: u64,
}

struct ActiveStackEntry {
    stack: Arc<SharedRoStack>,
    refcount: usize,
}

/// Node-level singleton storage pool hosting one shared `FileCacheBackend` and a refcounted
/// table of merged read-only OverlayBD lower stacks.
pub struct SharedRemotePool {
    config: SharedRemotePoolConfig,
    cache_pool: FileCacheBackend,
    premerged_policy: PremergedIndexCachePolicy,
    active_stacks: Mutex<HashMap<String, ActiveStackEntry>>,
    /// Per-stack-key async mutex ensuring concurrent opens of the same image stack are
    /// single-flight deduplicated (first caller opens/merges, concurrent callers reuse).
    open_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// All known cache keys opened during this daemon's lifetime (for `list_cached_keys`).
    known_keys: Mutex<BTreeSet<String>>,
    stack_opens: AtomicU64,
    stack_reuses: AtomicU64,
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
            cache_pool,
            premerged_policy,
            active_stacks: Mutex::new(HashMap::new()),
            open_locks: Mutex::new(HashMap::new()),
            known_keys: Mutex::new(BTreeSet::new()),
            stack_opens: AtomicU64::new(0),
            stack_reuses: AtomicU64::new(0),
        }))
    }

    pub fn cache_dir(&self) -> &Path {
        &self.config.cache_dir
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
        ensure!(!layers.is_empty(), "acquire_stack requires at least one layer");
        let normalized: Vec<String> = layers.iter().map(|s| s.trim().to_string()).collect();
        let stack_key = Self::canonical_stack_key(&normalized);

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

        let stack = Arc::new(self.open_stack_fresh(&stack_key, &normalized).await?);
        {
            let mut keys = self.known_keys.lock();
            for k in &stack.cache_keys {
                keys.insert(k.clone());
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
            "opened new shared read-only OverlayBD stack"
        );
        Ok((stack, false))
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

    /// Return current node-level cache & stack pool statistics.
    pub fn stats(&self) -> SharedPoolStats {
        let cs = self.cache_pool.stats();
        let (active_stacks, total_stack_refs) = {
            let map = self.active_stacks.lock();
            let refs: usize = map.values().map(|e| e.refcount).sum();
            (map.len(), refs)
        };
        SharedPoolStats {
            cache_entries: cs.entries,
            bytes_used: cs.bytes_used,
            capacity_bytes: self.cache_pool.capacity_bytes(),
            mmap_bytes: cs.mmap_bytes,
            block_size: self.config.block_size,
            cache_hits: cs.hits,
            cache_misses: cs.misses,
            cache_refills: cs.refills,
            active_stacks,
            total_stack_refs,
            stack_opens: self.stack_opens.load(Ordering::Relaxed),
            stack_reuses: self.stack_reuses.load(Ordering::Relaxed),
        }
    }

    /// Return per-key cache statistics for all known layer keys currently tracked in the pool.
    pub fn list_cached_keys(&self) -> Vec<CachedKeyInfo> {
        let keys: Vec<String> = self.known_keys.lock().iter().cloned().collect();
        let mut out = Vec::new();
        for key in keys {
            if let Some(st) = self.cache_pool.file_stats_by_src_name(&key) {
                out.push(CachedKeyInfo {
                    key: st.key,
                    bytes_used: st.bytes_used,
                    hits: st.hits,
                    misses: st.misses,
                    refills: st.refills,
                });
            }
        }
        out
    }

    /// Request eviction of up to `target_bytes` from the shared cache pool.
    pub async fn evict_bytes(&self, target_bytes: u64) -> Result<u64> {
        self.cache_pool.evict_by_size(target_bytes).await
    }

    async fn open_stack_fresh(
        &self,
        stack_key: &str,
        layers: &[String],
    ) -> Result<SharedRoStack> {
        let mut layer_vfs: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(layers.len());
        let mut cached_files: Vec<Arc<CachedFile>> = Vec::new();
        let mut cache_keys: Vec<String> = Vec::new();

        for spec in layers {
            if is_oci_uri(spec) {
                let oci_cfg = LazyOciConfig::new(spec.clone(), self.config.cache_dir.clone());
                let (mut vfs, mut cfs, mut keys) =
                    open_lazy_oci_layers_with_pool(oci_cfg, Some(&self.cache_pool)).await?;
                layer_vfs.append(&mut vfs);
                cached_files.append(&mut cfs);
                cache_keys.append(&mut keys);
            } else if is_s3_uri(spec) {
                let one = [spec.clone()];
                let (mut vfs, mut cfs, mut keys) = open_lazy_s3_layers_with_pool(
                    &one,
                    &self.config.s3,
                    Some(&self.cache_pool),
                )
                .await?;
                layer_vfs.append(&mut vfs);
                cached_files.append(&mut cfs);
                cache_keys.append(&mut keys);
            } else if is_http_uri(spec) {
                let one = [spec.clone()];
                let (mut vfs, mut cfs, mut keys) = open_lazy_http_layers_with_pool(
                    &one,
                    &self.config.http,
                    Some(&self.cache_pool),
                )
                .await?;
                layer_vfs.append(&mut vfs);
                cached_files.append(&mut cfs);
                cache_keys.append(&mut keys);
            } else {
                // Local immutable `.obd` / `.zstd.obd` layer file.
                let path = PathBuf::from(spec);
                ensure!(
                    path.exists(),
                    "local OverlayBD layer does not exist: `{}`",
                    path.display()
                );
                let lf: Arc<dyn VirtualFile> =
                    Arc::new(LocalFile::open_ro(&path).with_context(|| {
                        format!("open local layer `{}`", path.display())
                    })?);
                let vf: Arc<dyn VirtualFile> = if is_zfile(Arc::clone(&lf)).await? == 1 {
                    zfile_open_ro_vfile(lf, false).await?
                } else {
                    lf
                };
                layer_vfs.push(vf);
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
        Ok(SharedRoStack {
            stack_key: stack_key.to_string(),
            layers: layers.to_vec(),
            cache_keys,
            virtual_size,
            file: Arc::new(ro_file),
            cached_files,
        })
    }
}
