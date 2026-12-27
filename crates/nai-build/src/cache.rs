//! Content-addressed `BlobStore`, deterministic mtime-free `CacheKey`, `flock`-protected
//! `BuildCache` (`index.json`), and crash-safe `BuildLease` locks for concurrent GC coordination.

use crate::dockerignore::{ContextEntry, ContextEntryKind};
use crate::plan::BuildStep;
use anyhow::{anyhow, bail, Context, Result};
use nai_protocol::{BuilderPruneReport, BuilderPruneRequest, RootfsFsKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_VERSION_PREFIX: &str = "nai-build-cache-v1";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Content-addressed read-only blob store rooted at `<data_dir>/blobs/sha256/<hex>`.
#[derive(Clone, Debug)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("blobs").join("sha256"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the on-disk path for a digest `"sha256:<hex>"` or raw 64-char hex string.
    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid sha256 digest '{digest}'");
        }
        Ok(self.root.join(hex.to_ascii_lowercase()))
    }

    pub fn exists(&self, digest: &str) -> bool {
        self.blob_path(digest).map(|p| p.is_file()).unwrap_or(false)
    }

    /// Atomically move (or copy+remove across devices) `src_path` into `<blobs>/sha256/<hex>`.
    /// Returns `(canonical_digest, size_bytes, final_path)`.
    pub fn ingest_file(
        &self,
        src_path: &Path,
        known_digest: Option<&str>,
    ) -> Result<(String, u64, PathBuf)> {
        std::fs::create_dir_all(&self.root)?;
        let (digest, size_bytes) = match known_digest {
            Some(d) => {
                let sz = std::fs::metadata(src_path)
                    .with_context(|| format!("stat '{}'", src_path.display()))?
                    .len();
                (normalize_digest(d)?, sz)
            }
            None => sha256_file(src_path)?,
        };
        let dst = self.blob_path(&digest)?;
        if dst.is_file() {
            // Content-addressed dedup: already stored immutably!
            let _ = std::fs::remove_file(src_path);
            let existing_sz = std::fs::metadata(&dst)
                .map(|m| m.len())
                .unwrap_or(size_bytes);
            return Ok((digest, existing_sz, dst));
        }

        // Write into a unique staging temp file in the same directory so final rename is atomic.
        let tmp = self
            .root
            .join(format!(".ingest-{}.tmp", uuid::Uuid::new_v4()));
        match std::fs::rename(src_path, &tmp) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                std::fs::copy(src_path, &tmp).with_context(|| {
                    format!("copy blob '{}' -> '{}'", src_path.display(), tmp.display())
                })?;
                let _ = std::fs::remove_file(src_path);
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("stage blob '{}' -> '{}'", src_path.display(), tmp.display())
                });
            }
        }
        // Make blob read-only (0444) to enforce immutability across concurrent builds & VMs.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        if let Ok(f) = File::open(&tmp) {
            let _ = f.sync_all();
        }
        // Atomic rename: on POSIX, if another writer raced to create the exact same content,
        // rename atomically replaces with identical bytes.
        std::fs::rename(&tmp, &dst)
            .with_context(|| format!("commit blob '{}' -> '{}'", tmp.display(), dst.display()))?;
        sync_dir_best_effort(&self.root);
        Ok((digest, size_bytes, dst))
    }

    /// Store raw bytes into the content-addressed blob store.
    pub fn ingest_bytes(&self, data: &[u8]) -> Result<(String, u64, PathBuf)> {
        std::fs::create_dir_all(&self.root)?;
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(data)));
        let dst = self.blob_path(&digest)?;
        if dst.is_file() {
            return Ok((digest, data.len() as u64, dst));
        }
        let tmp = self
            .root
            .join(format!(".ingest-{}.tmp", uuid::Uuid::new_v4()));
        {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        std::fs::rename(&tmp, &dst)?;
        sync_dir_best_effort(&self.root);
        Ok((digest, data.len() as u64, dst))
    }

    /// Copy (or APFS clonefile) an existing file into `<blobs>/sha256/<hex>` **without** deleting
    /// `src_path` (e.g., inheriting a base image's `aux.img` into the content-addressed store).
    /// Skips re-hashing and copying completely when `known_digest` is already stored.
    pub fn ingest_copy_or_existing(
        &self,
        src_path: &Path,
        known_digest: Option<&str>,
    ) -> Result<(String, u64, PathBuf)> {
        std::fs::create_dir_all(&self.root)?;
        if let Some(d) = known_digest {
            let norm = normalize_digest(d)?;
            let dst = self.blob_path(&norm)?;
            if dst.is_file() {
                let sz = std::fs::metadata(&dst)?.len();
                return Ok((norm, sz, dst));
            }
        }
        let (digest, size_bytes) = match known_digest {
            Some(d) => {
                let sz = std::fs::metadata(src_path)
                    .with_context(|| format!("stat '{}'", src_path.display()))?
                    .len();
                (normalize_digest(d)?, sz)
            }
            None => sha256_file(src_path)?,
        };
        let dst = self.blob_path(&digest)?;
        if dst.is_file() {
            let existing_sz = std::fs::metadata(&dst)
                .map(|m| m.len())
                .unwrap_or(size_bytes);
            return Ok((digest, existing_sz, dst));
        }
        let tmp = self
            .root
            .join(format!(".ingest-{}.tmp", uuid::Uuid::new_v4()));
        nai_storage::apfs_clonefile(src_path, &tmp).with_context(|| {
            format!(
                "clone/copy blob '{}' -> '{}'",
                src_path.display(),
                tmp.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        if let Ok(f) = File::open(&tmp) {
            let _ = f.sync_all();
        }
        std::fs::rename(&tmp, &dst)
            .with_context(|| format!("commit blob '{}' -> '{}'", tmp.display(), dst.display()))?;
        sync_dir_best_effort(&self.root);
        Ok((digest, size_bytes, dst))
    }
}

pub fn normalize_digest(raw: &str) -> Result<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest '{raw}'");
    }
    Ok(format!("sha256:{}", hex.to_ascii_lowercase()))
}

pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f =
        File::open(path).with_context(|| format!("open '{}' for sha256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 512 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), total))
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Deterministic, strictly mtime-free hash of sorted `COPY` context entries:
/// hashes `(staged_rel_path, kind, mode & 0o7777, symlink_target_or_streaming_sha256)`.
pub fn compute_copy_content_hash(entries: &[ContextEntry]) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(b"nai-copy-content-v1\0");
    for e in entries {
        hasher.update(e.staged_rel_path.as_bytes());
        hasher.update(b"\0");
        match e.kind {
            ContextEntryKind::Dir => {
                hasher.update(b"D\0");
                hasher.update(format!("{:04o}\0", e.mode & 0o7777).as_bytes());
            }
            ContextEntryKind::Symlink => {
                hasher.update(b"L\0");
                hasher.update(e.symlink_target.as_deref().unwrap_or("").as_bytes());
                hasher.update(b"\0");
            }
            ContextEntryKind::File => {
                hasher.update(b"F\0");
                hasher.update(format!("{:04o}\0", e.mode & 0o7777).as_bytes());
                let (file_digest, file_size) = sha256_file(&e.host_path)?;
                hasher.update(file_size.to_string().as_bytes());
                hasher.update(b"\0");
                hasher.update(file_digest.as_bytes());
                hasher.update(b"\0");
            }
        }
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Compute hash for inline heredoc `COPY` payload bytes.
pub fn compute_inline_content_hash(filename: &str, bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nai-copy-inline-v1\0");
    hasher.update(filename.as_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Inputs that uniquely determine one build step's content-addressed cache key (§7.1).
pub struct CacheKeyInput<'a> {
    pub parent_key: &'a str,
    pub compression: &'a str,
    pub arch: &'a str,
    pub os_version: &'a str,
    pub rootfs_fs: RootfsFsKind,
    pub step: &'a BuildStep,
    pub active_env: &'a BTreeMap<String, String>,
    pub active_args: &'a BTreeMap<String, String>,
    pub workdir: &'a str,
    pub user: Option<&'a str>,
    pub copy_content_hash: Option<&'a str>,
    pub capture_aux: bool,
}

/// Compute deterministic `sha256:...` cache key for step `i` following design doc §7.1.
pub fn compute_step_cache_key(input: &CacheKeyInput<'_>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CACHE_VERSION_PREFIX.as_bytes());
    hasher.update(b"\0");
    hasher.update(b"compression=");
    hasher.update(input.compression.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.parent_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.arch.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.os_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(
        serde_json::to_string(&input.rootfs_fs)
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.update(b"\0");

    let normalized_step = serde_json::json!({
        "step": input.step,
        "env": input.active_env,
        "args": input.active_args,
        "workdir": input.workdir,
        "user": input.user,
    });
    hasher.update(
        serde_json::to_string(&normalized_step)
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.update(b"\0");
    if let Some(ch) = input.copy_content_hash {
        hasher.update(ch.as_bytes());
    }
    if input.capture_aux {
        hasher.update(b"\0capture_aux=1");
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Cached result of one build step persisted in `<data_dir>/build-cache/index.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CacheEntry {
    pub cache_key: String,
    /// Sealed layer digest (`sha256:...`), or `None` when step produced an empty/meta layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_digest: Option<String>,
    #[serde(default)]
    pub layer_size_bytes: u64,
    #[serde(default)]
    pub empty_layer: bool,
    /// True when this step was cached inside a non-root-consumed disk-producer stage that skipped
    /// sealing its root disk (`skip_root_seal = true`). A subsequent build that needs this step's
    /// rootfs (either because the stage's rootfs is consumed or because a later step in the same
    /// stage cache-missed and must boot a VM) MUST treat this entry as a cache miss!
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rootfs_omitted: bool,
    /// Optional local Warm Builder Snapshot ID (`builder-<short>`) associated with this state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_snapshot_id: Option<String>,
    /// Host ABI fingerprint recorded when `builder_snapshot_id` was captured (must match for fork).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_abi: Option<String>,
    /// Optional captured `aux.img` blob digest (`sha256:...`) when `--capture-aux` was enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_digest: Option<String>,
    pub created_at: u64,
    pub last_used_at: u64,
    #[serde(default)]
    pub instruction: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CacheIndexFile {
    version: u32,
    entries: BTreeMap<String, CacheEntry>,
}

/// Concurrent-safe build cache index protected by `flock(LOCK_EX)` on `index.lock` and atomic
/// `fsync` + `rename` writes.
#[derive(Clone, Debug)]
pub struct BuildCache {
    cache_dir: PathBuf,
    index_path: PathBuf,
    lock_path: PathBuf,
    blob_store: BlobStore,
}

impl BuildCache {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let cache_dir = data_dir.join("build-cache");
        std::fs::create_dir_all(&cache_dir)?;
        std::fs::create_dir_all(cache_dir.join("leases"))?;
        std::fs::create_dir_all(cache_dir.join("contexts"))?;
        Ok(Self {
            index_path: cache_dir.join("index.json"),
            lock_path: cache_dir.join("index.lock"),
            cache_dir,
            blob_store: BlobStore::new(data_dir),
        })
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn blob_store(&self) -> &BlobStore {
        &self.blob_store
    }

    fn with_locked_index<T, F>(&self, mutate: bool, f: F) -> Result<T>
    where
        F: FnOnce(&mut CacheIndexFile) -> Result<T>,
    {
        std::fs::create_dir_all(&self.cache_dir)?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .with_context(|| format!("open cache lock '{}'", self.lock_path.display()))?;
        let op = if mutate { libc::LOCK_EX } else { libc::LOCK_SH };
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), op) };
        if rc != 0 {
            return Err(anyhow!(
                "flock('{}') failed: {}",
                self.lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }

        let mut index = if self.index_path.is_file() {
            let bytes = std::fs::read(&self.index_path)?;
            serde_json::from_slice::<CacheIndexFile>(&bytes).unwrap_or(CacheIndexFile {
                version: 1,
                entries: BTreeMap::new(),
            })
        } else {
            CacheIndexFile {
                version: 1,
                entries: BTreeMap::new(),
            }
        };
        index.version = 1;

        let res = f(&mut index);

        if mutate && res.is_ok() {
            let tmp = self
                .cache_dir
                .join(format!(".index-{}.tmp", uuid::Uuid::new_v4()));
            let serialized = serde_json::to_vec_pretty(&index)?;
            {
                let mut tf = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                tf.write_all(&serialized)?;
                tf.sync_all()?;
            }
            std::fs::rename(&tmp, &self.index_path).with_context(|| {
                format!(
                    "atomic rename '{}' -> '{}'",
                    tmp.display(),
                    self.index_path.display()
                )
            })?;
            sync_dir_best_effort(&self.cache_dir);
        }

        unsafe {
            let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }
        res
    }

    /// Look up `cache_key`, verifying any referenced local blob still exists in `BlobStore`.
    /// Updates `last_used_at` on hit.
    pub fn lookup(&self, cache_key: &str) -> Result<Option<CacheEntry>> {
        self.with_locked_index(true, |idx| {
            let Some(entry) = idx.entries.get_mut(cache_key) else {
                return Ok(None);
            };
            if !entry.empty_layer {
                if let Some(ref d) = entry.layer_digest {
                    if !self.blob_store.exists(d) {
                        // Backing blob was deleted externally -> treat as miss and evict stale row.
                        idx.entries.remove(cache_key);
                        return Ok(None);
                    }
                }
            }
            if let Some(ref ad) = entry.aux_digest {
                if !self.blob_store.exists(ad) {
                    idx.entries.remove(cache_key);
                    return Ok(None);
                }
            }
            entry.last_used_at = now_unix_secs();
            Ok(Some(entry.clone()))
        })
    }

    /// Insert or update a `CacheEntry` atomically.
    pub fn put(&self, mut entry: CacheEntry) -> Result<()> {
        let now = now_unix_secs();
        if entry.created_at == 0 {
            entry.created_at = now;
        }
        entry.last_used_at = now;
        self.with_locked_index(true, |idx| {
            idx.entries.insert(entry.cache_key.clone(), entry);
            Ok(())
        })
    }

    /// Return all digests and builder snapshot IDs currently referenced by the cache index.
    pub fn referenced_artifacts(&self) -> Result<(HashSet<String>, HashSet<String>)> {
        self.with_locked_index(false, |idx| {
            let mut blobs = HashSet::new();
            let mut snaps = HashSet::new();
            for e in idx.entries.values() {
                if let Some(ref d) = e.layer_digest {
                    blobs.insert(d.clone());
                }
                if let Some(ref ad) = e.aux_digest {
                    blobs.insert(ad.clone());
                }
                if let Some(ref s) = e.builder_snapshot_id {
                    snaps.insert(s.clone());
                }
            }
            Ok((blobs, snaps))
        })
    }

    /// Prune build cache entries, unreferenced local blobs, orphan managed snapshots (`builder-*` /
    /// `warm-*`), and unreferenced stage disks/exports while strictly honoring active [`BuildLease`]
    /// locks, `protected_blobs`, and transitive `parent_id` chains of `protected_snapshots`.
    pub fn prune(
        &self,
        data_dir: &Path,
        req: &BuilderPruneRequest,
        protected_blobs: &HashSet<String>,
        protected_snapshots: &HashSet<String>,
    ) -> Result<(BuilderPruneReport, Vec<String>)> {
        let (leased_blobs, leased_snaps) = scan_active_leases(data_dir)?;
        let active_leases_skipped = leased_blobs.len().max(leased_snaps.len());
        let mut pinned_blobs = protected_blobs.clone();
        pinned_blobs.extend(leased_blobs);
        let mut pinned_snaps = protected_snapshots.clone();
        pinned_snaps.extend(leased_snaps);
        // Protect transitive `parent_id` ancestor chains and blobs referenced by any protected snapshot.
        expand_protected_snapshot_closure(data_dir, &mut pinned_snaps, &mut pinned_blobs);

        // Precompute physical disk footprint per cache-key prefix so `keep_storage_bytes` LRU
        // accounts for real stage disks, exports, and legacy builder checkpoints — not just `.obd` blobs.
        let disk_bytes_by_prefix = scan_stage_disk_bytes_by_prefix(data_dir);
        let export_bytes_by_prefix = scan_stage_export_bytes_by_prefix(data_dir);

        let mut removed_entries = 0usize;
        let mut candidate_snaps: HashSet<String> = HashSet::new();
        let mut candidate_blobs: HashSet<String> = HashSet::new();
        let mut remaining_cache_blobs: HashSet<String> = HashSet::new();
        let mut remaining_cache_snaps: HashSet<String> = HashSet::new();
        let mut remaining_key_prefixes: HashSet<String> = HashSet::new();

        self.with_locked_index(!req.dry_run, |idx| {
            // Sort keys by `last_used_at` ascending (oldest first) for `keep_storage_bytes` LRU eviction.
            let mut entries_vec: Vec<(CacheEntry, u64)> = idx
                .entries
                .values()
                .cloned()
                .map(|e| {
                    let bytes = entry_physical_bytes(
                        data_dir,
                        &e,
                        &disk_bytes_by_prefix,
                        &export_bytes_by_prefix,
                    );
                    (e, bytes)
                })
                .collect();
            entries_vec.sort_by_key(|(e, _)| e.last_used_at);

            let mut total_kept_bytes: u64 = entries_vec.iter().map(|(_, b)| *b).sum();
            let mut to_remove: HashSet<String> = HashSet::new();

            for (e, entry_bytes) in &entries_vec {
                let blob_leased = e
                    .layer_digest
                    .as_ref()
                    .map(|d| pinned_blobs.contains(d))
                    .unwrap_or(false);
                let snap_leased = e
                    .builder_snapshot_id
                    .as_ref()
                    .map(|s| pinned_snaps.contains(s))
                    .unwrap_or(false);

                let eligible_by_policy = if req.all {
                    true
                } else if let Some(limit) = req.keep_storage_bytes {
                    total_kept_bytes > limit
                } else {
                    !blob_leased
                };

                if eligible_by_policy && !snap_leased {
                    to_remove.insert(e.cache_key.clone());
                    total_kept_bytes = total_kept_bytes.saturating_sub(*entry_bytes);
                }
            }

            for key in &to_remove {
                if let Some(e) = idx.entries.remove(key) {
                    removed_entries += 1;
                    if let Some(d) = e.layer_digest {
                        candidate_blobs.insert(d);
                    }
                    if let Some(ad) = e.aux_digest {
                        candidate_blobs.insert(ad);
                    }
                    if let Some(s) = e.builder_snapshot_id {
                        candidate_snaps.insert(s);
                    }
                }
            }
            for e in idx.entries.values() {
                let clean = e.cache_key.strip_prefix("sha256:").unwrap_or(&e.cache_key);
                remaining_key_prefixes.insert(clean[..clean.len().min(24)].to_string());
                if let Some(ref d) = e.layer_digest {
                    remaining_cache_blobs.insert(d.clone());
                }
                if let Some(ref ad) = e.aux_digest {
                    remaining_cache_blobs.insert(ad.clone());
                }
                if let Some(ref s) = e.builder_snapshot_id {
                    remaining_cache_snaps.insert(s.clone());
                }
            }
            Ok(())
        })?;

        // Also protect transitive ancestors/blobs of any surviving cached builder snapshots.
        expand_protected_snapshot_closure(
            data_dir,
            &mut remaining_cache_snaps,
            &mut remaining_cache_blobs,
        );

        let live_lease = has_any_live_lease(data_dir);
        let mut reclaimed_bytes = 0u64;
        let mut removed_blobs = 0usize;
        let mut reclaimed_blob_set: HashSet<String> = HashSet::new();

        // 1. Reclaim candidate blobs dropped from `index.json`.
        for digest in candidate_blobs {
            if pinned_blobs.contains(&digest) || remaining_cache_blobs.contains(&digest) {
                continue;
            }
            if let Ok(path) = self.blob_store.blob_path(&digest) {
                if let Ok(meta) = std::fs::metadata(&path) {
                    let len = meta.len();
                    if req.dry_run || std::fs::remove_file(&path).is_ok() {
                        removed_blobs += 1;
                        reclaimed_bytes += len;
                        reclaimed_blob_set.insert(digest);
                    }
                }
            }
        }

        // 2. Full Mark-and-Sweep when no live build lease is active:
        //    - Orphan `blobs/sha256/<hex>` files unreferenced by images, snapshots, or remaining cache;
        //    - Orphan managed snapshots (`builder-*` / `warm-*`) unreferenced and not leased;
        //    - Unreferenced `# syntax=ghcr.io/nai-vm/syntax:1` stage raw disks & export directories.
        let mut orphan_snaps: HashSet<String> = HashSet::new();
        if !live_lease {
            let blobs_root = self.blob_store.root();
            if blobs_root.is_dir() {
                if let Ok(rd) = std::fs::read_dir(blobs_root) {
                    for ent in rd.flatten() {
                        let fname = ent.file_name().to_string_lossy().to_string();
                        if fname.starts_with('.')
                            || fname.len() != 64
                            || !fname.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            continue;
                        }
                        let digest = format!("sha256:{}", fname.to_ascii_lowercase());
                        if pinned_blobs.contains(&digest)
                            || remaining_cache_blobs.contains(&digest)
                            || reclaimed_blob_set.contains(&digest)
                        {
                            continue;
                        }
                        let p = ent.path();
                        if let Ok(meta) = std::fs::metadata(&p) {
                            if !meta.is_file() {
                                continue;
                            }
                            let len = meta.len();
                            if req.dry_run || std::fs::remove_file(&p).is_ok() {
                                removed_blobs += 1;
                                reclaimed_bytes += len;
                                reclaimed_blob_set.insert(digest);
                            }
                        }
                    }
                }
            }

            let snaps_root = data_dir.join("snapshots");
            if snaps_root.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&snaps_root) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if !p.is_dir() {
                            continue;
                        }
                        let sid = ent.file_name().to_string_lossy().to_string();
                        if !is_managed_cache_snapshot_id(&sid) {
                            continue;
                        }
                        if pinned_snaps.contains(&sid) || remaining_cache_snaps.contains(&sid) {
                            continue;
                        }
                        if snapshot_has_live_lease(&p) {
                            continue;
                        }
                        orphan_snaps.insert(sid);
                    }
                }
            }

            let disks_dir = data_dir.join("build-cache").join("disks");
            if disks_dir.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&disks_dir) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let fname = ent.file_name().to_string_lossy().to_string();
                        let is_tmp = fname.contains(".raw.tmp.");
                        let prefix = fname.split('-').next().unwrap_or("");
                        if is_tmp || !remaining_key_prefixes.contains(prefix) {
                            let phys = physical_file_bytes(&p);
                            if req.dry_run || std::fs::remove_file(&p).is_ok() {
                                reclaimed_bytes += phys;
                            }
                        }
                    }
                }
            }
            let exports_dir = data_dir.join("build-cache").join("exports");
            if exports_dir.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&exports_dir) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let fname = ent.file_name().to_string_lossy().to_string();
                        if !remaining_key_prefixes.contains(&fname) {
                            let phys = dir_bytes_recursive(&p);
                            if req.dry_run || std::fs::remove_dir_all(&p).is_ok() {
                                reclaimed_bytes += phys;
                            }
                        }
                    }
                }
            }
        }

        let mut all_deletable_snaps: HashSet<String> = candidate_snaps
            .into_iter()
            .filter(|s| !pinned_snaps.contains(s) && !remaining_cache_snaps.contains(s))
            .filter(|s| !snapshot_has_live_lease(&data_dir.join("snapshots").join(s)))
            .collect();
        all_deletable_snaps.extend(orphan_snaps);

        // Account for physical snapshot bytes reclaimed (including in `--dry-run` estimates).
        for sid in &all_deletable_snaps {
            let sdir = data_dir.join("snapshots").join(sid);
            if sdir.is_dir() {
                reclaimed_bytes += dir_bytes_recursive(&sdir);
            }
        }

        let snapshots_to_delete: Vec<String> = if req.dry_run {
            Vec::new()
        } else {
            let mut list: Vec<String> = all_deletable_snaps.into_iter().collect();
            list.sort();
            list
        };

        let report = BuilderPruneReport {
            dry_run: req.dry_run,
            entries_removed: removed_entries,
            layers_removed: removed_blobs,
            bytes_reclaimed: reclaimed_bytes,
            active_leases_skipped,
        };
        Ok((report, snapshots_to_delete))
    }

    /// Estimate total physical storage currently consumed by build-cache artifacts (`index.json`
    /// entries, `build-cache/disks`, `build-cache/exports`, orphan `blobs/sha256`, and unpinned
    /// managed snapshots `builder-*`/`warm-*`) to decide whether post-build auto-LRU should trigger.
    pub fn estimate_managed_cache_bytes(
        &self,
        data_dir: &Path,
        protected_blobs: &HashSet<String>,
        protected_snapshots: &HashSet<String>,
    ) -> Result<u64> {
        let mut pinned_blobs = protected_blobs.clone();
        let mut pinned_snaps = protected_snapshots.clone();
        expand_protected_snapshot_closure(data_dir, &mut pinned_snaps, &mut pinned_blobs);

        let mut total = 0u64;
        // 1. All unpinned blobs in `blobs/sha256/`
        let blobs_root = self.blob_store.root();
        if blobs_root.is_dir() {
            if let Ok(rd) = std::fs::read_dir(blobs_root) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if fname.starts_with('.')
                        || fname.len() != 64
                        || !fname.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        continue;
                    }
                    let digest = format!("sha256:{}", fname.to_ascii_lowercase());
                    if !pinned_blobs.contains(&digest) {
                        total += physical_file_bytes(&ent.path());
                    }
                }
            }
        }
        // 2. Stage disks and exports under `build-cache/`
        total += dir_bytes_recursive(&data_dir.join("build-cache").join("disks"));
        total += dir_bytes_recursive(&data_dir.join("build-cache").join("exports"));
        // 3. Unpinned managed snapshots (`builder-*` / `warm-*`)
        let snaps_root = data_dir.join("snapshots");
        if snaps_root.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&snaps_root) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if !p.is_dir() {
                        continue;
                    }
                    let sid = ent.file_name().to_string_lossy().to_string();
                    if is_managed_cache_snapshot_id(&sid) && !pinned_snaps.contains(&sid) {
                        total += dir_bytes_recursive(&p);
                    }
                }
            }
        }
        Ok(total)
    }
}

/// Adaptive post-build auto-LRU thresholds (aligned with Docker BuildKit `gcpolicy` + AgentENV).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoLruThresholds {
    pub capacity_bytes: u64,
    pub high_watermark_bytes: u64,
    pub low_watermark_bytes: u64,
    pub min_free_bytes: u64,
    pub fs_avail_bytes: u64,
}

impl AutoLruThresholds {
    pub fn should_evict(&self, current_cache_bytes: u64) -> bool {
        current_cache_bytes > self.high_watermark_bytes
            || (self.fs_avail_bytes > 0 && self.fs_avail_bytes < self.min_free_bytes)
    }
}

/// Compute adaptive build-cache LRU thresholds from filesystem geometry and optional env override:
/// - Default capacity = `clamp(fs_total * 10%, 4 GiB, 20 GiB)`
/// - `env_override = Some(0)` explicitly disables auto-LRU (`None`)
/// - High watermark = `90%` of capacity; Low watermark = `70%` of capacity
/// - Low free-space guard = `min(15 GiB, fs_total * 10%)`
pub fn compute_adaptive_cache_limits(
    fs_total_bytes: u64,
    fs_avail_bytes: u64,
    env_override: Option<u64>,
) -> Option<AutoLruThresholds> {
    const GIB: u64 = 1024 * 1024 * 1024;
    let capacity_bytes = match env_override {
        Some(0) => return None,
        Some(explicit) => explicit,
        None => (fs_total_bytes / 10).clamp(4 * GIB, 20 * GIB),
    };
    let high_watermark_bytes = capacity_bytes.saturating_mul(90) / 100;
    let low_watermark_bytes = capacity_bytes.saturating_mul(70) / 100;
    let min_free_bytes = (15 * GIB).min(fs_total_bytes / 10);
    Some(AutoLruThresholds {
        capacity_bytes,
        high_watermark_bytes,
        low_watermark_bytes,
        min_free_bytes,
        fs_avail_bytes,
    })
}

/// Query filesystem capacity & available bytes for `path` and resolve [`AutoLruThresholds`],
/// respecting `NAI_BUILD_CACHE_MAX_BYTES` (`0` disables auto-LRU).
pub fn resolve_auto_lru_limits(data_dir: &Path) -> Option<AutoLruThresholds> {
    let env_override = std::env::var("NAI_BUILD_CACHE_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    let (fs_total, fs_avail) = fs_space_stats(data_dir).unwrap_or((200 * 1024 * 1024 * 1024, 0));
    compute_adaptive_cache_limits(fs_total, fs_avail, env_override)
}

/// Expand `protected_snapshots` transitively over every `manifest.json` `parent_id` chain, and add
/// all `blobs/sha256/<hex>` digests referenced by protected snapshots' `base_lower_layers` or
/// `data_disks` into `protected_blobs`.
pub fn expand_protected_snapshot_closure(
    data_dir: &Path,
    protected_snapshots: &mut HashSet<String>,
    protected_blobs: &mut HashSet<String>,
) {
    let snaps_root = data_dir.join("snapshots");
    if !snaps_root.is_dir() {
        return;
    }
    let mut queue: VecDeque<String> = protected_snapshots.iter().cloned().collect();
    let mut visited: HashSet<String> = protected_snapshots.iter().cloned().collect();

    while let Some(sid) = queue.pop_front() {
        let manifest_path = snaps_root.join(&sid).join("manifest.json");
        let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };

        if let Some(pid) = val.get("parent_id").and_then(|v| v.as_str()) {
            if !pid.is_empty() && visited.insert(pid.to_string()) {
                protected_snapshots.insert(pid.to_string());
                queue.push_back(pid.to_string());
            }
        }

        let mut layer_paths: Vec<&str> = Vec::new();
        if let Some(arr) = val
            .get("disk_artifact")
            .and_then(|d| d.get("base_lower_layers"))
            .and_then(|v| v.as_array())
        {
            for item in arr {
                if let Some(s) = item.as_str() {
                    layer_paths.push(s);
                }
            }
        }
        if let Some(disks) = val.get("data_disks").and_then(|v| v.as_array()) {
            for disk in disks {
                if let Some(arr) = disk["disk_artifact"]
                    .get("base_lower_layers")
                    .and_then(|v| v.as_array())
                {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            layer_paths.push(s);
                        }
                    }
                }
            }
        }

        if let Some(d) = val["kernel_digest"].as_str() {
            protected_blobs.insert(d.to_owned());
        }
        for p in layer_paths {
            if let Some(idx) = p.find("blobs/sha256/") {
                let tail = &p[idx + "blobs/sha256/".len()..];
                let hex = tail.split('/').next().unwrap_or("");
                if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    protected_blobs.insert(format!("sha256:{}", hex.to_ascii_lowercase()));
                }
            }
            if let Some(idx) = p.find("snapshots/") {
                let tail = &p[idx + "snapshots/".len()..];
                let parent_sid = tail.split('/').next().unwrap_or("");
                if !parent_sid.is_empty() && visited.insert(parent_sid.to_string()) {
                    protected_snapshots.insert(parent_sid.to_string());
                    queue.push_back(parent_sid.to_string());
                }
            }
        }
    }
}

/// Reclaim dead leftover `<data_dir>/run/build-*` directories not owned by any registered VM
/// (preserving `--keep-failed-vm` VMs and running builds when a live `BuildLease` exists).
pub fn prune_unregistered_build_runs(
    data_dir: &Path,
    registered_vm_ids: &HashSet<String>,
    dry_run: bool,
) -> (usize, u64) {
    if has_any_live_lease(data_dir) {
        return (0, 0);
    }
    let run_root = data_dir.join("run");
    let Ok(rd) = std::fs::read_dir(&run_root) else {
        return (0, 0);
    };
    let mut removed = 0usize;
    let mut bytes = 0u64;
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if !name.starts_with("build-") || registered_vm_ids.contains(&name) {
            continue;
        }
        let phys = dir_bytes_recursive(&p);
        if dry_run || std::fs::remove_dir_all(&p).is_ok() {
            removed += 1;
            bytes += phys;
        }
    }
    (removed, bytes)
}

pub fn is_managed_cache_snapshot_id(sid: &str) -> bool {
    sid.starts_with("builder-") || sid.starts_with("warm-")
}

fn snapshot_has_live_lease(snap_dir: &Path) -> bool {
    let lock_path = snap_dir.join("lease.lock");
    if !lock_path.exists() {
        return false;
    }
    let Ok(f) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return false;
    };
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        unsafe {
            let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
        }
        false
    } else {
        true
    }
}

fn scan_stage_disk_bytes_by_prefix(data_dir: &Path) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    let disks_dir = data_dir.join("build-cache").join("disks");
    let Ok(rd) = std::fs::read_dir(&disks_dir) else {
        return map;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.contains(".raw.tmp.") {
            continue;
        }
        if let Some(prefix) = fname.split('-').next() {
            if !prefix.is_empty() {
                *map.entry(prefix.to_string()).or_insert(0) += physical_file_bytes(&ent.path());
            }
        }
    }
    map
}

fn scan_stage_export_bytes_by_prefix(data_dir: &Path) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    let exports_dir = data_dir.join("build-cache").join("exports");
    let Ok(rd) = std::fs::read_dir(&exports_dir) else {
        return map;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            let fname = ent.file_name().to_string_lossy().to_string();
            *map.entry(fname).or_insert(0) += dir_bytes_recursive(&p);
        }
    }
    map
}

fn entry_physical_bytes(
    data_dir: &Path,
    entry: &CacheEntry,
    disk_bytes_by_prefix: &HashMap<String, u64>,
    export_bytes_by_prefix: &HashMap<String, u64>,
) -> u64 {
    let clean = entry
        .cache_key
        .strip_prefix("sha256:")
        .unwrap_or(&entry.cache_key);
    let prefix = &clean[..clean.len().min(24)];
    let mut total = entry.layer_size_bytes;
    if let Some(&db) = disk_bytes_by_prefix.get(prefix) {
        total = total.saturating_add(db);
    }
    if let Some(&eb) = export_bytes_by_prefix.get(prefix) {
        total = total.saturating_add(eb);
    }
    if let Some(ref sid) = entry.builder_snapshot_id {
        let sdir = data_dir.join("snapshots").join(sid);
        if sdir.is_dir() {
            total = total.saturating_add(dir_bytes_recursive(&sdir));
        }
    }
    total
}

fn fs_space_stats(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let probe = if path.exists() {
            path
        } else {
            path.parent().unwrap_or(Path::new("/"))
        };
        let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
        if rc == 0 {
            let frsize = if st.f_frsize > 0 {
                st.f_frsize as u64
            } else {
                st.f_bsize as u64
            };
            let total = (st.f_blocks as u64).saturating_mul(frsize);
            let avail = (st.f_bavail as u64).saturating_mul(frsize);
            return Some((total, avail));
        }
    }
    None
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LeasePayload {
    build_id: String,
    pid: u32,
    started_at: u64,
    pinned_blobs: Vec<String>,
    pinned_snapshots: Vec<String>,
}

/// Active build lease lock (`<data_dir>/build-cache/leases/<build-id>.lock`) holding `flock(LOCK_SH)`
/// for the lifetime of the build so concurrent `nai gc` / `nai builder prune` never deletes in-use
/// blobs or builder snapshots. When the process crashes, the OS kernel releases `flock` automatically.
pub struct BuildLease {
    path: PathBuf,
    file: File,
    payload: LeasePayload,
}

impl BuildLease {
    pub fn acquire(data_dir: &Path, build_id: &str) -> Result<Self> {
        let leases_dir = data_dir.join("build-cache").join("leases");
        std::fs::create_dir_all(&leases_dir)?;
        let path = leases_dir.join(format!("{build_id}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("create build lease '{}'", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
        if rc != 0 {
            bail!(
                "flock(LOCK_SH) on build lease '{}' failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        let mut lease = Self {
            path,
            file,
            payload: LeasePayload {
                build_id: build_id.to_string(),
                pid: std::process::id(),
                started_at: now_unix_secs(),
                pinned_blobs: Vec::new(),
                pinned_snapshots: Vec::new(),
            },
        };
        lease.flush_payload()?;
        Ok(lease)
    }

    pub fn pin_blob(&mut self, digest: impl Into<String>) -> Result<()> {
        let d = digest.into();
        if !self.payload.pinned_blobs.contains(&d) {
            self.payload.pinned_blobs.push(d);
            self.flush_payload()?;
        }
        Ok(())
    }

    pub fn pin_snapshot(&mut self, snap_id: impl Into<String>) -> Result<()> {
        let s = snap_id.into();
        if !self.payload.pinned_snapshots.contains(&s) {
            self.payload.pinned_snapshots.push(s);
            self.flush_payload()?;
        }
        Ok(())
    }

    fn flush_payload(&mut self) -> Result<()> {
        use std::io::Seek;
        let data = serde_json::to_vec(&self.payload)?;
        self.file.set_len(0)?;
        self.file.seek(std::io::SeekFrom::Start(0))?;
        self.file.write_all(&data)?;
        self.file.flush()?;
        Ok(())
    }
}

impl Drop for BuildLease {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Scan `<data_dir>/build-cache/leases/*.lock`:
/// - Any lock file that fails `flock(LOCK_EX | LOCK_NB)` belongs to a LIVE build -> collect its
///   pinned blob digests and snapshot IDs.
/// - Any lock file that acquires `LOCK_EX | LOCK_NB` is an orphaned crash residue -> unlink it!
pub fn scan_active_leases(data_dir: &Path) -> Result<(HashSet<String>, HashSet<String>)> {
    let leases_dir = data_dir.join("build-cache").join("leases");
    let mut blobs = HashSet::new();
    let mut snaps = HashSet::new();
    if !leases_dir.is_dir() {
        return Ok((blobs, snaps));
    }
    for entry in std::fs::read_dir(&leases_dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("lock") {
            continue;
        }
        let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&path) else {
            continue;
        };
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            // Acquired exclusive lock -> owner is dead; reclaim stale lease file!
            unsafe {
                let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
            let _ = std::fs::remove_file(&path);
        } else {
            // Active build holds LOCK_SH -> read its pinned references!
            let mut raw = Vec::new();
            if f.read_to_end(&mut raw).is_ok() {
                if let Ok(payload) = serde_json::from_slice::<LeasePayload>(&raw) {
                    blobs.extend(payload.pinned_blobs);
                    snaps.extend(payload.pinned_snapshots);
                }
            }
        }
    }
    Ok((blobs, snaps))
}

/// Return true if any live `BuildLease` currently holds `flock(LOCK_SH)` under `build-cache/leases/`.
fn has_any_live_lease(data_dir: &Path) -> bool {
    let leases_dir = data_dir.join("build-cache").join("leases");
    let Ok(rd) = std::fs::read_dir(&leases_dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("lock") {
            continue;
        }
        if let Ok(f) = OpenOptions::new().read(true).write(true).open(&path) {
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                unsafe {
                    let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
                }
            } else {
                return true;
            }
        }
    }
    false
}

/// Actual allocated physical bytes for a possibly sparse `.raw` disk file (`st_blocks * 512`).
fn physical_file_bytes(path: &Path) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(md) = std::fs::metadata(path) {
            return md.blocks().saturating_mul(512).min(md.len());
        }
    }
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn dir_bytes_recursive(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(md) = std::fs::symlink_metadata(&p) {
                if md.is_dir() {
                    total += dir_bytes_recursive(&p);
                } else if md.is_file() {
                    total += physical_file_bytes(&p);
                }
            }
        }
    }
    total
}

#[cfg(test)]
mod prune_disks_tests {
    use super::*;

    #[test]
    fn prune_reclaims_unreferenced_stage_disks_and_exports_while_respecting_active_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();
        let cache = BuildCache::open(data_dir).unwrap();

        let kept_key = "sha256:aaaaaaaaaaaaaaaaaaaaaaaa1111111111111111111111111111111111111111";
        let dead_key = "sha256:bbbbbbbbbbbbbbbbbbbbbbbb2222222222222222222222222222222222222222";
        let kept_prefix = "aaaaaaaaaaaaaaaaaaaaaaaa";
        let dead_prefix = "bbbbbbbbbbbbbbbbbbbbbbbb";

        cache
            .put(CacheEntry {
                cache_key: kept_key.to_string(),
                layer_digest: Some("sha256:keptblob".to_string()),
                layer_size_bytes: 1024,
                empty_layer: false,
                rootfs_omitted: false,
                builder_snapshot_id: None,
                host_abi: None,
                aux_digest: None,
                created_at: 0,
                last_used_at: 0,
                instruction: "RUN keep".to_string(),
            })
            .unwrap();
        cache
            .put(CacheEntry {
                cache_key: dead_key.to_string(),
                layer_digest: Some("sha256:deadblob".to_string()),
                layer_size_bytes: 1024,
                empty_layer: false,
                rootfs_omitted: false,
                builder_snapshot_id: None,
                host_abi: None,
                aux_digest: None,
                created_at: 0,
                last_used_at: 0,
                instruction: "RUN dead".to_string(),
            })
            .unwrap();

        let disks_dir = data_dir.join("build-cache/disks");
        let exports_dir = data_dir.join("build-cache/exports");
        std::fs::create_dir_all(&disks_dir).unwrap();
        std::fs::create_dir_all(exports_dir.join(kept_prefix)).unwrap();
        std::fs::create_dir_all(exports_dir.join(dead_prefix)).unwrap();
        let kept_disk = disks_dir.join(format!("{kept_prefix}-preboot.raw"));
        let dead_disk = disks_dir.join(format!("{dead_prefix}-core.raw"));
        let stale_tmp = disks_dir.join("cccccccccccccccccccccccc-tmp.raw.tmp.12345678");
        std::fs::write(&kept_disk, vec![1u8; 8192]).unwrap();
        std::fs::write(&dead_disk, vec![2u8; 8192]).unwrap();
        std::fs::write(&stale_tmp, vec![3u8; 4096]).unwrap();
        std::fs::write(exports_dir.join(dead_prefix).join("lineage.json"), b"{}").unwrap();

        let protected = HashSet::from(["sha256:keptblob".to_string()]);
        let req = BuilderPruneRequest {
            all: false,
            keep_storage_bytes: None,
            dry_run: false,
        };

        // 1. With an active BuildLease, stage disks MUST NOT be deleted mid-build!
        let lease = BuildLease::acquire(data_dir, "live-build").unwrap();
        let _ = cache
            .prune(data_dir, &req, &protected, &HashSet::new())
            .unwrap();
        assert!(dead_disk.exists(), "active lease must protect stage disks");
        drop(lease);

        // 2. Once lease is dropped, pruning removes unreferenced dead disk, stale tmp, and dead export
        //    while preserving the protected `kept_disk` and `kept_prefix` export dir!
        let (rep, _) = cache
            .prune(data_dir, &req, &protected, &HashSet::new())
            .unwrap();
        assert!(kept_disk.exists(), "kept disk must remain");
        assert!(
            exports_dir.join(kept_prefix).is_dir(),
            "kept export must remain"
        );
        assert!(!dead_disk.exists(), "dead disk must be pruned");
        assert!(!stale_tmp.exists(), "stale tmp disk must be pruned");
        assert!(
            !exports_dir.join(dead_prefix).exists(),
            "dead export must be pruned"
        );
        assert!(rep.bytes_reclaimed > 0);
    }

    #[test]
    fn prune_sweeps_orphan_blobs_managed_snapshots_and_preserves_parent_chain_and_user_snaps() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();
        let cache = BuildCache::open(data_dir).unwrap();

        let blobs_dir = data_dir.join("blobs/sha256");
        std::fs::create_dir_all(&blobs_dir).unwrap();
        let parent_blob_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let orphan_blob_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        std::fs::write(blobs_dir.join(parent_blob_hex), vec![0xAA; 4096]).unwrap();
        std::fs::write(blobs_dir.join(orphan_blob_hex), vec![0xBB; 8192]).unwrap();
        // Hidden staging temp file must never be deleted by orphan blob sweep.
        std::fs::write(blobs_dir.join(".ingest-abc.tmp"), vec![0xCC; 1024]).unwrap();

        // Snapshot chain: warm-child -> builder-parent (which references parent_blob_hex!)
        let snaps_dir = data_dir.join("snapshots");
        let parent_dir = snaps_dir.join("builder-parent0001");
        let child_dir = snaps_dir.join("warm-child000001");
        let orphan_warm = snaps_dir.join("warm-orphan00001");
        let orphan_bldr = snaps_dir.join("builder-orphan01");
        let user_snap = snaps_dir.join("my-custom-snap");
        for d in [
            &parent_dir,
            &child_dir,
            &orphan_warm,
            &orphan_bldr,
            &user_snap,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            parent_dir.join("manifest.json"),
            serde_json::json!({
                "snapshot_id": "builder-parent0001",
                "parent_id": null,
                "disk_artifact": {
                    "base_lower_layers": [
                        format!("/tmp/blobs/sha256/{parent_blob_hex}")
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            child_dir.join("manifest.json"),
            serde_json::json!({
                "snapshot_id": "warm-child000001",
                "parent_id": "builder-parent0001"
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(orphan_warm.join("ram.base"), vec![1u8; 4096]).unwrap();
        std::fs::write(orphan_bldr.join("ram.base"), vec![2u8; 4096]).unwrap();
        std::fs::write(user_snap.join("ram.base"), vec![3u8; 4096]).unwrap();

        let protected_snaps = HashSet::from(["warm-child000001".to_string()]);
        let req = BuilderPruneRequest {
            all: false,
            keep_storage_bytes: None,
            dry_run: false,
        };
        let (rep, snaps_to_delete) = cache
            .prune(data_dir, &req, &HashSet::new(), &protected_snaps)
            .unwrap();

        // Transitive parent snapshot + its referenced blob MUST be preserved!
        assert!(
            blobs_dir.join(parent_blob_hex).exists(),
            "blob referenced by transitive parent snapshot must survive prune"
        );
        assert!(
            !blobs_dir.join(orphan_blob_hex).exists(),
            "unreferenced orphan blob must be swept"
        );
        assert!(
            blobs_dir.join(".ingest-abc.tmp").exists(),
            "hidden ingest temp file must not be touched"
        );
        assert_eq!(
            snaps_to_delete,
            vec![
                "builder-orphan01".to_string(),
                "warm-orphan00001".to_string()
            ],
            "only unreferenced managed builder-*/warm-* snapshots may be marked for deletion"
        );
        assert!(rep.layers_removed >= 1);
        assert!(rep.bytes_reclaimed >= 8192);
    }

    #[test]
    fn prune_lru_keep_storage_accounts_for_stage_disks_and_adaptive_limits_clamp() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // 500 GiB disk -> 10% = 50 GiB, clamped to 20 GiB max; 90% high / 70% low.
        let lim = compute_adaptive_cache_limits(500 * GIB, 100 * GIB, None).unwrap();
        assert_eq!(lim.capacity_bytes, 20 * GIB);
        assert_eq!(lim.high_watermark_bytes, 18 * GIB);
        assert_eq!(lim.low_watermark_bytes, 14 * GIB);
        assert!(!lim.should_evict(17 * GIB));
        assert!(lim.should_evict(19 * GIB));

        // Low free space guard triggers eviction even when cache is below high watermark.
        let tight = compute_adaptive_cache_limits(500 * GIB, 10 * GIB, None).unwrap();
        assert!(tight.should_evict(2 * GIB));

        // Small 20 GiB disk -> 10% = 2 GiB, clamped up to 4 GiB floor.
        let small = compute_adaptive_cache_limits(20 * GIB, 10 * GIB, None).unwrap();
        assert_eq!(small.capacity_bytes, 4 * GIB);

        // Explicit 0 disables auto-LRU.
        assert!(compute_adaptive_cache_limits(500 * GIB, 100 * GIB, Some(0)).is_none());

        // Dead `run/build-*` cleanup preserves registered `--keep-failed-vm` and non-build VMs.
        let tmp = tempfile::tempdir().unwrap();
        let run_dir = tmp.path().join("run");
        std::fs::create_dir_all(run_dir.join("build-dead0001")).unwrap();
        std::fs::create_dir_all(run_dir.join("build-kept0002")).unwrap();
        std::fs::create_dir_all(run_dir.join("nai-uservm01")).unwrap();
        std::fs::write(run_dir.join("build-dead0001/upper.data"), vec![7u8; 4096]).unwrap();

        let registered = HashSet::from(["build-kept0002".to_string()]);
        let (removed, bytes) = prune_unregistered_build_runs(tmp.path(), &registered, false);
        assert_eq!(removed, 1);
        assert!(bytes > 0);
        assert!(!run_dir.join("build-dead0001").exists());
        assert!(run_dir.join("build-kept0002").exists());
        assert!(run_dir.join("nai-uservm01").exists());
    }
}
