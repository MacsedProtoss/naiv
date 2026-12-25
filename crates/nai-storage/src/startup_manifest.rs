//! Zero-duplication Startup Manifest (v1, aligned with `agentenv` v4) and OCI Manifest storage
//! hints (`org.naios.storage.block-size`, `org.naios.storage.prefetch`,
//! `org.naios.storage.startup-manifest.digest`).
//!
//! - **Recording** (`StartupTraceRecorder`): captures ordered, deduplicated first-touch virtual
//!   byte ranges during a cold boot, coalescing adjacent touches into bounded ranges (zero payload
//!   data stored).
//! - **Prefetch** (`spawn_startup_manifest_prefetch`): downloads the tiny verified manifest once
//!   and drives `MANIFEST_WORKERS` (8) concurrent workers reading through the shared
//!   `LSMTReadOnlyFile` -> `CachedFile` path, populating the exact same cache blocks used by guest
//!   on-demand faults (deduplicated automatically via `FileCacheBackend` single-flight).

use ::overlaybd::virtual_file::VirtualFile;
use anyhow::{bail, ensure, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// OCI Manifest annotation declaring the recommended lazy cache refill block size in bytes
/// (power of two >= 4096, e.g. `"262144"` for APFS rootfs or `"1048576"` for large sequential volumes).
pub const NAI_ANNOTATION_STORAGE_BLOCK_SIZE: &str = "org.naios.storage.block-size";

/// OCI Manifest annotation declaring the recommended prefetch policy (`"on-demand"`,
/// `"startup-manifest"`, or `"background"`).
pub const NAI_ANNOTATION_STORAGE_PREFETCH: &str = "org.naios.storage.prefetch";

/// OCI Manifest annotation naming the SHA-256 digest of the associated Startup Manifest blob
/// (`"sha256:..."`).
pub const NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST: &str =
    "org.naios.storage.startup-manifest.digest";

/// Media type for a Startup Manifest blob uploaded alongside OCI OverlayBD layers.
pub const NAI_STARTUP_MANIFEST_MEDIA_TYPE: &str = "application/vnd.nai.startup-manifest.v1+json";

/// Concurrent worker count for Startup Manifest prefetching (matches `agentenv` `MANIFEST_WORKERS`).
pub const MANIFEST_WORKERS: usize = 8;

/// Recording quantization granularity (16 KiB = Apple Silicon page size & zfile block size).
const TRACE_QUANTUM_BYTES: u64 = 16 * 1024;
/// Maximum coalesced range length per Startup Manifest entry (1 MiB).
const MAX_COALESCED_RANGE_BYTES: u64 = 1024 * 1024;
/// Upper safety cap on recorded trace ranges to bound memory.
const MAX_TRACE_RANGES: usize = 256_000;
/// Maximum allowed `block_size` hint (16 MiB).
const MAX_BLOCK_SIZE_HINT: u64 = 16 * 1024 * 1024;

/// Parsed per-image storage hints from OCI Manifest `annotations`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHints {
    /// Recommended cache refill block size in bytes (validated power of two in `4 KiB..=16 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_size: Option<u64>,
    /// Recommended prefetch policy (`"on-demand"`, `"startup-manifest"`, `"background"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefetch: Option<String>,
    /// Optional SHA-256 digest of the associated Startup Manifest blob (`"sha256:..."`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest_digest: Option<String>,
    /// Resolved HTTP(S) blob URL for fetching `startup_manifest_digest` from the OCI registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest_url: Option<String>,
}

/// Validate a block size hint (must be power of two in `[4096, 16 MiB]`).
pub fn validate_block_size_hint(val: u64) -> Option<u64> {
    if (4096..=MAX_BLOCK_SIZE_HINT).contains(&val) && val.is_power_of_two() {
        Some(val)
    } else {
        None
    }
}

/// Parse a byte size string (`"262144"`, `"256k"`, `"1m"`, `"4M"`) into a validated power-of-two
/// `block_size`.
pub fn parse_block_size_str(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    let val = if let Some(k) = s.strip_suffix("kib").or_else(|| s.strip_suffix('k')) {
        k.trim()
            .parse::<u64>()
            .context("invalid KiB block_size")?
            .saturating_mul(1024)
    } else if let Some(m) = s.strip_suffix("mib").or_else(|| s.strip_suffix('m')) {
        m.trim()
            .parse::<u64>()
            .context("invalid MiB block_size")?
            .saturating_mul(1024 * 1024)
    } else {
        s.parse::<u64>().context("invalid numeric block_size")?
    };
    validate_block_size_hint(val).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid block_size '{raw}' ({val} bytes): must be a power of two between 4096 and {MAX_BLOCK_SIZE_HINT}"
        )
    })
}

/// Resolve whether node-level Startup Manifest prefetch consumption is enabled.
/// Enabled by default; set `NAI_STARTUP_MANIFEST=0|false|no|off` to disable prefetching at runtime
/// (useful for A/B cold-boot benchmarks or emergency rollback).
pub fn startup_manifest_consume_enabled() -> bool {
    match std::env::var("NAI_STARTUP_MANIFEST") {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Resolve the effective `block_size` following the documented precedence:
/// 1. Explicit `NAI_LAZY_BLOCK_SIZE` node environment override (if set & valid)
/// 2. Explicit stack/manifest hint (if present & valid)
/// 3. Node pool default (`node_default`, typically 256 KiB)
pub fn resolve_effective_block_size(manifest_hint: Option<u64>, node_default: u64) -> u64 {
    if let Ok(raw) = std::env::var("NAI_LAZY_BLOCK_SIZE") {
        if let Ok(env_bs) = parse_block_size_str(&raw) {
            return env_bs;
        }
    }
    if let Some(hint) = manifest_hint.and_then(validate_block_size_hint) {
        return hint;
    }
    node_default
}

/// Parse `StorageHints` from an OCI manifest JSON object and its base manifest URL.
pub fn parse_storage_hints_from_oci_manifest(
    manifest: &serde_json::Value,
    blob_base_url: Option<&str>,
) -> StorageHints {
    let mut hints = StorageHints::default();
    let Some(anns) = manifest.get("annotations").and_then(|v| v.as_object()) else {
        return hints;
    };
    if let Some(raw_bs) = anns
        .get(NAI_ANNOTATION_STORAGE_BLOCK_SIZE)
        .and_then(|v| v.as_str())
    {
        if let Ok(bs) = parse_block_size_str(raw_bs) {
            hints.block_size = Some(bs);
        }
    }
    if let Some(pref) = anns
        .get(NAI_ANNOTATION_STORAGE_PREFETCH)
        .and_then(|v| v.as_str())
    {
        let p = pref.trim().to_ascii_lowercase();
        if !p.is_empty() {
            hints.prefetch = Some(p);
        }
    }
    if let Some(dig) = anns
        .get(NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST)
        .and_then(|v| v.as_str())
    {
        let d = dig.trim();
        if d.starts_with("sha256:") && d.len() == 71 {
            hints.startup_manifest_digest = Some(d.to_string());
            if let Some(base) = blob_base_url {
                let trimmed = base.trim_end_matches('/');
                hints.startup_manifest_url = Some(format!("{trimmed}/{d}"));
            }
        }
    }
    hints
}

/// Zero-duplication Startup Manifest storing only the ordered, coalesced first-touch virtual byte
/// ranges observed during cold boot (no redundant layer payload bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupManifestV1 {
    pub schema_version: u32,
    pub virtual_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_size_hint: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layer_digests: Vec<String>,
    /// Ordered `[offset, len]` virtual byte ranges in cold-boot first-touch order.
    pub ranges: Vec<[u64; 2]>,
}

impl StartupManifestV1 {
    pub fn total_covered_bytes(&self) -> u64 {
        self.ranges.iter().map(|r| r[1]).sum()
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).context("serialize StartupManifestV1")
    }

    pub fn from_verified_bytes(bytes: &[u8], expected_sha256: Option<&str>) -> Result<Self> {
        if let Some(exp) = expected_sha256 {
            let actual = format!("sha256:{:x}", Sha256::digest(bytes));
            ensure!(
                actual.eq_ignore_ascii_case(exp.trim()),
                "startup manifest digest mismatch: expected {exp}, got {actual}"
            );
        }
        if bytes.starts_with(b"AENVMF01") {
            let decoded = ::overlaybd::startup_manifest::decode_manifest(bytes)
                .context("decode AENVMF01 binary startup manifest")?;
            let ranges = decoded
                .ranges
                .into_iter()
                .map(|(off, len)| [off, len])
                .collect();
            return Ok(Self {
                schema_version: 1,
                virtual_size: decoded.mem_virtual_size,
                block_size_hint: None,
                layer_digests: Vec::new(),
                ranges,
            });
        }
        let manifest: Self =
            serde_json::from_slice(bytes).context("parse StartupManifestV1 JSON")?;
        ensure!(
            manifest.schema_version == 1,
            "unsupported StartupManifest schema_version {}",
            manifest.schema_version
        );
        for &[off, len] in &manifest.ranges {
            ensure!(
                len > 0 && off.saturating_add(len) <= manifest.virtual_size,
                "invalid StartupManifest range [{off}, +{len}) for virtual_size {}",
                manifest.virtual_size
            );
        }
        Ok(manifest)
    }

    pub fn write_to_file(&self, path: &Path) -> Result<(String, u64)> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = self.to_json_bytes()?;
        let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
        std::fs::write(path, &bytes)
            .with_context(|| format!("write StartupManifest to `{}`", path.display()))?;
        Ok((digest, bytes.len() as u64))
    }
}

/// Lock-free-when-idle first-touch trace recorder attached to a `SharedRoStack`.
pub struct StartupTraceRecorder {
    active: AtomicBool,
    virtual_size: u64,
    inner: Mutex<TraceInner>,
}

struct TraceInner {
    seen_quanta: HashSet<u64>,
    ranges: Vec<[u64; 2]>,
    block_size_hint: Option<u64>,
    layer_digests: Vec<String>,
}

impl StartupTraceRecorder {
    pub fn new(virtual_size: u64) -> Self {
        Self {
            active: AtomicBool::new(false),
            virtual_size,
            inner: Mutex::new(TraceInner {
                seen_quanta: HashSet::new(),
                ranges: Vec::new(),
                block_size_hint: None,
                layer_digests: Vec::new(),
            }),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn start(&self, block_size_hint: Option<u64>, layer_digests: Vec<String>) {
        let mut g = self.inner.lock();
        g.seen_quanta.clear();
        g.ranges.clear();
        g.block_size_hint = block_size_hint;
        g.layer_digests = layer_digests;
        self.active.store(true, Ordering::Release);
    }

    /// Record a guest virtual read `[offset, offset + len)` if tracing is currently active.
    #[inline]
    pub fn record_read(&self, offset: u64, len: usize) {
        if !self.active.load(Ordering::Relaxed) || len == 0 {
            return;
        }
        let end = offset.saturating_add(len as u64).min(self.virtual_size);
        if end <= offset {
            return;
        }
        let start_q = offset / TRACE_QUANTUM_BYTES;
        let end_q = end.div_ceil(TRACE_QUANTUM_BYTES);

        let mut g = self.inner.lock();
        if g.ranges.len() >= MAX_TRACE_RANGES {
            return;
        }
        for q in start_q..end_q {
            if !g.seen_quanta.insert(q) {
                continue;
            }
            let q_off = q * TRACE_QUANTUM_BYTES;
            let q_len = TRACE_QUANTUM_BYTES.min(self.virtual_size.saturating_sub(q_off));
            if q_len == 0 {
                continue;
            }
            if let Some(last) = g.ranges.last_mut() {
                if last[0] + last[1] == q_off && last[1] + q_len <= MAX_COALESCED_RANGE_BYTES {
                    last[1] += q_len;
                    continue;
                }
            }
            g.ranges.push([q_off, q_len]);
        }
    }

    /// Stop tracing and finalize a [`StartupManifestV1`].
    pub fn stop(&self) -> StartupManifestV1 {
        self.active.store(false, Ordering::Release);
        let mut g = self.inner.lock();
        StartupManifestV1 {
            schema_version: 1,
            virtual_size: self.virtual_size,
            block_size_hint: g.block_size_hint,
            layer_digests: std::mem::take(&mut g.layer_digests),
            ranges: std::mem::take(&mut g.ranges),
        }
    }
}

/// Live progress & outcome metrics for an asynchronous Startup Manifest prefetch task.
#[derive(Debug, Default)]
pub struct StartupPrefetchStats {
    pub ranges_total: AtomicUsize,
    pub ranges_done: AtomicUsize,
    pub bytes_prefetched: AtomicU64,
    pub completed: AtomicBool,
}

/// Handle returned when a Startup Manifest prefetch task is spawned. Dropping cancels remaining
/// workers cleanly.
pub struct StartupPrefetchHandle {
    cancel: Arc<AtomicBool>,
    pub stats: Arc<StartupPrefetchStats>,
}

impl StartupPrefetchHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl Drop for StartupPrefetchHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Spawn a `MANIFEST_WORKERS`-way (8) concurrent prefetch task over `ro_file` for every `[offset, len]`
/// in `manifest.ranges`. All reads flow through the shared `LSMTReadOnlyFile` -> `CachedFile`
/// pipeline, filling the exact same cache blocks that guest demand reads use (and automatically
/// deduplicating in-flight misses via `FileCacheBackend` single-flight).
pub fn spawn_startup_manifest_prefetch(
    ro_file: Arc<::overlaybd::index_file::LSMTReadOnlyFile>,
    manifest: StartupManifestV1,
) -> StartupPrefetchHandle {
    let cancel = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(StartupPrefetchStats {
        ranges_total: AtomicUsize::new(manifest.ranges.len()),
        ranges_done: AtomicUsize::new(0),
        bytes_prefetched: AtomicU64::new(0),
        completed: AtomicBool::new(false),
    });

    let cancel_bg = Arc::clone(&cancel);
    let stats_bg = Arc::clone(&stats);

    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(MANIFEST_WORKERS));
        let mut handles = Vec::with_capacity(manifest.ranges.len());

        for [off, len] in manifest.ranges {
            if cancel_bg.load(Ordering::Relaxed) {
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            if cancel_bg.load(Ordering::Relaxed) {
                drop(permit);
                break;
            }
            let file = Arc::clone(&ro_file);
            let st = Arc::clone(&stats_bg);
            let c = Arc::clone(&cancel_bg);
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                if c.load(Ordering::Relaxed) {
                    return;
                }
                let mut scratch = vec![0u8; len as usize];
                if let Ok(n) = file.read_at_into(off, &mut scratch).await {
                    st.bytes_prefetched.fetch_add(n as u64, Ordering::Relaxed);
                }
                st.ranges_done.fetch_add(1, Ordering::Relaxed);
            }));
        }

        for h in handles {
            let _ = h.await;
        }
        stats_bg.completed.store(true, Ordering::Release);
        tracing::info!(
            ranges_done = stats_bg.ranges_done.load(Ordering::Relaxed),
            ranges_total = stats_bg.ranges_total.load(Ordering::Relaxed),
            bytes_prefetched = stats_bg.bytes_prefetched.load(Ordering::Relaxed),
            "startup manifest prefetch finished"
        );
    });

    StartupPrefetchHandle { cancel, stats }
}

/// Load a `StartupManifestV1` from either a local file path or an HTTP(S) URL (with optional
/// Bearer/Basic auth header and mandatory SHA-256 verification when `expected_sha256` is given).
pub async fn fetch_startup_manifest(
    location: &str,
    expected_sha256: Option<&str>,
    auth_header: Option<&str>,
) -> Result<StartupManifestV1> {
    let trimmed = location.trim();
    let bytes = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        let mut req = client.get(trimmed);
        if let Some(auth) = auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("fetch startup manifest `{trimmed}`"))?;
        if !resp.status().is_success() {
            bail!(
                "GET startup manifest `{trimmed}` returned {}",
                resp.status()
            );
        }
        resp.bytes().await?.to_vec()
    } else {
        tokio::fs::read(trimmed)
            .await
            .with_context(|| format!("read local startup manifest `{trimmed}`"))?
    };
    StartupManifestV1::from_verified_bytes(&bytes, expected_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_storage_hints_and_block_size_precedence() {
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "annotations": {
                "org.naios.storage.block-size": "1m",
                "org.naios.storage.prefetch": "startup-manifest",
                "org.naios.storage.startup-manifest.digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        });
        let hints = parse_storage_hints_from_oci_manifest(
            &manifest,
            Some("http://127.0.0.1:5000/v2/nai/app/blobs"),
        );
        assert_eq!(hints.block_size, Some(1024 * 1024));
        assert_eq!(hints.prefetch.as_deref(), Some("startup-manifest"));
        assert_eq!(
            hints.startup_manifest_url.as_deref(),
            Some("http://127.0.0.1:5000/v2/nai/app/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            resolve_effective_block_size(hints.block_size, 262_144),
            1024 * 1024
        );
        assert_eq!(resolve_effective_block_size(None, 262_144), 262_144);
        assert!(parse_block_size_str("300k").is_err()); // not power of two
    }

    #[test]
    fn trace_recorder_dedups_coalesces_and_roundtrips_manifest() {
        let rec = StartupTraceRecorder::new(64 * 1024 * 1024);
        assert!(!rec.is_active());
        rec.record_read(0, 4096); // ignored while inactive

        rec.start(Some(262_144), vec!["sha256:base".into()]);
        rec.record_read(0, 16 * 1024);
        rec.record_read(16 * 1024, 16 * 1024); // adjacent -> coalesces into [0, 32 KiB]
        rec.record_read(4096, 4096); // duplicate -> ignored
        rec.record_read(4 * 1024 * 1024, 32 * 1024); // disjoint -> second range
        let manifest = rec.stop();
        assert!(!rec.is_active());
        assert_eq!(
            manifest.ranges,
            vec![[0, 32 * 1024], [4 * 1024 * 1024, 32 * 1024]]
        );
        assert_eq!(manifest.total_covered_bytes(), 64 * 1024);

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("startup-manifest.json");
        let (digest, _sz) = manifest.write_to_file(&path).unwrap();
        let raw = std::fs::read(&path).unwrap();
        let decoded = StartupManifestV1::from_verified_bytes(&raw, Some(&digest)).unwrap();
        assert_eq!(decoded, manifest);
        // Digest mismatch rejected!
        assert!(StartupManifestV1::from_verified_bytes(
            &raw,
            Some("sha256:0000000000000000000000000000000000000000000000000000000000000000")
        )
        .is_err());
    }
}
