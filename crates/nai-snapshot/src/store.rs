//! Snapshot artifact layout, `vmstate.bin` serialization, `Sealed`/`Committed` dual-publish
//! durability state machine, and crash-safe GC.

use crate::lease::{GcExclusiveLock, SnapshotLeaseSet, LEASE_FILENAME};
use crate::mach_mem::{CanonicalMemory, ComposeOptions, GuestFreeBitmap, MemoryLayerSpec};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::DeviceStates;
use nai_hvf::VcpuState;
use nai_protocol::{GcReport, SnapshotCommitMode, SnapshotManifest};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const VMSTATE_MAGIC: &[u8; 8] = b"NAIVMS01";

/// Deterministic hypervisor + device state saved in `vmstate.bin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmStateBlob {
    pub vcpus: Vec<VcpuState>,
    pub gic_state: Vec<u8>,
    pub devices: DeviceStates,
    pub virtual_timer_offset: u64,
    /// Host `mach_absolute_time()` ticks (the 24 MHz Apple Hypervisor.framework base clock for
    /// `hv_vcpu_set_vtimer_offset`, where `guest CNTVCT_EL0 = mach_absolute_time() - vtimer_offset`)
    /// captured when all vCPUs were paused for this snapshot. On restore, each vCPU's `vtimer_offset`
    /// is shifted by `now_mach_absolute_time.wrapping_sub(saved_host_cntpct)` so guest `CNTVCT_EL0`
    /// resumes seamlessly across both host sleep/wake and host reboots without ever jumping backwards.
    /// The JSON field name `saved_host_cntpct` is preserved for on-disk backward compatibility.
    #[serde(default)]
    pub saved_host_cntpct: u64,
    /// Optional guest XNU real-time free-page bitmap (`_vm_pages_free_masks`) registered via
    /// `HVC #0x4e42` op 5 so forked VMs inherit zero-STW free-page pruning on future snapshots.
    #[serde(default)]
    pub guest_free_bitmap: Option<GuestFreeBitmap>,
    /// Monotonic host NAT inbound ephemeral source-port cursor (`40000..=60000`) saved at snapshot
    /// time so COW-forked VMs continue monotonically and never collide with guest `TIME_WAIT` sockets.
    #[serde(default)]
    pub nat_next_ephemeral_port: Option<u16>,
}

impl VmStateBlob {
    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        let payload = serde_json::to_vec_pretty(self)?;
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        f.write_all(VMSTATE_MAGIC)?;
        f.write_all(&(payload.len() as u64).to_le_bytes())?;
        f.write_all(&payload)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn read_from_file(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("read vmstate {}", path.display()))?;
        ensure!(
            bytes.len() >= 16 && &bytes[0..8] == VMSTATE_MAGIC,
            "invalid vmstate.bin magic"
        );
        let len = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
        ensure!(bytes.len() - 16 == len, "invalid vmstate.bin length");
        let blob: Self = serde_json::from_slice(&bytes[16..16 + len])?;
        Ok(blob)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotPublishState {
    pub mode: SnapshotCommitMode,
    pub published_at_unix: u64,
    // Keep the on-disk key for compatibility. Older non-warm snapshots have no inventory.
    #[serde(
        rename = "warm_files",
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    files: std::collections::BTreeMap<String, (u64, Option<String>)>,
}

/// Manages snapshot directories under `<data_root>/snapshots/<snapshot_id>/`.
pub struct SnapshotStore {
    root: PathBuf,
}

impl SnapshotStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn snapshot_dir(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    fn validate_id(id: &str) -> Result<()> {
        ensure!(
            Path::new(id).file_name() == Some(std::ffi::OsStr::new(id)),
            "invalid snapshot id {id:?}"
        );
        Ok(())
    }

    fn validate_artifact_rel_path(rel: &str) -> Result<()> {
        let mut count = 0usize;
        for seg in rel.split('/') {
            count += 1;
            ensure!(
                count <= 2,
                "snapshot artifact path {rel:?} exceeds max nesting depth"
            );
            Self::validate_id(seg).with_context(|| format!("invalid artifact path {rel:?}"))?;
        }
        ensure!(count >= 1, "empty artifact path");
        Ok(())
    }

    /// Only the writer that successfully created the directory may clean it up.
    pub fn write_new<T>(&self, id: &str, write: impl FnOnce() -> Result<T>) -> Result<T> {
        Self::validate_id(id)?;
        let dir = self.snapshot_dir(id);
        fs::create_dir(&dir).with_context(|| format!("reserve snapshot {id}"))?;
        let result =
            SnapshotLeaseSet::acquire_shared(std::slice::from_ref(&dir)).and_then(|_lease| write());
        if result.is_err() {
            let _ = fs::remove_dir_all(&dir);
        }
        result
    }

    /// Atomically reserve `<root>/<id>`, hold a shared `lease.lock` across the entire capture,
    /// `Sealed` publication, and optional `Committed` promotion lifecycle, and remove the
    /// directory only if `Sealed` publication has not yet succeeded.
    pub fn create_snapshot(
        &self,
        id: &str,
        mode: SnapshotCommitMode,
        capture: impl FnOnce(&Path) -> Result<SnapshotManifest>,
    ) -> Result<SnapshotManifest> {
        Self::validate_id(id)?;
        let dir = self.snapshot_dir(id);
        fs::create_dir(&dir).with_context(|| format!("reserve snapshot {id}"))?;
        let lease = match SnapshotLeaseSet::acquire_shared(std::slice::from_ref(&dir)) {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(e);
            }
        };

        let sealed = (|| -> Result<SnapshotManifest> {
            let mut manifest = capture(&dir)?;
            ensure!(manifest.snapshot_id == id, "snapshot id mismatch");
            manifest.commit_state = SnapshotCommitMode::Sealed;
            manifest.durable = false;
            manifest.published = true;
            self.publish_snapshot_inner(&manifest, SnapshotCommitMode::Sealed, false)?;
            Ok(manifest)
        })();

        let sealed_manifest = match sealed {
            Ok(m) => m,
            Err(e) => {
                drop(lease);
                let _ = fs::remove_dir_all(&dir);
                return Err(e);
            }
        };

        if mode == SnapshotCommitMode::Committed {
            let promoted = self.promote_snapshot_under_lease(id);
            drop(lease);
            return promoted;
        }
        drop(lease);
        Ok(sealed_manifest)
    }

    /// Write `manifest.json` and atomically publish `state.json` (`Sealed` or `Committed`).
    /// For `Committed`, issues `F_FULLFSYNC` on all artifact files and directories and propagates
    /// any sync I/O failure.
    pub fn publish_snapshot(
        &self,
        manifest: &SnapshotManifest,
        mode: SnapshotCommitMode,
    ) -> Result<PathBuf> {
        self.publish_snapshot_inner(manifest, mode, true)
    }

    fn publish_snapshot_inner(
        &self,
        manifest: &SnapshotManifest,
        mode: SnapshotCommitMode,
        allow_create_dir: bool,
    ) -> Result<PathBuf> {
        Self::validate_id(&manifest.snapshot_id)?;
        let dir = self.snapshot_dir(&manifest.snapshot_id);
        if allow_create_dir && !dir.exists() {
            fs::create_dir_all(&dir)?;
        }
        ensure_real_dir(&dir)?;

        let tree = enumerate_snapshot_artifacts(&dir)?;
        if !allow_create_dir || mode == SnapshotCommitMode::Committed {
            validate_manifest_artifacts(manifest, &tree)?;
        } else {
            manifest_snapshot_relative_paths(manifest)?;
        }

        if mode == SnapshotCommitMode::Committed {
            for (_, path, _) in &tree.files {
                let f = File::open(path)
                    .with_context(|| format!("open snapshot artifact {}", path.display()))?;
                full_fsync_file(&f)
                    .with_context(|| format!("sync snapshot artifact {}", path.display()))?;
            }
            for subdir in &tree.subdirs {
                sync_dir(subdir)?;
            }
        }

        // Record every captured file, including device state not named by the manifest.
        let mut files = std::collections::BTreeMap::new();
        for (rel, path, meta) in &tree.files {
            let digest = if manifest.warm_version.is_some()
                && should_digest_warm_artifact(manifest, rel, meta.len())
            {
                Some(artifact_digest(path)?)
            } else {
                None
            };
            files.insert(rel.clone(), (meta.len(), digest));
        }
        let state = SnapshotPublishState {
            files,
            mode,
            published_at_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };

        let manifest_tmp = dir.join("manifest.json.tmp");
        let manifest_path = dir.join("manifest.json");
        write_and_sync_file(
            &manifest_tmp,
            &serde_json::to_vec_pretty(manifest)?,
            mode == SnapshotCommitMode::Committed,
        )?;

        let state_tmp = dir.join("state.json.tmp");
        let state_path = dir.join("state.json");
        write_and_sync_file(
            &state_tmp,
            &serde_json::to_vec_pretty(&state)?,
            mode == SnapshotCommitMode::Committed,
        )?;

        fs::rename(&manifest_tmp, &manifest_path)?;
        fs::rename(&state_tmp, &state_path)?;
        if mode == SnapshotCommitMode::Committed {
            sync_dir(&dir)?;
        }
        Ok(dir)
    }

    /// A transient I/O error is not evidence of corruption. Only invalidate
    /// missing or changed files. Never scan sparse RAM on the launch path.
    pub fn warm_files_intact(
        &self,
        manifest: &SnapshotManifest,
        verify_state: bool,
    ) -> Result<bool> {
        let id = &manifest.snapshot_id;
        Self::validate_id(id)?;
        let snap_dir = self.snapshot_dir(id);
        match fs::symlink_metadata(&snap_dir) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        let state = match self.load_publish_state(id) {
            Ok(state) => state,
            Err(e) if e.is::<serde_json::Error>() => return Ok(false),
            Err(e) => return Err(e),
        };
        for required in manifest_snapshot_relative_paths(manifest)? {
            if !state.files.contains_key(required) {
                return Ok(false);
            }
        }
        if manifest.vmstate_file == "vmstate.bin" && !state.files.contains_key("regions.bin") {
            return Ok(false);
        }
        for (name, (len, digest)) in state.files {
            let Some((path, meta)) = stat_verified_artifact(&snap_dir, &name)? else {
                return Ok(false);
            };
            if meta.len() != len {
                return Ok(false);
            }
            if verify_state {
                if let Some(expected) = digest {
                    if artifact_digest(&path)? != expected {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    /// Read manifest of a published snapshot (`state.json` must exist).
    pub fn load_manifest(&self, id: &str) -> Result<SnapshotManifest> {
        let (manifest, _, _) = self.load_snapshot(id)?;
        manifest_snapshot_relative_paths(&manifest)?;
        Ok(manifest)
    }

    fn load_snapshot(
        &self,
        id: &str,
    ) -> Result<(SnapshotManifest, SnapshotPublishState, SnapshotArtifactTree)> {
        Self::validate_id(id)?;
        let dir = self.snapshot_dir(id);
        ensure_real_dir(&dir)?;
        let tree = enumerate_snapshot_artifacts(&dir)?;
        let state = self.load_publish_state(id)?;
        tree.check_inventory(&state)?;
        let bytes = fs::read(dir.join("manifest.json"))?;
        let manifest: SnapshotManifest = serde_json::from_slice(&bytes)?;
        ensure!(manifest.snapshot_id == id, "snapshot id mismatch");
        Ok((manifest, state, tree))
    }

    /// List all published snapshots.
    pub fn list_published(&self) -> Result<Vec<SnapshotManifest>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            if dir.join("state.json").exists() && dir.join("manifest.json").exists() {
                if let Ok(bytes) = fs::read(dir.join("manifest.json")) {
                    if let Ok(m) = serde_json::from_slice::<SnapshotManifest>(&bytes) {
                        out.push(m);
                    }
                }
            }
        }
        out.sort_by_key(|m| m.created_at_unix_ms);
        Ok(out)
    }

    /// Resolve the ancestor chain from root base snapshot (index 0) down to `target_id`.
    pub fn resolve_ancestor_chain(&self, target_id: &str) -> Result<Vec<SnapshotManifest>> {
        let mut chain = Vec::new();
        let mut cur = Some(target_id.to_string());
        let mut seen = HashSet::new();
        while let Some(id) = cur {
            if !seen.insert(id.clone()) {
                bail!("cycle detected in snapshot ancestor chain at {id}");
            }
            let m = self.load_manifest(&id)?;
            ensure!(
                m.schema_version == nai_protocol::SNAPSHOT_SCHEMA_VERSION,
                "snapshot '{id}' has incompatible schema {}, expected {} with frozen PCI topology",
                m.schema_version,
                nai_protocol::SNAPSHOT_SCHEMA_VERSION
            );
            cur = m.parent_id.clone();
            chain.push(m);
        }
        chain.reverse();
        ensure!(
            chain.len() <= nai_protocol::MAX_SNAPSHOT_LAYERS,
            "snapshot ancestor chain depth {} exceeds {}",
            chain.len(),
            nai_protocol::MAX_SNAPSHOT_LAYERS
        );
        Ok(chain)
    }

    /// Acquire shared `flock` leases across the entire ancestor chain of `target_id`.
    pub fn acquire_chain_leases(
        &self,
        target_id: &str,
    ) -> Result<(Vec<SnapshotManifest>, SnapshotLeaseSet)> {
        let chain = self.resolve_ancestor_chain(target_id)?;
        let dirs: Vec<PathBuf> = chain
            .iter()
            .map(|m| self.snapshot_dir(&m.snapshot_id))
            .collect();
        let leases = SnapshotLeaseSet::acquire_shared(&dirs)?;
        Ok((chain, leases))
    }

    fn collect_layer_specs(
        &self,
        chain: &[SnapshotManifest],
    ) -> Result<(u64, Vec<MemoryLayerSpec>)> {
        ensure!(!chain.is_empty(), "empty snapshot chain");
        // A cold restart keeps the disk parent but starts a new RAM base.
        let base = chain
            .iter()
            .rposition(|m| m.ram_file == "ram.base")
            .context("missing RAM base")?;
        let ram_size = chain[base].memory_bytes;
        let mut specs = Vec::with_capacity(chain.len() - base);
        for m in &chain[base..] {
            ensure!(
                m.memory_bytes == ram_size,
                "snapshot '{}' memory_bytes {} != base {}",
                m.snapshot_id,
                m.memory_bytes,
                ram_size
            );
            let dir = self.snapshot_dir(&m.snapshot_id);
            let ranges = dir.join("ram.ranges");
            ensure!(
                matches!(m.ram_file.as_str(), "ram.base" | "ram.delta"),
                "invalid RAM layer"
            );
            let data_path = dir.join(&m.ram_file);
            ensure!(
                data_path.is_file(),
                "missing RAM layer {}",
                data_path.display()
            );
            ensure!(
                ranges.exists(),
                "snapshot {} missing ram.ranges for {}",
                m.snapshot_id,
                data_path.display()
            );
            specs.push(MemoryLayerSpec {
                data_path,
                ranges_path: ranges,
            });
        }
        Ok((ram_size, specs))
    }

    /// Validate all manifests, range tables, and backing RAM files in `chain` without
    /// allocating a Mach VM arena or remapping pages, returning the chain's `memory_bytes`.
    pub fn validate_memory_chain(&self, chain: &[SnapshotManifest]) -> Result<u64> {
        let (ram_size, specs) = self.collect_layer_specs(chain)?;
        CanonicalMemory::validate_layers(ram_size, &specs)?;
        Ok(ram_size)
    }

    /// Compose canonical HVA RAM from a snapshot chain's `ram.base` + `ram.delta`/`ram.ranges` files.
    pub fn compose_memory(
        &self,
        guest_base: u64,
        chain: &[SnapshotManifest],
    ) -> Result<CanonicalMemory> {
        self.compose_memory_with_options(guest_base, chain, ComposeOptions::default())
    }

    pub fn compose_memory_with_options(
        &self,
        guest_base: u64,
        chain: &[SnapshotManifest],
        options: ComposeOptions,
    ) -> Result<CanonicalMemory> {
        let (ram_size, specs) = self.collect_layer_specs(chain)?;
        CanonicalMemory::compose_from_layers_with_options(guest_base, ram_size, &specs, options)
    }

    /// Compute total on-disk bytes of a snapshot directory (0 if missing).
    pub fn snapshot_dir_size(&self, id: &str) -> u64 {
        dir_size(&self.snapshot_dir(id))
    }

    /// Return `true` if a live VM currently holds a shared `flock` lease on snapshot `id`.
    pub fn is_leased(&self, id: &str) -> Result<bool> {
        let dir = self.snapshot_dir(id);
        if !dir.is_dir() {
            return Ok(false);
        }
        Ok(GcExclusiveLock::try_acquire(&dir)?.is_none())
    }

    /// Read `state.json` publish metadata for snapshot `id`.
    pub fn load_publish_state(&self, id: &str) -> Result<SnapshotPublishState> {
        Self::validate_id(id)?;
        let dir = self.snapshot_dir(id);
        let bytes = fs::read(dir.join("state.json"))
            .with_context(|| format!("read state.json for snapshot '{id}'"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Upgrade a `Sealed` snapshot to durable `Committed` state:
    /// holds a shared `lease.lock` across the entire promotion so concurrent GC cannot reclaim
    /// the snapshot while SHA-256 digests and `F_FULLFSYNC` run, verifies both `manifest.json`
    /// and `state.json`, and atomically re-publishes without recreating deleted directories.
    pub fn promote_snapshot(&self, id: &str) -> Result<SnapshotManifest> {
        Self::validate_id(id)?;
        let dir = self.snapshot_dir(id);
        ensure_real_dir(&dir)?;
        let _lease = SnapshotLeaseSet::acquire_shared(std::slice::from_ref(&dir))?;
        self.promote_snapshot_under_lease(id)
    }

    fn promote_snapshot_under_lease(&self, id: &str) -> Result<SnapshotManifest> {
        let dir = self.snapshot_dir(id);
        let _promote_lock = acquire_promote_lock(&dir)?;
        let (mut manifest, state, tree) = self.load_snapshot(id)?;
        validate_manifest_artifacts(&manifest, &tree)?;
        if manifest.commit_state == SnapshotCommitMode::Committed
            && manifest.durable
            && state.mode == SnapshotCommitMode::Committed
        {
            sync_dir(&dir)?;
            return Ok(manifest);
        }

        if manifest.warm_version.is_some() {
            ensure!(
                self.warm_files_intact(&manifest, true)?,
                "cannot promote a damaged warm snapshot"
            );
        }
        let mut digests = std::collections::BTreeMap::new();
        for (rel, path, _) in tree.files {
            let hex = artifact_digest(&path)?;
            if let Some(prev) = manifest.sha256_digests.get(&rel) {
                ensure!(
                    prev == &hex,
                    "snapshot '{id}' artifact '{rel}' failed SHA-256 verification (expected {prev}, got {hex})"
                );
            }
            digests.insert(rel, hex);
        }

        manifest.sha256_digests = digests;
        manifest.commit_state = SnapshotCommitMode::Committed;
        manifest.durable = true;
        manifest.published = true;
        self.publish_snapshot_inner(&manifest, SnapshotCommitMode::Committed, false)?;
        Ok(manifest)
    }

    /// Delete a single snapshot directory safely:
    /// - Refuses if the snapshot does not exist.
    /// - Refuses if another published snapshot depends on it as `parent_id`.
    /// - Acquires `flock(LOCK_EX | LOCK_NB)` before deleting so live leased VMs are never broken.
    ///
    /// Returns the number of reclaimed bytes.
    pub fn delete_snapshot(&self, id: &str) -> Result<u64> {
        Self::validate_id(id)?;
        let dir = self.snapshot_dir(id);
        if !dir.is_dir() {
            bail!("unknown snapshot '{id}'");
        }

        // Check if any published snapshot lists `id` as its parent.
        let mut children = Vec::new();
        for m in self.list_published()? {
            if m.parent_id.as_deref() == Some(id) {
                children.push(m.snapshot_id);
            }
        }
        if !children.is_empty() {
            children.sort();
            bail!(
                "snapshot '{id}' is referenced by child snapshot(s): {}",
                children.join(", ")
            );
        }

        let Some(_lock) = GcExclusiveLock::try_acquire(&dir)? else {
            bail!("snapshot '{id}' is currently leased by a running VM");
        };

        let bytes = dir_size(&dir);
        fs::remove_dir_all(&dir)
            .with_context(|| format!("remove snapshot directory {}", dir.display()))?;
        Ok(bytes)
    }

    /// Run crash-safe GC:
    /// 1. Removes incomplete snapshots (no `state.json`) whose `lease.lock` is unlocked.
    /// 2. Removes unpinned snapshots with no live leases (`LOCK_EX | LOCK_NB`) and no children.
    ///
    /// `pinned_ids` contains snapshots explicitly protected (e.g., named/retained snapshots).
    pub fn run_gc(&self, pinned_ids: &HashSet<String>) -> Result<GcReport> {
        self.run_gc_with_options(pinned_ids, false)
    }

    /// Run crash-safe GC with optional `dry_run` mode (reports candidates without deleting).
    pub fn run_gc_with_options(
        &self,
        pinned_ids: &HashSet<String>,
        dry_run: bool,
    ) -> Result<GcReport> {
        let mut report = GcReport {
            dry_run,
            ..Default::default()
        };

        // Discover all snapshot directories and parent->children relationships
        let mut all_dirs: Vec<(String, PathBuf, bool)> = Vec::new();
        let mut child_counts: HashMap<String, usize> = HashMap::new();

        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            let id = entry.file_name().to_string_lossy().to_string();
            let complete = dir.join("state.json").exists() && dir.join("manifest.json").exists();
            if complete {
                if let Ok(bytes) = fs::read(dir.join("manifest.json")) {
                    if let Ok(m) = serde_json::from_slice::<SnapshotManifest>(&bytes) {
                        if let Some(pid) = m.parent_id {
                            *child_counts.entry(pid).or_insert(0) += 1;
                        }
                    }
                }
            }
            all_dirs.push((id, dir, complete));
        }

        // Remove leaves first (incomplete or unpinned + unreferenced)
        for (id, dir, complete) in all_dirs {
            report.scanned += 1;
            if complete && pinned_ids.contains(&id) {
                continue;
            }
            if complete && child_counts.get(&id).copied().unwrap_or(0) > 0 {
                report.referenced_by_child.push(id);
                continue;
            }
            // Acquire LOCK_EX | LOCK_NB BEFORE re-verifying and deleting
            match GcExclusiveLock::try_acquire(&dir)? {
                None => {
                    report.live_leased.push(id);
                }
                Some(_lock) => {
                    if !complete && dir.join("state.json").is_file() {
                        continue;
                    }
                    let bytes = dir_size(&dir);
                    if !dry_run {
                        fs::remove_dir_all(&dir)?;
                    }
                    report.bytes_reclaimed += bytes;
                    report.reclaimed.push(id);
                }
            }
        }

        Ok(report)
    }
}

const WARM_STATE_DIGEST_MAX_BYTES: u64 = 64 * 1024 * 1024;

struct SnapshotArtifactTree {
    files: Vec<(String, PathBuf, fs::Metadata)>,
    subdirs: Vec<PathBuf>,
}

impl SnapshotArtifactTree {
    fn metadata(&self, rel: &str) -> Option<&fs::Metadata> {
        // enumerate_snapshot_artifacts sorts by relative path.
        self.files
            .binary_search_by(|(name, _, _)| name.as_str().cmp(rel))
            .ok()
            .map(|i| &self.files[i].2)
    }

    fn check_inventory(&self, state: &SnapshotPublishState) -> Result<()> {
        // Older snapshots may have no inventory or only a subset of the files.
        for (rel, (len, _)) in &state.files {
            let meta = self
                .metadata(rel)
                .with_context(|| format!("missing snapshot artifact '{rel}'"))?;
            ensure!(meta.len() == *len, "snapshot artifact '{rel}' changed size");
        }
        Ok(())
    }
}

const PROMOTE_LOCK_FILENAME: &str = "promote.lock";

fn is_snapshot_metadata_file(name: &str) -> bool {
    matches!(
        name,
        "manifest.json"
            | "manifest.json.tmp"
            | "state.json"
            | "state.json.tmp"
            | LEASE_FILENAME
            | PROMOTE_LOCK_FILENAME
    )
}

fn acquire_promote_lock(dir: &Path) -> Result<File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let lock_path = dir.join(PROMOTE_LOCK_FILENAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("open promote lock {}", lock_path.display()))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("flock(LOCK_EX) failed on {}", lock_path.display()));
    }
    let fd_meta = file
        .metadata()
        .with_context(|| format!("fstat promote lock {}", lock_path.display()))?;
    let path_meta = fs::symlink_metadata(&lock_path)
        .with_context(|| format!("promote lock vanished {}", lock_path.display()))?;
    ensure!(
        path_meta.file_type().is_file()
            && fd_meta.dev() == path_meta.dev()
            && fd_meta.ino() == path_meta.ino(),
        "promote lock {} was unlinked or replaced concurrently",
        lock_path.display()
    );
    Ok(file)
}

/// External OverlayBD blobs are dependencies, not files owned by the snapshot.
fn manifest_snapshot_relative_paths(manifest: &SnapshotManifest) -> Result<Vec<&str>> {
    let mut paths = vec![manifest.vmstate_file.as_str(), manifest.ram_file.as_str()];
    paths.extend(manifest.ranges_file.as_deref());
    paths.extend(manifest.aux_file.as_deref());
    for disk in std::iter::once(&manifest.disk_artifact)
        .chain(manifest.data_disks.iter().map(|d| &d.disk_artifact))
    {
        let path = Path::new(&disk.relative_path);
        if path.is_absolute() {
            ensure!(
                disk.backend == nai_protocol::DiskBackendKind::OverlayBd,
                "only OverlayBD blobs may be external"
            );
            let meta = fs::symlink_metadata(path)
                .with_context(|| format!("inspect external disk blob {}", path.display()))?;
            ensure!(
                meta.is_file(),
                "invalid external disk blob {}",
                path.display()
            );
        } else {
            paths.push(disk.relative_path.as_str());
        }
    }
    for rel in &paths {
        SnapshotStore::validate_artifact_rel_path(rel)?;
        ensure!(
            !is_snapshot_metadata_file(rel),
            "reserved artifact name {rel:?}"
        );
    }
    Ok(paths)
}

fn validate_manifest_artifacts(
    manifest: &SnapshotManifest,
    tree: &SnapshotArtifactTree,
) -> Result<()> {
    for rel in manifest_snapshot_relative_paths(manifest)? {
        ensure!(
            tree.metadata(rel).is_some(),
            "snapshot '{}' is missing required artifact '{}'",
            manifest.snapshot_id,
            rel
        );
    }
    Ok(())
}

/// Compute SHA-256 digests during warm publish for bounded state/metadata artifacts while
/// skipping bulk memory/disk/aux images referenced by `manifest` (verified in O(1) by byte size,
/// and hashed in full only upon `Committed` promotion).
fn should_digest_warm_artifact(manifest: &SnapshotManifest, rel: &str, len: u64) -> bool {
    if len > WARM_STATE_DIGEST_MAX_BYTES {
        return false;
    }
    if rel == manifest.ram_file
        || rel == manifest.disk_artifact.relative_path
        || manifest.aux_file.as_deref() == Some(rel)
        || manifest
            .data_disks
            .iter()
            .any(|d| d.disk_artifact.relative_path == rel)
    {
        return false;
    }
    true
}

/// Bounded (<= 2 levels) directory traversal rejecting symlinks, special files, and path escapes.
fn enumerate_snapshot_artifacts(dir: &Path) -> Result<SnapshotArtifactTree> {
    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        ensure!(
            !ft.is_symlink(),
            "symlink is not allowed in snapshot directory: {}",
            entry.path().display()
        );
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid snapshot artifact name"))?;
        if is_snapshot_metadata_file(&name) {
            ensure!(ft.is_file(), "invalid snapshot metadata file {name:?}");
            continue;
        }
        SnapshotStore::validate_id(&name)?;
        let path = entry.path();
        if ft.is_file() {
            files.push((name, path, entry.metadata()?));
        } else if ft.is_dir() {
            for sub in fs::read_dir(&path)? {
                let sub = sub?;
                let sub_ft = sub.file_type()?;
                ensure!(
                    !sub_ft.is_symlink() && sub_ft.is_file(),
                    "non-regular entry is not allowed in snapshot subdirectory: {}",
                    sub.path().display()
                );
                let sub_name = sub
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid snapshot artifact name"))?;
                SnapshotStore::validate_id(&sub_name)?;
                files.push((format!("{name}/{sub_name}"), sub.path(), sub.metadata()?));
            }
            subdirs.push(path);
        } else {
            bail!(
                "unsupported special file in snapshot directory: {}",
                path.display()
            );
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    subdirs.sort();
    Ok(SnapshotArtifactTree { files, subdirs })
}

fn artifact_digest(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    std::io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                if md.is_file() {
                    total += md.len();
                } else if md.is_dir() {
                    total += dir_size(&e.path());
                }
            }
        }
    }
    total
}

fn ensure_real_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("inspect snapshot directory {}", dir.display()))?;
    ensure!(
        meta.file_type().is_dir(),
        "snapshot directory is not a real directory: {}",
        dir.display()
    );
    Ok(())
}

/// Resolve and stat a snapshot artifact relative path (1..=2 segments), rejecting symlinks on
/// every intermediate directory and the final file. Returns `Ok(None)` if missing or
/// non-regular/symlink, and `Err` only on transient I/O errors.
fn stat_verified_artifact(snap_dir: &Path, rel: &str) -> Result<Option<(PathBuf, fs::Metadata)>> {
    if SnapshotStore::validate_artifact_rel_path(rel).is_err() {
        return Ok(None);
    }
    let mut cur = snap_dir.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(seg) = parts.next() {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if parts.peek().is_some() {
            if !meta.file_type().is_dir() {
                return Ok(None);
            }
        } else if meta.file_type().is_file() {
            return Ok(Some((cur, meta)));
        } else {
            return Ok(None);
        }
    }
    Ok(None)
}

fn write_and_sync_file(path: &Path, bytes: &[u8], durable: bool) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    if durable {
        full_fsync_file(&f).with_context(|| format!("sync {}", path.display()))?;
    }
    Ok(())
}

fn full_fsync_file(file: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) {
            return Err(err).context("fcntl(F_FULLFSYNC) failed");
        }
    }
    file.sync_all()?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    let d = File::open(dir).with_context(|| format!("open directory {}", dir.display()))?;
    match full_fsync_file(&d) {
        Ok(()) => Ok(()),
        Err(e) => {
            let code = e
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error);
            if matches!(code, Some(libc::ENOTSUP | libc::EINVAL | libc::EBADF)) {
                Ok(())
            } else {
                Err(e).with_context(|| format!("sync directory {}", dir.display()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{Devices, DiskBackendKind, DiskSnapshotArtifact};
    use std::collections::BTreeMap;

    #[test]
    fn failed_writers_cannot_damage_an_existing_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path()).unwrap();
        for id in ["", ".", "..", "../escape", "/tmp", "nested/path"] {
            assert!(store.write_new(id, || Ok(())).is_err());
        }
        let path = store.snapshot_dir("a").join("ram.base");
        assert!(store
            .write_new("a", || -> Result<()> {
                fs::write(&path, b"invalid")?;
                anyhow::bail!("capture failed")
            })
            .is_err());
        assert!(!store.snapshot_dir("a").exists());
        store
            .write_new("a", || {
                fs::write(&path, b"original")?;
                assert!(store.is_leased("a")?);
                Ok(())
            })
            .unwrap();
        assert!(store
            .write_new("a", || {
                fs::write(&path, b"replacement")?;
                Ok(())
            })
            .is_err());
        assert_eq!(fs::read(path).unwrap(), b"original");
    }

    #[test]
    fn non_warm_inventory_survives_promotion_and_rejects_lost_device_state() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = SnapshotStore::new(tmp.path())?;
        let mut m = sample_manifest("live", None);
        m.vmstate_file = "devices/cpu.bin".into();
        store.create_snapshot("live", SnapshotCommitMode::Sealed, |dir| {
            fs::create_dir(dir.join("devices"))?;
            for name in ["devices/cpu.bin", "devices/pci.bin", "ram.base", "disk.obd"] {
                fs::write(dir.join(name), b"state")?;
            }
            Ok(m)
        })?;
        let dir = store.snapshot_dir("live");
        let pci = dir.join("devices/pci.bin");
        let state = store.load_publish_state("live")?;
        assert_eq!(state.files["devices/pci.bin"], (5, None));
        fs::remove_file(&pci)?;
        assert!(store.promote_snapshot("live").is_err());
        assert!(store.resolve_ancestor_chain("live").is_err());
        fs::write(&pci, b"cut")?;
        assert!(store.promote_snapshot("live").is_err());
        assert_eq!(
            store.load_publish_state("live")?.mode,
            SnapshotCommitMode::Sealed
        );
        fs::write(&pci, b"state")?;
        let promoted = store.promote_snapshot("live")?;
        assert!(promoted.sha256_digests.contains_key("devices/pci.bin"));
        fs::remove_file(&pci)?;
        assert!(store.promote_snapshot("live").is_err());
        Ok(())
    }

    #[test]
    fn restore_checks_manifest_paths_and_external_blob_dependencies() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = SnapshotStore::new(tmp.path().join("snapshots"))?;
        let mut m = sample_manifest("paths", None);
        let blob = tmp.path().join("layer.obd");
        m.disk_artifact.relative_path = blob.display().to_string();
        assert!(store
            .publish_snapshot(&m, SnapshotCommitMode::Sealed)
            .is_err());
        fs::write(&blob, b"external")?;
        let dir = store.snapshot_dir("paths");
        fs::write(dir.join("ram.base"), b"ram")?;
        fs::write(dir.join("vmstate.bin"), b"state")?;
        store.publish_snapshot(&m, SnapshotCommitMode::Sealed)?;
        let committed = store.promote_snapshot("paths")?;
        assert!(!committed
            .sha256_digests
            .contains_key(&m.disk_artifact.relative_path));
        store.resolve_ancestor_chain("paths")?;
        fs::remove_file(&blob)?;
        assert!(store.load_manifest("paths").is_err());
        fs::write(&blob, b"external")?;
        for bad in ["", "../layer.obd", "nested/../disk", "lease.lock"] {
            m.disk_artifact.relative_path = bad.into();
            fs::write(dir.join("manifest.json"), serde_json::to_vec(&m)?)?;
            assert!(store.resolve_ancestor_chain("paths").is_err(), "{bad}");
        }
        m.disk_artifact.relative_path = blob.display().to_string();
        m.disk_artifact.backend = DiskBackendKind::RawApfs;
        assert!(store
            .publish_snapshot(&m, SnapshotCommitMode::Sealed)
            .is_err());
        Ok(())
    }

    #[test]
    fn legacy_non_warm_state_without_inventory_can_be_promoted() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = SnapshotStore::new(tmp.path())?;
        let manifest = sample_manifest("legacy", None);
        let dir = store.snapshot_dir("legacy");
        fs::create_dir(&dir)?;
        for name in ["vmstate.bin", "ram.base", "disk.obd"] {
            fs::write(dir.join(name), b"data")?;
        }
        fs::write(dir.join("manifest.json"), serde_json::to_vec(&manifest)?)?;
        fs::write(
            dir.join("state.json"),
            br#"{"mode":"sealed","published_at_unix":1}"#,
        )?;
        store.promote_snapshot("legacy")?;
        assert_eq!(store.load_publish_state("legacy")?.files.len(), 3);
        Ok(())
    }

    #[test]
    fn warm_artifacts_detect_truncation_and_same_size_state_changes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = SnapshotStore::new(tmp.path())?;
        let mut m = sample_manifest("warm", None);
        m.warm_version = Some("v1".into());
        let dir = store.snapshot_dir("warm");
        fs::create_dir(&dir)?;
        fs::write(dir.join("regions.bin"), b"regions")?;
        fs::write(dir.join("vmstate.bin"), b"state")?;
        fs::write(dir.join("ram.base"), b"ram")?;
        fs::write(dir.join("disk.obd"), b"disk")?;
        store.publish_snapshot(&m, SnapshotCommitMode::Sealed)?;
        assert!(store.warm_files_intact(&m, true)?);
        fs::write(dir.join("vmstate.bin"), b"wrong")?;
        assert!(store.warm_files_intact(&m, false)?);
        assert!(!store.warm_files_intact(&m, true)?);
        assert!(store.promote_snapshot("warm").is_err());
        fs::write(dir.join("ram.base"), b"")?;
        assert!(!store.warm_files_intact(&m, false)?);
        Ok(())
    }

    #[test]
    fn vphone_platform_artifacts_validate_digests_and_reject_symlinks_or_escapes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = SnapshotStore::new(tmp.path())?;
        let mut m = sample_manifest("vp-warm", None);
        m.warm_version = Some("v1".into());
        m.machine = nai_protocol::MachineConfig::Vphone600apV1 {
            aux_disk: None,
            template_dir: None,
            ecid: None,
            boot_args: None,
            screen_ppi: None,
            screen_scale: None,
        };
        m.machine_type = nai_protocol::MachineType::Vphone600apV1;
        m.vmstate_file = "platform/ap.bin".into();
        m.ranges_file = Some("ram.ranges".into());

        let dir = store.snapshot_dir("vp-warm");
        fs::create_dir_all(dir.join("platform"))?;
        fs::write(dir.join("platform/ap.bin"), b"ap-state")?;
        fs::write(dir.join("platform/pci.bin"), b"pci-state-bytes")?;
        fs::write(dir.join("platform/sep.bin"), b"sep-state")?;
        fs::write(dir.join("platform/nvram.base"), b"nvram-bytes")?;
        fs::write(dir.join("ram.base"), b"ram-bytes")?;
        fs::write(dir.join("ram.ranges"), b"ranges-bytes")?;
        fs::write(dir.join("disk.obd"), b"disk-bytes")?;

        store.publish_snapshot(&m, SnapshotCommitMode::Sealed)?;
        assert!(store.warm_files_intact(&m, false)?);
        assert!(store.warm_files_intact(&m, true)?);

        // Promoting records SHA-256 digests for `platform/*` artifacts too!
        let promoted = store.promote_snapshot("vp-warm")?;
        assert_eq!(promoted.commit_state, SnapshotCommitMode::Committed);
        assert!(promoted.durable);
        assert!(promoted.sha256_digests.contains_key("platform/ap.bin"));
        assert!(promoted.sha256_digests.contains_key("platform/pci.bin"));
        assert!(promoted.sha256_digests.contains_key("platform/nvram.base"));
        assert_eq!(
            store.load_publish_state("vp-warm")?.mode,
            SnapshotCommitMode::Committed
        );

        // Same-size byte flip in `platform/pci.bin` passes O(1) size check, fails verified check!
        fs::write(dir.join("platform/pci.bin"), b"PCI-state-bytes")?;
        assert!(store.warm_files_intact(&m, false)?);
        assert!(!store.warm_files_intact(&m, true)?);

        // Truncating `platform/pci.bin` fails both O(1) and verified warm checks!
        fs::write(dir.join("platform/pci.bin"), b"tr")?;
        assert!(!store.warm_files_intact(&m, false)?);
        assert!(!store.warm_files_intact(&m, true)?);

        // Symlink inside `platform/` is rejected during publish/enumeration AND warm validation!
        fs::remove_file(dir.join("platform/pci.bin"))?;
        let outside = tmp.path().join("outside.bin");
        fs::write(&outside, b"pci-state-bytes")?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, dir.join("platform/pci.bin"))?;
            assert!(!store.warm_files_intact(&m, false)?);
            assert!(store
                .publish_snapshot(&m, SnapshotCommitMode::Sealed)
                .is_err());
        }

        // Replacing the `platform` parent directory itself with a symlink must also invalidate
        // both `warm_files_intact` AND `load_manifest`!
        #[cfg(unix)]
        {
            fs::remove_dir_all(dir.join("platform"))?;
            let ext_platform = tmp.path().join("ext-platform");
            fs::create_dir_all(&ext_platform)?;
            fs::write(ext_platform.join("ap.bin"), b"ap-state")?;
            fs::write(ext_platform.join("pci.bin"), b"pci-state-bytes")?;
            fs::write(ext_platform.join("sep.bin"), b"sep-state")?;
            fs::write(ext_platform.join("nvram.base"), b"nvram-bytes")?;
            std::os::unix::fs::symlink(&ext_platform, dir.join("platform"))?;
            assert!(!store.warm_files_intact(&m, false)?);
            assert!(!store.warm_files_intact(&m, true)?);
            assert!(store.load_manifest("vp-warm").is_err());
        }

        // Escape paths in `validate_artifact_rel_path` are rejected!
        assert!(SnapshotStore::validate_artifact_rel_path("custom/state.bin").is_ok());
        for bad in [
            "",
            "../escape",
            "platform/../escape",
            "platform/sub/file",
            "/abs/path",
        ] {
            assert!(
                SnapshotStore::validate_artifact_rel_path(bad).is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn promote_snapshot_holds_lease_against_gc_and_recovers_interrupted_state() -> Result<()> {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir()?;
        let store = Arc::new(SnapshotStore::new(tmp.path())?);

        // 1. `create_snapshot(..., Committed)` holds `lease.lock` through promotion so GC cannot
        // delete the snapshot between Sealed publication and Committed promotion!
        let store_w = Arc::clone(&store);
        let b_in = Arc::new(Barrier::new(2));
        let b_go = Arc::new(Barrier::new(2));
        let b_in_w = Arc::clone(&b_in);
        let b_go_w = Arc::clone(&b_go);
        let handle = std::thread::spawn(move || {
            store_w.create_snapshot("snap-gc-race", SnapshotCommitMode::Committed, |dir| {
                fs::write(dir.join("ram.base"), vec![0xABu8; 64 * 1024])?;
                fs::write(dir.join("vmstate.bin"), b"state")?;
                fs::write(dir.join("disk.obd"), b"disk")?;
                b_in_w.wait();
                b_go_w.wait();
                Ok(sample_manifest("snap-gc-race", None))
            })
        });
        b_in.wait();
        let gc_mid = store.run_gc(&HashSet::new())?;
        assert!(gc_mid.live_leased.contains(&"snap-gc-race".to_string()));
        assert!(!gc_mid.reclaimed.contains(&"snap-gc-race".to_string()));
        b_go.wait();
        let committed = handle.join().unwrap()?;
        assert_eq!(committed.commit_state, SnapshotCommitMode::Committed);
        assert!(store
            .snapshot_dir("snap-gc-race")
            .join("ram.base")
            .is_file());
        assert_eq!(
            store.load_publish_state("snap-gc-race")?.mode,
            SnapshotCommitMode::Committed
        );

        // 2. Simulate an interrupted promotion where `manifest.json` reached `Committed + durable`
        // while `state.json` stayed `Sealed`: retrying `promote_snapshot` must repair `state.json`
        // instead of early-returning!
        let dir2 = store.snapshot_dir("snap-retry");
        fs::create_dir_all(&dir2)?;
        fs::write(dir2.join("ram.base"), b"ram-payload")?;
        fs::write(dir2.join("vmstate.bin"), b"vmstate-payload")?;
        fs::write(dir2.join("disk.obd"), b"disk-payload")?;
        let mut m2 = sample_manifest("snap-retry", None);
        store.publish_snapshot(&m2, SnapshotCommitMode::Sealed)?;
        m2.commit_state = SnapshotCommitMode::Committed;
        m2.durable = true;
        fs::write(dir2.join("manifest.json"), serde_json::to_vec_pretty(&m2)?)?;
        assert_eq!(
            store.load_publish_state("snap-retry")?.mode,
            SnapshotCommitMode::Sealed
        );

        let repaired = store.promote_snapshot("snap-retry")?;
        assert_eq!(repaired.commit_state, SnapshotCommitMode::Committed);
        assert!(repaired.durable);
        assert!(repaired.sha256_digests.contains_key("ram.base"));
        assert_eq!(
            store.load_publish_state("snap-retry")?.mode,
            SnapshotCommitMode::Committed
        );

        // 3. Promoting a deleted/missing snapshot must fail cleanly without recreating the dir!
        assert!(store.promote_snapshot("snap-deleted").is_err());
        assert!(!store.snapshot_dir("snap-deleted").exists());
        Ok(())
    }

    fn sample_manifest(id: &str, parent_id: Option<&str>) -> SnapshotManifest {
        SnapshotManifest {
            image: None,
            balloon: true,
            machine: nai_protocol::MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: None,
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: id.to_string(),
            name: id.to_string(),
            parent_id: parent_id.map(str::to_string),
            layer_depth: if parent_id.is_some() { 1 } else { 0 },
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1_700_000_000_000,
            devices: Devices::default(),
            cpus: 4,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            page_size: 16384,
            ram_file: "ram.base".to_string(),
            ranges_file: None,
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 64 * 1024 * 1024 * 1024,
                logical_block_size: 4096,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: BTreeMap::new(),
            data_disks: vec![],
            mount_slots: vec![],
            host_abi: Some(nai_protocol::current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: Default::default(),
        }
    }

    #[test]
    fn restore_rejects_legacy_ancestor_even_with_current_tip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path()).unwrap();
        let mut old = sample_manifest("old", None);
        old.schema_version -= 1;
        store
            .publish_snapshot(&old, SnapshotCommitMode::Sealed)
            .unwrap();
        store
            .publish_snapshot(
                &sample_manifest("child", Some("old")),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();
        let err = store.resolve_ancestor_chain("child").unwrap_err();
        assert!(err
            .to_string()
            .contains("snapshot 'old' has incompatible schema"));
    }

    #[test]
    fn delete_snapshot_respects_children_and_leases() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path()).unwrap();

        store
            .publish_snapshot(
                &sample_manifest("snap-base", None),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();
        store
            .publish_snapshot(
                &sample_manifest("snap-child", Some("snap-base")),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();

        // Parent cannot be deleted while child exists.
        let err = store.delete_snapshot("snap-base").unwrap_err();
        assert!(err.to_string().contains("snap-child"), "err={err}");

        // Hold a shared lease on child -> delete must refuse.
        let (_chain, lease) = store.acquire_chain_leases("snap-child").unwrap();
        assert!(store.is_leased("snap-child").unwrap());
        let err = store.delete_snapshot("snap-child").unwrap_err();
        assert!(err.to_string().contains("leased"), "err={err}");
        drop(lease);

        // Once released, child then parent delete cleanly.
        assert!(!store.is_leased("snap-child").unwrap());
        assert!(store.delete_snapshot("snap-child").unwrap() > 0);
        assert!(store.delete_snapshot("snap-base").unwrap() > 0);
        assert!(store.delete_snapshot("missing").is_err());
    }

    #[test]
    fn run_gc_dry_run_reports_without_removing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path()).unwrap();
        store
            .publish_snapshot(&sample_manifest("snap-a", None), SnapshotCommitMode::Sealed)
            .unwrap();

        let dry = store.run_gc_with_options(&HashSet::new(), true).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.reclaimed, vec!["snap-a".to_string()]);
        assert!(dry.bytes_reclaimed > 0);
        assert!(store.snapshot_dir("snap-a").exists());

        let real = store.run_gc_with_options(&HashSet::new(), false).unwrap();
        assert!(!real.dry_run);
        assert_eq!(real.reclaimed, vec!["snap-a".to_string()]);
        assert!(!store.snapshot_dir("snap-a").exists());
    }

    #[test]
    fn promote_sealed_snapshot_computes_sha256_and_marks_committed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path()).unwrap();
        let mut m = sample_manifest("snap-promote", None);
        m.commit_state = SnapshotCommitMode::Sealed;
        m.durable = false;
        let dir = store
            .publish_snapshot(&m, SnapshotCommitMode::Sealed)
            .unwrap();
        fs::write(dir.join("ram.base"), b"fake-ram-payload").unwrap();
        fs::write(dir.join("vmstate.bin"), b"fake-vmstate").unwrap();
        fs::write(dir.join("disk.obd"), b"fake-disk-layer").unwrap();

        let promoted = store.promote_snapshot("snap-promote").unwrap();
        assert_eq!(promoted.commit_state, SnapshotCommitMode::Committed);
        assert!(promoted.durable);
        assert!(promoted.sha256_digests.contains_key("ram.base"));
        assert!(promoted.sha256_digests.contains_key("vmstate.bin"));

        let state = store.load_publish_state("snap-promote").unwrap();
        assert_eq!(state.mode, SnapshotCommitMode::Committed);

        // Idempotent second call
        let promoted2 = store.promote_snapshot("snap-promote").unwrap();
        assert_eq!(promoted2, promoted);
    }

    #[test]
    fn promote_and_create_reject_missing_declared_artifacts_and_serialize_concurrency() -> Result<()>
    {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir()?;
        let store = Arc::new(SnapshotStore::new(tmp.path())?);

        // 1. Non-warm snapshot missing declared `disk.obd` must fail `create_snapshot` and `promote_snapshot`.
        assert!(store
            .create_snapshot("missing-disk-create", SnapshotCommitMode::Sealed, |dir| {
                fs::write(dir.join("ram.base"), b"ram")?;
                fs::write(dir.join("vmstate.bin"), b"vmstate")?;
                Ok(sample_manifest("missing-disk-create", None))
            })
            .is_err());
        assert!(!store.snapshot_dir("missing-disk-create").exists());

        let m_missing = sample_manifest("missing-disk-promote", None);
        let dir_missing = store.publish_snapshot(&m_missing, SnapshotCommitMode::Sealed)?;
        fs::write(dir_missing.join("ram.base"), b"ram")?;
        fs::write(dir_missing.join("vmstate.bin"), b"vmstate")?;
        let err = store.promote_snapshot("missing-disk-promote").unwrap_err();
        assert!(
            format!("{err:#}").contains("disk.obd"),
            "unexpected error: {err:#}"
        );

        // 2. 8 concurrent `promote_snapshot` callers on the same warm-enabled snapshot all succeed
        // cleanly without racing on `manifest.json.tmp` / `state.json.tmp` (`ENOENT`), and
        // `promote.lock` is excluded from both `sha256_digests` and `warm_files`!
        let mut m_conc = sample_manifest("snap-conc-8", None);
        m_conc.warm_version = Some("warm-v1".into());
        let dir_conc = store.snapshot_dir("snap-conc-8");
        fs::create_dir_all(&dir_conc)?;
        fs::write(dir_conc.join("regions.bin"), b"regions")?;
        fs::write(dir_conc.join("vmstate.bin"), b"vmstate")?;
        fs::write(dir_conc.join("ram.base"), vec![0x5Au8; 32 * 1024])?;
        fs::write(dir_conc.join("disk.obd"), b"disk-layer")?;
        store.publish_snapshot(&m_conc, SnapshotCommitMode::Sealed)?;

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                st.promote_snapshot("snap-conc-8")
            }));
        }
        for h in handles {
            let promoted = h.join().unwrap()?;
            assert_eq!(promoted.commit_state, SnapshotCommitMode::Committed);
            assert!(promoted.durable);
            assert!(!promoted.sha256_digests.contains_key("promote.lock"));
            assert!(!promoted.sha256_digests.contains_key("lease.lock"));
            assert!(promoted.sha256_digests.contains_key("disk.obd"));
        }
        let pub_state = store.load_publish_state("snap-conc-8")?;
        assert_eq!(pub_state.mode, SnapshotCommitMode::Committed);
        assert!(!pub_state.files.contains_key("promote.lock"));
        assert!(!pub_state.files.contains_key("lease.lock"));
        assert!(store.warm_files_intact(&m_conc, true)?);
        Ok(())
    }
}
