//! Snapshot artifact layout, `vmstate.bin` serialization, `Sealed`/`Committed` dual-publish
//! durability state machine, and crash-safe GC.

use crate::lease::{GcExclusiveLock, SnapshotLeaseSet};
use crate::mach_mem::{CanonicalMemory, GuestFreeBitmap, MemoryLayerSpec};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::DeviceStates;
use nai_hvf::VcpuState;
use nai_protocol::{GcReport, SnapshotCommitMode, SnapshotManifest};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const VMSTATE_MAGIC: &[u8; 8] = b"NAIVMS01";

/// Deterministic hypervisor + device state saved in `vmstate.bin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmStateBlob {
    pub vcpus: Vec<VcpuState>,
    pub gic_state: Vec<u8>,
    pub devices: DeviceStates,
    pub virtual_timer_offset: u64,
    /// Host `CNTVCT_EL0` (24 MHz ARM generic counter, same clock domain as `CNTPCT_EL0` on Apple Silicon)
    /// captured when all vCPUs were paused for this snapshot. On restore, each vCPU's `vtimer_offset`
    /// is shifted forward by `now_cntpct - saved_host_cntpct` so guest `CNTVCT_EL0` resumes seamlessly
    /// without a forward time jump (avoiding timer/watchdog storms on snapshots restored minutes/days later).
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
        ensure!(bytes.len() >= 16 + len, "truncated vmstate.bin");
        let blob: Self = serde_json::from_slice(&bytes[16..16 + len])?;
        Ok(blob)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotPublishState {
    pub mode: SnapshotCommitMode,
    pub published_at_unix: u64,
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

    /// Write `manifest.json` and atomically publish `state.json` (`Sealed` or `Committed`).
    /// For `Committed`, issues `F_FULLFSYNC` on all artifact files and the directory.
    pub fn publish_snapshot(
        &self,
        manifest: &SnapshotManifest,
        mode: SnapshotCommitMode,
    ) -> Result<PathBuf> {
        let dir = self.snapshot_dir(&manifest.snapshot_id);
        fs::create_dir_all(&dir)?;

        let manifest_tmp = dir.join("manifest.json.tmp");
        let manifest_path = dir.join("manifest.json");
        fs::write(&manifest_tmp, serde_json::to_vec_pretty(manifest)?)?;
        fs::rename(&manifest_tmp, &manifest_path)?;

        if mode == SnapshotCommitMode::Committed {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    if let Ok(f) = File::open(entry.path()) {
                        let _ = full_fsync_file(&f);
                    }
                }
            }
        }

        let state = SnapshotPublishState {
            mode,
            published_at_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        let state_tmp = dir.join("state.json.tmp");
        let state_path = dir.join("state.json");
        fs::write(&state_tmp, serde_json::to_vec_pretty(&state)?)?;
        if mode == SnapshotCommitMode::Committed {
            if let Ok(f) = File::open(&state_tmp) {
                let _ = full_fsync_file(&f);
            }
        }
        fs::rename(&state_tmp, &state_path)?;
        if mode == SnapshotCommitMode::Committed {
            if let Ok(d) = File::open(&dir) {
                let _ = full_fsync_file(&d);
            }
        }
        Ok(dir)
    }

    /// Read manifest of a published snapshot (`state.json` must exist).
    pub fn load_manifest(&self, id: &str) -> Result<SnapshotManifest> {
        let dir = self.snapshot_dir(id);
        ensure!(
            dir.join("state.json").exists(),
            "snapshot {id} is incomplete (missing state.json)"
        );
        let bytes = fs::read(dir.join("manifest.json"))?;
        Ok(serde_json::from_slice(&bytes)?)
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

    /// Compose canonical HVA RAM from a snapshot chain's `ram.base` + `ram.delta`/`ram.ranges` files.
    pub fn compose_memory(
        &self,
        guest_base: u64,
        chain: &[SnapshotManifest],
    ) -> Result<CanonicalMemory> {
        ensure!(!chain.is_empty(), "empty snapshot chain");
        let ram_size = chain[0].memory_bytes;
        let mut specs = Vec::with_capacity(chain.len());
        for m in chain {
            let dir = self.snapshot_dir(&m.snapshot_id);
            let base = dir.join("ram.base");
            let delta = dir.join("ram.delta");
            let ranges = dir.join("ram.ranges");
            let data_path = if base.exists() {
                base
            } else if delta.exists() {
                delta
            } else {
                continue;
            };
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
        CanonicalMemory::compose_from_layers(guest_base, ram_size, &specs)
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
        let dir = self.snapshot_dir(id);
        let bytes = fs::read(dir.join("state.json"))
            .with_context(|| format!("read state.json for snapshot '{id}'"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Upgrade a `Sealed` snapshot to durable `Committed` state:
    /// computes SHA-256 digests for all artifact files, marks `commit_state = Committed`
    /// and `durable = true`, and atomically re-publishes with `F_FULLFSYNC`.
    pub fn promote_snapshot(&self, id: &str) -> Result<SnapshotManifest> {
        use sha2::{Digest, Sha256};

        let mut manifest = self.load_manifest(id)?;
        let dir = self.snapshot_dir(id);
        if manifest.commit_state == SnapshotCommitMode::Committed && manifest.durable {
            return Ok(manifest);
        }

        let mut digests = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            if matches!(
                fname.as_str(),
                "manifest.json"
                    | "manifest.json.tmp"
                    | "state.json"
                    | "state.json.tmp"
                    | "lease.lock"
            ) {
                continue;
            }
            let mut file = File::open(entry.path())
                .with_context(|| format!("open artifact {} for SHA-256", entry.path().display()))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = std::io::Read::read(&mut file, &mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let digest_bytes = hasher.finalize();
            let mut hex = String::with_capacity(digest_bytes.len() * 2);
            for b in digest_bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            if let Some(prev) = manifest.sha256_digests.get(&fname) {
                ensure!(
                    prev == &hex,
                    "snapshot '{id}' artifact '{fname}' failed SHA-256 verification (expected {prev}, got {hex})"
                );
            }
            digests.insert(fname, hex);
        }

        manifest.sha256_digests = digests;
        manifest.commit_state = SnapshotCommitMode::Committed;
        manifest.durable = true;
        manifest.published = true;
        self.publish_snapshot(&manifest, SnapshotCommitMode::Committed)?;
        Ok(manifest)
    }

    /// Delete a single snapshot directory safely:
    /// - Refuses if the snapshot does not exist.
    /// - Refuses if another published snapshot depends on it as `parent_id`.
    /// - Acquires `flock(LOCK_EX | LOCK_NB)` before deleting so live leased VMs are never broken.
    ///
    /// Returns the number of reclaimed bytes.
    pub fn delete_snapshot(&self, id: &str) -> Result<u64> {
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

fn full_fsync_file(file: &File) -> Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::{DiskBackendKind, DiskSnapshotArtifact, MachineProfile};
    use std::collections::BTreeMap;

    fn sample_manifest(id: &str, parent_id: Option<&str>) -> SnapshotManifest {
        SnapshotManifest {
            schema_version: 1,
            snapshot_id: id.to_string(),
            name: id.to_string(),
            parent_id: parent_id.map(str::to_string),
            layer_depth: if parent_id.is_some() { 1 } else { 0 },
            commit_state: SnapshotCommitMode::Sealed,
            published: true,
            durable: false,
            boot_session_uuid: "boot-1".to_string(),
            created_at_unix_ms: 1_700_000_000_000,
            profile: MachineProfile::MacosHeadless,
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
        }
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
}
