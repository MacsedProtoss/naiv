//! Snapshot artifact layout, `vmstate.bin` serialization, `Sealed`/`Committed` dual-publish
//! durability state machine, and crash-safe GC.

use crate::lease::{GcExclusiveLock, SnapshotLeaseSet};
use crate::mach_mem::{CanonicalMemory, MemoryLayerSpec};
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
        ensure!(bytes.len() >= 16 && &bytes[0..8] == VMSTATE_MAGIC, "invalid vmstate.bin magic");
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
    pub fn acquire_chain_leases(&self, target_id: &str) -> Result<(Vec<SnapshotManifest>, SnapshotLeaseSet)> {
        let chain = self.resolve_ancestor_chain(target_id)?;
        let dirs: Vec<PathBuf> = chain.iter().map(|m| self.snapshot_dir(&m.snapshot_id)).collect();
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

    /// Run crash-safe GC:
    /// 1. Removes incomplete snapshots (no `state.json`) whose `lease.lock` is unlocked.
    /// 2. Removes unpinned snapshots with no live leases (`LOCK_EX | LOCK_NB`) and no children.
    ///
    /// `pinned_ids` contains snapshots explicitly protected (e.g., named/retained snapshots).
    pub fn run_gc(&self, pinned_ids: &HashSet<String>) -> Result<GcReport> {
        let mut report = GcReport::default();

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
                    fs::remove_dir_all(&dir)?;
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
