//! Shared runtime state (`RuntimeState`) and `nbd+unix://` disk session handle.

use crate::ffi::{ExportedFrameInfo, HvSession};
use nai_nbd::NbdServer;
use nai_net::VmUserspaceNat;
use nai_protocol::{Devices, MachineConfig, MachineType, NetworkInterface, ResolvedImage};
use nai_snapshot::{CanonicalMemory, SnapshotLeaseSet, SnapshotStore};
use nai_storage::OverlayBdBackend;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;

pub struct SnapshotRuntimeContext {
    pub store: Arc<SnapshotStore>,
    pub root_disk: Arc<OverlayBdBackend>,
    pub parent_snapshot_id: Option<String>,
    pub restored_from_snapshot: bool,
    pub base_lower_layers: Vec<PathBuf>,
    pub aux_source: Option<PathBuf>,
    pub machine: MachineConfig,
    pub devices: Devices,
    pub network_interfaces: Vec<NetworkInterface>,
    pub image: Option<ResolvedImage>,
    pub labels: BTreeMap<String, String>,
    pub balloon_enabled: bool,
    pub composed_ram: Option<CanonicalMemory>,
    pub held_leases: Option<SnapshotLeaseSet>,
    pub save_permits: Arc<Semaphore>,
}

/// Upper bound on concurrent in-flight PNG screenshot captures per VM so a burst of
/// `screenshot` RPCs cannot accumulate unbounded ~11 MiB BGRA frame copies in memory.
pub const MAX_CONCURRENT_SCREENSHOTS: usize = 2;

pub struct RuntimeState {
    pub vm_id: String,
    pub machine_type: MachineType,
    pub session: Mutex<Option<HvSession>>,
    pub nbd_disk: Mutex<Option<NbdServer>>,
    pub root_disk: Option<Arc<OverlayBdBackend>>,
    pub snapshot_ctx: Option<SnapshotRuntimeContext>,
    pub memory_mib: u64,
    pub storaged_sock: Option<PathBuf>,
    pub run_dir: PathBuf,
    pub vsock_sock: PathBuf,
    pub control_sock: PathBuf,
    pub disk_path: PathBuf,
    pub cpus: u32,
    pub screen_width: u32,
    pub screen_height: u32,
    pub screen_scale: u32,
    pub screen_ppi: u32,
    pub vmm_init_ms: f64,
    pub started_at: Instant,
    pub mouse_dragging: AtomicBool,
    /// Optional override `IOSurfaceID` + `frame_seq` used in headless unit/integration tests.
    pub mock_surface_id: AtomicU32,
    pub mock_frame_seq: AtomicU64,
    pub screenshot_permits: Arc<Semaphore>,
    pub nat: Arc<VmUserspaceNat>,
}

impl RuntimeState {
    pub fn current_frame_info(&self) -> ExportedFrameInfo {
        let mock_sid = self.mock_surface_id.load(Ordering::Relaxed);
        if mock_sid != 0 {
            return ExportedFrameInfo {
                iosurface_id: mock_sid,
                active_slot: 0,
                surface_ids: [mock_sid, mock_sid, mock_sid],
                width: self.screen_width.max(1),
                height: self.screen_height.max(1),
                frame_seq: self.mock_frame_seq.load(Ordering::Relaxed),
                epoch: 1,
            };
        }
        let guard = self.session.lock();
        if let Some(ref s) = *guard {
            if let Some(info) = s.export_frame() {
                return info;
            }
            let (w, h) = s.display_size(self.screen_width, self.screen_height);
            return ExportedFrameInfo {
                width: w,
                height: h,
                frame_seq: s.frame_count(),
                ..ExportedFrameInfo::default()
            };
        }
        ExportedFrameInfo {
            width: self.screen_width.max(1),
            height: self.screen_height.max(1),
            ..ExportedFrameInfo::default()
        }
    }

    pub fn current_display_dims(&self) -> (u32, u32) {
        let guard = self.session.lock();
        if let Some(ref s) = *guard {
            return s.display_size(self.screen_width, self.screen_height);
        }
        (self.screen_width.max(1), self.screen_height.max(1))
    }
}
