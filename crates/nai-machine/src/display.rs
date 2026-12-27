//! Unified virtual display abstraction (`DisplayBackend`) bridging:
//! - Apple `ParavirtualizedGraphics` (`Ambrosia` macOS GUI)
//! - PureDarwin / DirectKernel open-source GUI (`LinearFramebuffer` via `boot_args.Video` +
//!   standard `virtio-gpu` 2D `0x1af4:0x1050` backed by `SoftwareDisplayRing` triple-buffered `IOSurface`s)

use anyhow::Result;
use nai_devices::{GuestMemory, VirtioGpuBackend, VirtioGpuDisplaySink, VirtioPciDevice};
use nai_gpu::{
    CursorState, DisplayFrameInfo, DisplayViewerGuard, GpuDisplayStats, ParavirtGpuSubsystem,
    SoftwareDisplayRing, SoftwareViewerGuard,
};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::watch;

/// Geometry of the linear boot framebuffer reserved in guest RAM for `boot_args.Video`
/// (`PDArmPlatformExpert::publishBcm283xFramebuffer` + `IOGOPFramebuffer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootVideoConfig {
    pub base_pa: u64,
    pub width: u32,
    pub height: u32,
    pub row_bytes: u32,
    pub depth: u32,
}

/// Sink adapter connecting [`VirtioGpuBackend`] 2D flushes and cursor updates straight into
/// [`SoftwareDisplayRing`]'s triple-buffered `IOSurface` ring.
pub struct RingGpuSink {
    ring: Arc<SoftwareDisplayRing>,
}

impl RingGpuSink {
    pub fn new(ring: Arc<SoftwareDisplayRing>) -> Arc<Self> {
        Arc::new(Self { ring })
    }
}

impl VirtioGpuDisplaySink for RingGpuSink {
    fn on_flush_bgra(
        &self,
        width: u32,
        height: u32,
        stride_bytes: u32,
        bgra_pixels: &[u8],
    ) -> bool {
        if let Err(e) = self
            .ring
            .present_bgra(bgra_pixels, width, height, stride_bytes)
        {
            tracing::warn!(error = %e, width, height, "virtio-gpu 2D present_bgra failed");
            return false;
        }
        true
    }

    fn on_cursor(
        &self,
        visible: bool,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        rgba_pixels: Option<&[u8]>,
    ) {
        self.ring
            .push_cursor(visible, width, height, hot_x, hot_y, rgba_pixels);
    }
}

/// Open-source GUI display subsystem for `MachineConfig::NaiVirtArm64V1` guests (PureDarwin / Linux).
///
/// Combines:
/// 1. Boot-time `boot_args.Video` linear framebuffer (`IOGOPFramebuffer`), active until the
///    guest's `IOVirtIOGPU` driver issues its first 2D scanout flush.
/// 2. Standard VirtIO 1.1 GPU 2D PCI device (`0x1af4:0x1050`), providing zero-polling
///    `RESOURCE_FLUSH` presentation, hardware cursor, and dynamic `display_resize`.
pub struct DirectKernelDisplay {
    pub ring: Arc<SoftwareDisplayRing>,
    pub virtio_gpu: Option<Arc<VirtioGpuBackend>>,
    pub virtio_gpu_pci: Option<Arc<VirtioPciDevice>>,
    pub boot_video: BootVideoConfig,
}

impl DirectKernelDisplay {
    /// True while the currently bound scanout owns the display.
    pub fn virtio_gpu_active(&self) -> bool {
        self.virtio_gpu.as_ref().is_some_and(|g| g.scanout_active())
    }

    /// Copy the guest RAM linear boot framebuffer (`boot_args.Video`) into the `IOSurface` ring
    /// when `virtio-gpu` has not taken over scanout yet.
    pub fn pump_linear_fb(&self, ram: &dyn GuestMemory) -> Result<bool> {
        if self.virtio_gpu_active() {
            return Ok(false);
        }
        let fb = self.boot_video;
        let len = (fb.height as usize).saturating_mul(fb.row_bytes as usize);
        if len == 0 {
            return Ok(false);
        }
        let mut buf = vec![0u8; len];
        ram.read_bytes(fb.base_pa, &mut buf)?;
        let present = || {
            self.ring
                .present_bgra(&buf, fb.width, fb.height, fb.row_bytes)
        };
        if let Some(gpu) = &self.virtio_gpu {
            return Ok(gpu.present_if_inactive(present).transpose()?.is_some());
        }
        present()?;
        Ok(true)
    }

    pub fn reconfigure_display_scaled(
        &self,
        phys_width: u32,
        phys_height: u32,
        scale: Option<u32>,
    ) -> Result<()> {
        let eff_scale = scale
            .unwrap_or_else(|| self.ring.stats().scale_factor)
            .clamp(1, 3);
        self.ring.resize(phys_width, phys_height, eff_scale)?;
        if let (Some(vgpu), Some(pci)) = (&self.virtio_gpu, &self.virtio_gpu_pci) {
            vgpu.request_resize(phys_width, phys_height);
            let _ = pci.notify_config_change();
        }
        Ok(())
    }
}

/// Unified RAII viewer guard across PVG and DirectKernel displays.
pub enum DisplayViewerGuardHandle {
    Pvg(DisplayViewerGuard),
    Software(SoftwareViewerGuard),
}

/// Unified display backend attached to [`crate::VmMachine`].
#[derive(Clone)]
pub enum DisplayBackend {
    ParavirtualizedGraphics(Arc<ParavirtGpuSubsystem>),
    DirectKernel(Arc<DirectKernelDisplay>),
}

impl DisplayBackend {
    pub fn display_info(&self) -> Result<DisplayFrameInfo> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.display_info(),
            Self::DirectKernel(dk) => dk.ring.display_info(),
        }
    }

    pub fn stats(&self) -> GpuDisplayStats {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.stats(),
            Self::DirectKernel(dk) => dk.ring.stats(),
        }
    }

    pub fn subscribe_frames(&self) -> watch::Receiver<DisplayFrameInfo> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.subscribe_frames(),
            Self::DirectKernel(dk) => dk.ring.subscribe_frames(),
        }
    }

    pub fn subscribe_cursor(&self) -> watch::Receiver<CursorState> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.subscribe_cursor(),
            Self::DirectKernel(dk) => dk.ring.subscribe_cursor(),
        }
    }

    pub fn attach_viewer_paced(&self, max_fps: Option<u32>) -> DisplayViewerGuardHandle {
        match self {
            Self::ParavirtualizedGraphics(pvg) => {
                DisplayViewerGuardHandle::Pvg(pvg.attach_viewer_paced(max_fps))
            }
            Self::DirectKernel(dk) => DisplayViewerGuardHandle::Software(dk.ring.attach_viewer()),
        }
    }

    pub fn reconfigure_display_scaled(
        &self,
        phys_width: u32,
        phys_height: u32,
        refresh_hz: u32,
        scale: Option<u32>,
    ) -> Result<()> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => {
                pvg.reconfigure_display_scaled(phys_width, phys_height, refresh_hz, scale)
            }
            Self::DirectKernel(dk) => dk.reconfigure_display_scaled(phys_width, phys_height, scale),
        }
    }

    pub fn capture_screenshot_png(&self, ram: &dyn GuestMemory, path: &Path) -> Result<(u32, u32)> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.capture_png(path),
            Self::DirectKernel(dk) => {
                // Ensure the latest linear framebuffer pixels are flushed before PNG capture
                // when `IOVirtIOGPU` has not taken over scanout yet.
                let _ = dk.pump_linear_fb(ram);
                dk.ring.capture_screenshot_png(path)
            }
        }
    }

    /// Return the boot-time linear framebuffer descriptor if this is a DirectKernel GUI display.
    pub fn boot_video(&self) -> Option<BootVideoConfig> {
        match self {
            Self::ParavirtualizedGraphics(_) => None,
            Self::DirectKernel(dk) => Some(dk.boot_video),
        }
    }

    /// Pump linear framebuffer when a DirectKernel GUI has active viewers and `virtio-gpu`
    /// has not yet taken over scanout. Returns `true` if a frame was pushed.
    pub fn pump_linear_fb_if_viewed(&self, ram: &dyn GuestMemory) -> bool {
        match self {
            Self::ParavirtualizedGraphics(_) => false,
            Self::DirectKernel(dk) => {
                if dk.virtio_gpu_active() || dk.ring.active_viewer_count() == 0 {
                    return false;
                }
                dk.pump_linear_fb(ram).unwrap_or(false)
            }
        }
    }
}
