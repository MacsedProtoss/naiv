use anyhow::Result;
use nai_devices::GuestMemory;
use nai_gpu::{
    CursorState, DisplayFrameInfo, DisplayViewerGuard, GpuDisplayStats, ParavirtGpuSubsystem,
};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::watch;

pub enum DisplayViewerGuardHandle {
    Pvg(DisplayViewerGuard),
}

/// Unified display backend attached to [`crate::VmMachine`].
#[derive(Clone)]
pub enum DisplayBackend {
    ParavirtualizedGraphics(Arc<ParavirtGpuSubsystem>),
}

impl DisplayBackend {
    pub fn display_info(&self) -> Result<DisplayFrameInfo> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.display_info(),
        }
    }

    pub fn stats(&self) -> GpuDisplayStats {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.stats(),
        }
    }

    pub fn subscribe_frames(&self) -> watch::Receiver<DisplayFrameInfo> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.subscribe_frames(),
        }
    }

    pub fn subscribe_cursor(&self) -> watch::Receiver<CursorState> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.subscribe_cursor(),
        }
    }

    pub fn attach_viewer_paced(&self, max_fps: Option<u32>) -> DisplayViewerGuardHandle {
        match self {
            Self::ParavirtualizedGraphics(pvg) => {
                DisplayViewerGuardHandle::Pvg(pvg.attach_viewer_paced(max_fps))
            }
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
        }
    }

    pub fn capture_screenshot_png(
        &self,
        _ram: &dyn GuestMemory,
        path: &Path,
    ) -> Result<(u32, u32)> {
        match self {
            Self::ParavirtualizedGraphics(pvg) => pvg.capture_png(path),
        }
    }
}
