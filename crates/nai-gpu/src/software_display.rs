//! Triple-buffered global `IOSurface` display ring for non-PVG backends
//! (`LinearFramebuffer` via `boot_args.Video` and standard `virtio-gpu` 2D `0x1af4:0x1050`).
//!
//! Produces the exact same [`DisplayFrameInfo`] (`IOSurfaceID` ring) and [`CursorState`] streams
//! as [`crate::ParavirtGpuSubsystem`], so `nai`'s native Metal viewer (`window::MetalWindow`),
//! hardware VideoToolbox MP4 recorder (`recorder`), and `screenshot` RPC work unchanged!

use crate::{CursorState, DisplayFrameInfo, GpuDisplayStats, PVG_RING_SLOTS};
use anyhow::{bail, Result};
use std::ffi::{c_char, CStr, CString};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;

#[repr(C)]
struct NaiSwDisplayHandle {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn nai_sw_surface_create(width: u32, height: u32, scale_factor: u32)
        -> *mut NaiSwDisplayHandle;
    fn nai_sw_surface_destroy(h: *mut NaiSwDisplayHandle);
    fn nai_sw_surface_resize(
        h: *mut NaiSwDisplayHandle,
        width: u32,
        height: u32,
        scale_factor: u32,
        out_info: *mut DisplayFrameInfo,
    ) -> bool;
    fn nai_sw_surface_present_bgra(
        h: *mut NaiSwDisplayHandle,
        bgra_pixels: *const u8,
        width: u32,
        height: u32,
        src_stride_bytes: u32,
        pts_ns: u64,
        out_info: *mut DisplayFrameInfo,
    ) -> bool;
    fn nai_sw_surface_get_info(h: *mut NaiSwDisplayHandle, out_info: *mut DisplayFrameInfo)
        -> bool;
    fn nai_sw_surface_capture_png(
        h: *mut NaiSwDisplayHandle,
        path_utf8: *const c_char,
        out_width: *mut u32,
        out_height: *mut u32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
}

/// RAII viewer guard tracking active `display_subscribe` clients on a [`SoftwareDisplayRing`].
pub struct SoftwareViewerGuard {
    ring: Arc<SoftwareDisplayRing>,
}

impl Drop for SoftwareViewerGuard {
    fn drop(&mut self) {
        self.ring.active_viewers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Triple-buffered macOS `IOSurface` frame ring driven by CPU/VirtIO-GPU 2D scanout flushes.
pub struct SoftwareDisplayRing {
    handle: *mut NaiSwDisplayHandle,
    started_at: Instant,
    frame_tx: watch::Sender<DisplayFrameInfo>,
    frame_rx: watch::Receiver<DisplayFrameInfo>,
    cursor_tx: watch::Sender<CursorState>,
    cursor_rx: watch::Receiver<CursorState>,
    active_viewers: AtomicUsize,
    present_count: AtomicU64,
    cursor_seq: AtomicU64,
}

unsafe impl Send for SoftwareDisplayRing {}
unsafe impl Sync for SoftwareDisplayRing {}

impl SoftwareDisplayRing {
    pub fn new(width: u32, height: u32, scale_factor: u32) -> Result<Arc<Self>> {
        let w = width.max(64);
        let h = height.max(64);
        let s = scale_factor.clamp(1, 3);
        let handle = unsafe { nai_sw_surface_create(w, h, s) };
        if handle.is_null() {
            bail!("failed to allocate triple-buffered IOSurface ring ({w}x{h} scale={s})");
        }
        let mut init_info = DisplayFrameInfo {
            width: w,
            height: h,
            epoch: 1,
            frame_seq: 0,
            pts_ns: 0,
            active_slot: 0,
            surface_ids: [0; PVG_RING_SLOTS],
            scale_factor: s,
        };
        unsafe {
            let _ = nai_sw_surface_get_info(handle, &mut init_info);
        }
        let (frame_tx, frame_rx) = watch::channel(init_info);
        let (cursor_tx, cursor_rx) = watch::channel(CursorState::default());
        Ok(Arc::new(Self {
            handle,
            started_at: Instant::now(),
            frame_tx,
            frame_rx,
            cursor_tx,
            cursor_rx,
            active_viewers: AtomicUsize::new(0),
            present_count: AtomicU64::new(0),
            cursor_seq: AtomicU64::new(0),
        }))
    }

    pub fn display_info(&self) -> Result<DisplayFrameInfo> {
        let mut info = DisplayFrameInfo::default();
        if !unsafe { nai_sw_surface_get_info(self.handle, &mut info) } {
            bail!("failed to read SoftwareDisplayRing info");
        }
        Ok(info)
    }

    pub fn stats(&self) -> GpuDisplayStats {
        let info = self.display_info().unwrap_or_default();
        let presents = self.present_count.load(Ordering::Relaxed);
        GpuDisplayStats {
            width: info.width,
            height: info.height,
            scale_factor: info.scale_factor.clamp(1, 3),
            guest_present_count: presents,
            host_present_count: presents,
            gfx_irq_count: 0,
            iosfc_irq_count: 0,
            frame_seq: info.frame_seq,
            epoch: info.epoch,
        }
    }

    pub fn subscribe_frames(&self) -> watch::Receiver<DisplayFrameInfo> {
        self.frame_rx.clone()
    }

    pub fn subscribe_cursor(&self) -> watch::Receiver<CursorState> {
        self.cursor_rx.clone()
    }

    pub fn attach_viewer(self: &Arc<Self>) -> SoftwareViewerGuard {
        self.active_viewers.fetch_add(1, Ordering::AcqRel);
        SoftwareViewerGuard {
            ring: Arc::clone(self),
        }
    }

    pub fn active_viewer_count(&self) -> usize {
        self.active_viewers.load(Ordering::Acquire)
    }

    pub fn resize(&self, width: u32, height: u32, scale_factor: u32) -> Result<DisplayFrameInfo> {
        let mut info = DisplayFrameInfo::default();
        if !unsafe { nai_sw_surface_resize(self.handle, width, height, scale_factor, &mut info) } {
            bail!("failed to resize SoftwareDisplayRing to {width}x{height} scale={scale_factor}");
        }
        let _ = self.frame_tx.send(info);
        Ok(info)
    }

    /// Copy a guest BGRA (`B8G8R8A8` / `B8G8R8X8`) frame into the next `IOSurface` ring slot
    /// and wake all live `display_subscribe` viewers/recorders.
    pub fn present_bgra(
        &self,
        bgra_pixels: &[u8],
        width: u32,
        height: u32,
        src_stride_bytes: u32,
    ) -> Result<DisplayFrameInfo> {
        let needed = (height as usize).saturating_mul(src_stride_bytes as usize);
        if bgra_pixels.len() < needed || width == 0 || height == 0 {
            bail!(
                "invalid BGRA frame buffer ({} bytes, expected >= {needed} for {width}x{height} stride={src_stride_bytes})",
                bgra_pixels.len()
            );
        }
        let pts_ns = self.started_at.elapsed().as_nanos() as u64;
        let mut info = DisplayFrameInfo::default();
        let ok = unsafe {
            nai_sw_surface_present_bgra(
                self.handle,
                bgra_pixels.as_ptr(),
                width,
                height,
                src_stride_bytes,
                pts_ns,
                &mut info,
            )
        };
        if !ok {
            bail!("nai_sw_surface_present_bgra failed for {width}x{height}");
        }
        self.present_count.fetch_add(1, Ordering::Relaxed);
        let _ = self.frame_tx.send(info);
        Ok(info)
    }

    /// Push a hardware cursor update (`UPDATE_CURSOR` / `MOVE_CURSOR`) to viewers.
    pub fn push_cursor(
        &self,
        visible: bool,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        rgba_pixels: Option<&[u8]>,
    ) {
        let seq = self.cursor_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (has_glyph, glyph_hash, rgba_b64) = match rgba_pixels {
            Some(px) if !px.is_empty() => {
                // FNV-1a 64-bit hash for glyph deduplication
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in px {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
                (true, h, crate::b64_encode(px))
            }
            _ => (false, 0, String::new()),
        };
        let _ = self.cursor_tx.send(CursorState {
            seq,
            visible,
            has_glyph,
            non_premultiplied: true,
            width,
            height,
            hot_x,
            hot_y,
            glyph_hash,
            rgba_b64,
        });
    }

    pub fn capture_screenshot_png(&self, out_path: &Path) -> Result<(u32, u32)> {
        let c_path = CString::new(out_path.to_string_lossy().as_bytes())?;
        let mut w = 0u32;
        let mut h = 0u32;
        let mut err = [0 as c_char; 256];
        let ok = unsafe {
            nai_sw_surface_capture_png(
                self.handle,
                c_path.as_ptr(),
                &mut w,
                &mut h,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err.as_ptr()) }.to_string_lossy();
            bail!("capture_screenshot_png failed: {msg}");
        }
        Ok((w, h))
    }
}

impl Drop for SoftwareDisplayRing {
    fn drop(&mut self) {
        unsafe { nai_sw_surface_destroy(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_display_ring_presents_bgra_resizes_and_exports_png() {
        let ring = SoftwareDisplayRing::new(160, 120, 1).unwrap();
        let info0 = ring.display_info().unwrap();
        assert_eq!(info0.width, 160);
        assert_eq!(info0.height, 120);
        assert!(info0.surface_ids.iter().all(|&id| id != 0));

        let mut px = vec![0u8; 160 * 120 * 4];
        for chunk in px.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&[0xff, 0x80, 0x20, 0xff]); // BGRA
        }
        let info1 = ring.present_bgra(&px, 160, 120, 160 * 4).unwrap();
        assert_eq!(info1.frame_seq, 1);

        let png =
            std::env::temp_dir().join(format!("nai-sw-display-test-{}.png", std::process::id()));
        let (w, h) = ring.capture_screenshot_png(&png).unwrap();
        assert_eq!((w, h), (160, 120));
        let data = std::fs::read(&png).unwrap();
        assert_eq!(&data[0..8], b"\x89PNG\r\n\x1a\n");
        let _ = std::fs::remove_file(&png);

        let info2 = ring.resize(320, 200, 1).unwrap();
        assert_eq!((info2.width, info2.height), (320, 200));
        assert!(info2.epoch > info1.epoch);
    }
}
