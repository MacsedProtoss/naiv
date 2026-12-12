//! `nai-gpu`: Apple `ParavirtualizedGraphics.framework` + `Metal.framework` vGPU subsystem
//! for `vmapple` ARM64 macOS guests (`macos-gui` profile).
//!
//! Exposes the two native Apple Silicon paravirtualized MMIO devices:
//! - `/arm-io/gfx` (`0x3020_0000`, 64 KiB, SPI `32 + 0x11 = 49`) -> `PGDevice` + `PGDisplay`
//! - `/arm-io/iosurface-mapper` (`0x3021_0000`, 64 KiB, SPI `32 + 0x10 = 48`) -> `PGIOSurfaceHostDevice`
//!
//! Both share a single `PGMemoryMapDescriptor` mapped directly to `CanonicalMemory`'s contiguous
//! host virtual address (`0x1_0000_0000+`), preserving full COW fork & incremental snapshot support
//! via `PGDevice::willSuspend`/`finishSuspend`/`willResumeWithSuspendState:` and
//! `PGIOSurfaceHostDevice::saveState`/`restoreWithSavedState:error:`.
//!
//! Zero-copy live display:
//! `PGDisplay` encodes frames directly into a triple-buffered ring of global `IOSurface`s
//! wrapped as `MTLTexture`s (`DisplayFrameInfo`). External native Metal viewer windows
//! (`window::MetalWindow`) import those `IOSurfaceID`s once per epoch via `IOSurfaceLookup`
//! and render straight to `CAMetalLayer` with zero CPU pixel copies.

pub mod window;

use anyhow::{bail, Result};
use nai_devices::{GpuSnapshotState, IrqSink, MmioDevice};
use serde::{Deserialize, Serialize};
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use tokio::sync::watch;

pub const PVG_RING_SLOTS: usize = 3;

#[repr(C)]
struct NaiPvgHandle {
    _private: [u8; 0],
}

type NaiIrqCallback = extern "C" fn(ctx: *mut c_void, vector: u32);
type NaiFrameCallback = extern "C" fn(ctx: *mut c_void, info: *const DisplayFrameInfo);

/// Zero-copy triple-buffered `IOSurface` frame ring descriptor published by `nai-vmm`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayFrameInfo {
    pub width: u32,
    pub height: u32,
    pub epoch: u64,
    pub frame_seq: u64,
    pub active_slot: u32,
    pub surface_ids: [u32; PVG_RING_SLOTS],
}

#[repr(C)]
struct NaiPvgConfig {
    ram_gpa: u64,
    ram_len: u64,
    ram_hva: *mut c_void,
    gfx_mmio_len: u64,
    iosfc_mmio_len: u64,
    display_width: u32,
    display_height: u32,
    display_refresh_hz: u32,
    gfx_irq_cb: NaiIrqCallback,
    iosfc_irq_cb: NaiIrqCallback,
    irq_ctx: *mut c_void,
    frame_cb: NaiFrameCallback,
    frame_ctx: *mut c_void,
    restore_pg_state: *const u8,
    restore_pg_state_len: usize,
    restore_iosfc_state: *const u8,
    restore_iosfc_state_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct GpuDisplayStats {
    pub width: u32,
    pub height: u32,
    pub guest_present_count: u64,
    pub host_present_count: u64,
    pub gfx_irq_count: u64,
    pub iosfc_irq_count: u64,
    pub frame_seq: u64,
    pub epoch: u64,
}

unsafe extern "C" {
    fn nai_pvg_create(
        cfg: *const NaiPvgConfig,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> *mut NaiPvgHandle;
    fn nai_pvg_destroy(h: *mut NaiPvgHandle);
    fn nai_pvg_gfx_read(h: *mut NaiPvgHandle, offset: u64) -> u32;
    fn nai_pvg_gfx_write(h: *mut NaiPvgHandle, offset: u64, value: u32);
    fn nai_pvg_iosfc_read(h: *mut NaiPvgHandle, offset: u64) -> u64;
    fn nai_pvg_iosfc_write(h: *mut NaiPvgHandle, offset: u64, value: u64);
    fn nai_pvg_pause(h: *mut NaiPvgHandle);
    fn nai_pvg_unpause(h: *mut NaiPvgHandle);
    fn nai_pvg_suspend_and_save(
        h: *mut NaiPvgHandle,
        recreate_for_live_resume: bool,
        out_pg_buf: *mut *mut u8,
        out_pg_len: *mut usize,
        out_iosfc_buf: *mut *mut u8,
        out_iosfc_len: *mut usize,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_pvg_free_buf(buf: *mut u8);
    fn nai_pvg_capture_png(
        h: *mut NaiPvgHandle,
        path_utf8: *const c_char,
        out_width: *mut u32,
        out_height: *mut u32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_pvg_get_display_info(h: *mut NaiPvgHandle, out_info: *mut DisplayFrameInfo) -> bool;
    fn nai_pvg_get_stats(h: *mut NaiPvgHandle, out_stats: *mut GpuDisplayStats);
}

struct IrqBridgeCtx {
    sink: Arc<dyn IrqSink>,
    gfx_spi_intid: u32,
    iosfc_spi_intid: u32,
}

struct FrameBridgeCtx {
    tx: watch::Sender<DisplayFrameInfo>,
}

extern "C" fn on_gfx_irq(ctx: *mut c_void, _vector: u32) {
    let ctx = unsafe { &*(ctx as *const IrqBridgeCtx) };
    // Edge-triggered pulse matching QEMU apple-gfx-mmio.m `qemu_irq_pulse(s->irq_gfx)`.
    ctx.sink.set_spi(ctx.gfx_spi_intid, true);
    ctx.sink.set_spi(ctx.gfx_spi_intid, false);
}

extern "C" fn on_iosfc_irq(ctx: *mut c_void, _vector: u32) {
    let ctx = unsafe { &*(ctx as *const IrqBridgeCtx) };
    ctx.sink.set_spi(ctx.iosfc_spi_intid, true);
    ctx.sink.set_spi(ctx.iosfc_spi_intid, false);
}

extern "C" fn on_frame_ready(ctx: *mut c_void, info: *const DisplayFrameInfo) {
    if ctx.is_null() || info.is_null() {
        return;
    }
    let ctx = unsafe { &*(ctx as *const FrameBridgeCtx) };
    let info = unsafe { *info };
    let _ = ctx.tx.send(info);
}

/// Owns the live `PGDevice`, `PGIOSurfaceHostDevice`, and `PGDisplay` instances for one VM.
pub struct ParavirtGpuSubsystem {
    handle: *mut NaiPvgHandle,
    // Kept alive until after `nai_pvg_destroy` completes so C callbacks never dangle.
    irq_ctx: *mut IrqBridgeCtx,
    frame_ctx: *mut FrameBridgeCtx,
    frame_rx: watch::Receiver<DisplayFrameInfo>,
    display_width: u32,
    display_height: u32,
}

unsafe impl Send for ParavirtGpuSubsystem {}
unsafe impl Sync for ParavirtGpuSubsystem {}

impl ParavirtGpuSubsystem {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ram_gpa: u64,
        ram_len: u64,
        ram_hva: *mut c_void,
        irq_sink: Arc<dyn IrqSink>,
        gfx_spi_intid: u32,
        iosfc_spi_intid: u32,
        display_width: u32,
        display_height: u32,
        restore_state: Option<&GpuSnapshotState>,
    ) -> Result<Arc<Self>> {
        let width = if display_width == 0 {
            1280
        } else {
            display_width
        };
        let height = if display_height == 0 {
            800
        } else {
            display_height
        };
        let irq_ctx = Box::into_raw(Box::new(IrqBridgeCtx {
            sink: irq_sink,
            gfx_spi_intid,
            iosfc_spi_intid,
        }));
        let (frame_tx, frame_rx) = watch::channel(DisplayFrameInfo {
            width,
            height,
            ..Default::default()
        });
        let frame_ctx = Box::into_raw(Box::new(FrameBridgeCtx { tx: frame_tx }));

        let (pg_ptr, pg_len, io_ptr, io_len) = match restore_state {
            Some(s) => (
                s.pg_device_state.as_ptr(),
                s.pg_device_state.len(),
                s.iosurface_state.as_ptr(),
                s.iosurface_state.len(),
            ),
            None => (ptr::null(), 0, ptr::null(), 0),
        };

        let cfg = NaiPvgConfig {
            ram_gpa,
            ram_len,
            ram_hva,
            gfx_mmio_len: nai_protocol::APV_GFX_SIZE,
            iosfc_mmio_len: nai_protocol::APV_IOSFC_SIZE,
            display_width: width,
            display_height: height,
            display_refresh_hz: 60,
            gfx_irq_cb: on_gfx_irq,
            iosfc_irq_cb: on_iosfc_irq,
            irq_ctx: irq_ctx as *mut c_void,
            frame_cb: on_frame_ready,
            frame_ctx: frame_ctx as *mut c_void,
            restore_pg_state: pg_ptr,
            restore_pg_state_len: pg_len,
            restore_iosfc_state: io_ptr,
            restore_iosfc_state_len: io_len,
        };

        let mut err_buf = [0 as c_char; 512];
        let handle = unsafe { nai_pvg_create(&cfg, err_buf.as_mut_ptr(), err_buf.len()) };
        if handle.is_null() {
            unsafe {
                drop(Box::from_raw(irq_ctx));
                drop(Box::from_raw(frame_ctx));
            }
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("ParavirtualizedGraphics init failed: {msg}");
        }

        // Seed watch channel with initial ring IOSurface IDs.
        let mut initial = DisplayFrameInfo::default();
        if unsafe { nai_pvg_get_display_info(handle, &mut initial) } {
            let ctx = unsafe { &*frame_ctx };
            let _ = ctx.tx.send(initial);
        }

        tracing::info!(
            width,
            height,
            epoch = initial.epoch,
            surface_ids = ?initial.surface_ids,
            restored = restore_state.is_some(),
            "initialized Apple ParavirtualizedGraphics with zero-copy IOSurface ring"
        );

        Ok(Arc::new(Self {
            handle,
            irq_ctx,
            frame_ctx,
            frame_rx,
            display_width: width,
            display_height: height,
        }))
    }

    /// Create the MMIO device adapter for `/arm-io/gfx` (`0x3020_0000`).
    pub fn gfx_mmio(self: &Arc<Self>) -> Arc<dyn MmioDevice> {
        Arc::new(ParavirtGfxMmio {
            gpu: Arc::clone(self),
        })
    }

    /// Create the MMIO device adapter for `/arm-io/iosurface-mapper` (`0x3021_0000`).
    pub fn iosfc_mmio(self: &Arc<Self>) -> Arc<dyn MmioDevice> {
        Arc::new(ParavirtIosfcMmio {
            gpu: Arc::clone(self),
        })
    }

    pub fn pause(&self) {
        unsafe { nai_pvg_pause(self.handle) };
    }

    pub fn unpause(&self) {
        unsafe { nai_pvg_unpause(self.handle) };
    }

    /// Current zero-copy `IOSurface` ring metadata (`width`, `height`, `epoch`, `active_slot`, `surface_ids`).
    pub fn display_info(&self) -> Result<DisplayFrameInfo> {
        let mut info = DisplayFrameInfo::default();
        if !unsafe { nai_pvg_get_display_info(self.handle, &mut info) } {
            bail!("GPU display not active");
        }
        Ok(info)
    }

    /// Subscribe to real-time zero-copy frame-ready notifications (zero polling).
    pub fn subscribe_frames(&self) -> watch::Receiver<DisplayFrameInfo> {
        self.frame_rx.clone()
    }

    /// Capture serializable GPU + IOSurface state while all vCPUs are paused.
    ///
    /// When `recreate_for_live_resume` is `true`, fresh `PGDevice` + `PGIOSurfaceHostDevice`
    /// instances are immediately restored from the saved state so the source VM can resume
    /// cleanly (Apple's `PGDevice` cannot be reused after `finishSuspend`).
    pub fn suspend_and_save(&self, recreate_for_live_resume: bool) -> Result<GpuSnapshotState> {
        let mut pg_ptr: *mut u8 = ptr::null_mut();
        let mut pg_len: usize = 0;
        let mut io_ptr: *mut u8 = ptr::null_mut();
        let mut io_len: usize = 0;
        let mut err_buf = [0 as c_char; 512];

        let ok = unsafe {
            nai_pvg_suspend_and_save(
                self.handle,
                recreate_for_live_resume,
                &mut pg_ptr,
                &mut pg_len,
                &mut io_ptr,
                &mut io_len,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("ParavirtualizedGraphics suspend/save failed: {msg}");
        }

        let pg_device_state = if pg_ptr.is_null() || pg_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(pg_ptr, pg_len) }.to_vec()
        };
        let iosurface_state = if io_ptr.is_null() || io_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(io_ptr, io_len) }.to_vec()
        };

        unsafe {
            nai_pvg_free_buf(pg_ptr);
            nai_pvg_free_buf(io_ptr);
        }

        let stats = self.stats();
        Ok(GpuSnapshotState {
            pg_device_state,
            iosurface_state,
            display_width: if stats.width > 0 {
                stats.width
            } else {
                self.display_width
            },
            display_height: if stats.height > 0 {
                stats.height
            } else {
                self.display_height
            },
        })
    }

    /// Capture the current guest compositor frame as a PNG file on the host.
    pub fn capture_png(&self, path: &Path) -> Result<(u32, u32)> {
        let cpath = CString::new(path.to_string_lossy().as_bytes())?;
        let mut w: u32 = 0;
        let mut h: u32 = 0;
        let mut err_buf = [0 as c_char; 512];
        let ok = unsafe {
            nai_pvg_capture_png(
                self.handle,
                cpath.as_ptr(),
                &mut w,
                &mut h,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("PNG screenshot capture failed: {msg}");
        }
        Ok((w, h))
    }

    pub fn stats(&self) -> GpuDisplayStats {
        let mut stats = GpuDisplayStats::default();
        unsafe { nai_pvg_get_stats(self.handle, &mut stats) };
        stats
    }
}

impl Drop for ParavirtGpuSubsystem {
    fn drop(&mut self) {
        unsafe {
            nai_pvg_destroy(self.handle);
            drop(Box::from_raw(self.irq_ctx));
            drop(Box::from_raw(self.frame_ctx));
        }
    }
}

struct ParavirtGfxMmio {
    gpu: Arc<ParavirtGpuSubsystem>,
}

impl MmioDevice for ParavirtGfxMmio {
    fn name(&self) -> &'static str {
        "apple-paravirt-gfx"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        unsafe { nai_pvg_gfx_read(self.gpu.handle, offset) as u64 }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        unsafe { nai_pvg_gfx_write(self.gpu.handle, offset, value as u32) };
    }
}

struct ParavirtIosfcMmio {
    gpu: Arc<ParavirtGpuSubsystem>,
}

impl MmioDevice for ParavirtIosfcMmio {
    fn name(&self) -> &'static str {
        "apple-paravirt-iosfc"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        unsafe { nai_pvg_iosfc_read(self.gpu.handle, offset) }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        unsafe { nai_pvg_iosfc_write(self.gpu.handle, offset, value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_devices::NullIrqSink;

    #[test]
    fn pvg_create_suspend_restore_and_live_recreate_roundtrip() {
        let ram_len: usize = 64 * 1024 * 1024;
        let ram_hva = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ram_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ram_hva, libc::MAP_FAILED);

        let gpu = ParavirtGpuSubsystem::new(
            nai_protocol::RAM_BASE_GPA,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            1280,
            800,
            None,
        )
        .expect("create PGDevice + PGIOSurfaceHostDevice");

        // Verify triple-buffered zero-copy IOSurface ring allocated immediately.
        let dinfo = gpu.display_info().expect("display_info");
        assert_eq!(dinfo.width, 1280);
        assert_eq!(dinfo.height, 800);
        assert!(dinfo.epoch >= 1);
        assert!(dinfo.surface_ids.iter().all(|&id| id != 0));

        // Live suspend + recreate (source VM stays alive after snapshot)
        let saved = gpu.suspend_and_save(true).expect("live suspend_and_save");
        assert!(!saved.pg_device_state.is_empty());
        assert!(!saved.iosurface_state.is_empty());
        let live_stats = gpu.stats();
        assert_eq!(live_stats.width, 1280);
        assert_eq!(live_stats.height, 800);

        drop(gpu);

        // Restore into a second independent instance (COW fork child)
        let gpu_child = ParavirtGpuSubsystem::new(
            nai_protocol::RAM_BASE_GPA,
            ram_len as u64,
            ram_hva,
            Arc::new(NullIrqSink),
            32 + 0x11,
            32 + 0x10,
            saved.display_width,
            saved.display_height,
            Some(&saved),
        )
        .expect("restore PGDevice + PGIOSurfaceHostDevice");

        let child_info = gpu_child.display_info().expect("child display_info");
        assert_eq!(child_info.width, 1280);
        assert_eq!(child_info.height, 800);
        assert!(child_info.surface_ids.iter().all(|&id| id != 0));

        drop(gpu_child);
        unsafe {
            libc::munmap(ram_hva, ram_len);
        }
    }
}
