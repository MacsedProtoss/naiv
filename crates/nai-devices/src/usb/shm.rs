//! Zero-copy NV12 shared memory ring (`NAICAM01`) for feeding one or more `nai-vmm`
//! virtual UVC cameras from a single host producer (or built-in test pattern).
//!
//! Layout (64-byte aligned header followed by `slot_count` contiguous NV12 slots):
//! - `0..8`:   `magic` (`b"NAICAM01"`)
//! - `8..12`:  `version` (`1`)
//! - `12..16`: `pixel_format` (`0x3231564E` = `'NV12'`)
//! - `16..20`: `width` (even, e.g. 640 or 1280)
//! - `20..24`: `height` (even, e.g. 480 or 720)
//! - `24..28`: `fps` (e.g. 15 or 30)
//! - `28..32`: `slot_count` (typically 3 for lock-free triple buffering)
//! - `32..36`: `slot_stride` (64-byte aligned, >= `width * height * 3 / 2`)
//! - `36..40`: `active_readers` (`AtomicU32`: incremented by streaming VMs so producers can pause when 0)
//! - `40..48`: `frame_seq` (`AtomicU64`: monotonically incremented with `Release` after writing slot `seq % slot_count`)
//! - `48..56`: `pts_ns` (`AtomicU64`: monotonic timestamp in nanoseconds)
//! - `56..64`: `reserved` (`0`)

use anyhow::{bail, Context, Result};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const SHM_MAGIC: [u8; 8] = *b"NAICAM01";
pub const SHM_VERSION: u32 = 1;
pub const PIXEL_FMT_NV12: u32 = 0x3231_564E; // 'NV12'
pub const SHM_HEADER_SIZE: usize = 64;

#[repr(C)]
struct ShmHeader {
    magic: [u8; 8],
    version: u32,
    pixel_format: u32,
    width: u32,
    height: u32,
    fps: u32,
    slot_count: u32,
    slot_stride: u32,
    active_readers: AtomicU32,
    frame_seq: AtomicU64,
    pts_ns: AtomicU64,
    reserved: u64,
}

const _: () = assert!(std::mem::size_of::<ShmHeader>() == SHM_HEADER_SIZE);

/// Compute NV12 byte size (`width * height * 3 / 2`).
pub fn nv12_frame_size(width: u32, height: u32) -> usize {
    (width as usize) * (height as usize) * 3 / 2
}

fn align64(v: usize) -> usize {
    (v + 63) & !63
}

/// Host-side shared-memory writer (`mmap(PROT_READ|PROT_WRITE, MAP_SHARED)`).
pub struct ShmCameraWriter {
    _file: File,
    ptr: NonNull<u8>,
    map_len: usize,
    width: u32,
    height: u32,
    fps: u32,
    slot_count: u32,
    slot_stride: usize,
}

unsafe impl Send for ShmCameraWriter {}
unsafe impl Sync for ShmCameraWriter {}

impl ShmCameraWriter {
    pub fn create(path: &Path, width: u32, height: u32, fps: u32, slot_count: u32) -> Result<Self> {
        if width < 16 || height < 16 || (width & 1) != 0 || (height & 1) != 0 {
            bail!("NV12 dimensions must be even and >= 16 (got {width}x{height})");
        }
        let slot_count = slot_count.max(2);
        let frame_bytes = nv12_frame_size(width, height);
        let slot_stride = align64(frame_bytes);
        let map_len = SHM_HEADER_SIZE + slot_stride * (slot_count as usize);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("create camera shm {}", path.display()))?;
        file.set_len(map_len as u64)
            .with_context(|| format!("resize camera shm {} to {map_len} bytes", path.display()))?;

        let raw = unsafe {
            use std::os::fd::AsRawFd;
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            bail!(
                "mmap camera shm {} failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        let ptr = NonNull::new(raw as *mut u8).unwrap();

        // Initialize header
        unsafe {
            let hdr = ptr.as_ptr() as *mut ShmHeader;
            (*hdr).magic = SHM_MAGIC;
            (*hdr).version = SHM_VERSION;
            (*hdr).pixel_format = PIXEL_FMT_NV12;
            (*hdr).width = width;
            (*hdr).height = height;
            (*hdr).fps = fps.max(1);
            (*hdr).slot_count = slot_count;
            (*hdr).slot_stride = slot_stride as u32;
            (*hdr).active_readers.store(0, Ordering::Relaxed);
            (*hdr).frame_seq.store(0, Ordering::Release);
            (*hdr).pts_ns.store(0, Ordering::Relaxed);
            (*hdr).reserved = 0;
        }

        Ok(Self {
            _file: file,
            ptr,
            map_len,
            width,
            height,
            fps: fps.max(1),
            slot_count,
            slot_stride,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn fps(&self) -> u32 {
        self.fps
    }

    pub fn frame_size(&self) -> usize {
        nv12_frame_size(self.width, self.height)
    }

    pub fn active_readers(&self) -> u32 {
        unsafe {
            (*(self.ptr.as_ptr() as *const ShmHeader))
                .active_readers
                .load(Ordering::Acquire)
        }
    }

    /// Write an NV12 frame into the next ring slot and atomically publish it.
    pub fn write_frame(&self, nv12: &[u8], pts_ns: u64) -> Result<u64> {
        let expected = self.frame_size();
        if nv12.len() < expected {
            bail!(
                "NV12 frame too small: got {} bytes, expected {expected}",
                nv12.len()
            );
        }
        unsafe {
            let hdr = &*(self.ptr.as_ptr() as *const ShmHeader);
            let next_seq = hdr.frame_seq.load(Ordering::Relaxed) + 1;
            let slot = ((next_seq - 1) % (self.slot_count as u64)) as usize;
            let dst = self
                .ptr
                .as_ptr()
                .add(SHM_HEADER_SIZE + slot * self.slot_stride);
            std::ptr::copy_nonoverlapping(nv12.as_ptr(), dst, expected);
            hdr.pts_ns.store(pts_ns, Ordering::Relaxed);
            hdr.frame_seq.store(next_seq, Ordering::Release);
            Ok(next_seq)
        }
    }
}

impl Drop for ShmCameraWriter {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.map_len);
        }
    }
}

/// VMM-side shared-memory reader. Multiple VMs can map the exact same file concurrently.
pub struct ShmCameraReader {
    _file: File,
    path: PathBuf,
    ptr: NonNull<u8>,
    map_len: usize,
    writable_header: bool,
    width: u32,
    height: u32,
    fps: u32,
    slot_count: u32,
    slot_stride: usize,
    streaming_counted: bool,
}

unsafe impl Send for ShmCameraReader {}
unsafe impl Sync for ShmCameraReader {}

impl ShmCameraReader {
    pub fn open(path: &Path) -> Result<Self> {
        // Prefer RW open so we can atomically bump `active_readers`; fall back to RO.
        let (file, writable_header) = match OpenOptions::new().read(true).write(true).open(path) {
            Ok(f) => (f, true),
            Err(_) => (
                OpenOptions::new()
                    .read(true)
                    .open(path)
                    .with_context(|| format!("open camera shm {}", path.display()))?,
                false,
            ),
        };
        let meta = file.metadata()?;
        let map_len = meta.len() as usize;
        if map_len < SHM_HEADER_SIZE {
            bail!(
                "camera shm {} too small ({map_len} bytes < {SHM_HEADER_SIZE})",
                path.display()
            );
        }
        let prot = if writable_header {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        let raw = unsafe {
            use std::os::fd::AsRawFd;
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                prot,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            bail!(
                "mmap camera shm {} failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        let ptr = NonNull::new(raw as *mut u8).unwrap();
        let (width, height, fps, slot_count, slot_stride) = unsafe {
            let hdr = &*(ptr.as_ptr() as *const ShmHeader);
            if hdr.magic != SHM_MAGIC {
                libc::munmap(raw, map_len);
                bail!("invalid camera shm magic in {}", path.display());
            }
            if hdr.version != SHM_VERSION {
                libc::munmap(raw, map_len);
                bail!(
                    "unsupported camera shm version {} in {}",
                    hdr.version,
                    path.display()
                );
            }
            if hdr.pixel_format != PIXEL_FMT_NV12 {
                libc::munmap(raw, map_len);
                bail!(
                    "unsupported camera shm pixel format 0x{:08x} (expected NV12)",
                    hdr.pixel_format
                );
            }
            let frame_bytes = nv12_frame_size(hdr.width, hdr.height);
            let slot_stride = hdr.slot_stride as usize;
            let needed = SHM_HEADER_SIZE + slot_stride.saturating_mul(hdr.slot_count as usize);
            if hdr.slot_count == 0 || slot_stride < frame_bytes || needed > map_len {
                libc::munmap(raw, map_len);
                bail!("corrupt camera shm geometry in {}", path.display());
            }
            (
                hdr.width,
                hdr.height,
                hdr.fps.max(1),
                hdr.slot_count,
                slot_stride,
            )
        };

        Ok(Self {
            _file: file,
            path: path.to_path_buf(),
            ptr,
            map_len,
            writable_header,
            width,
            height,
            fps,
            slot_count,
            slot_stride,
            streaming_counted: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn fps(&self) -> u32 {
        self.fps
    }

    pub fn frame_size(&self) -> usize {
        nv12_frame_size(self.width, self.height)
    }

    pub fn set_streaming(&mut self, active: bool) {
        if !self.writable_header || self.streaming_counted == active {
            return;
        }
        unsafe {
            let hdr = &*(self.ptr.as_ptr() as *const ShmHeader);
            if active {
                hdr.active_readers.fetch_add(1, Ordering::AcqRel);
            } else {
                hdr.active_readers.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.streaming_counted = active;
    }

    pub fn latest_seq(&self) -> u64 {
        unsafe {
            (*(self.ptr.as_ptr() as *const ShmHeader))
                .frame_seq
                .load(Ordering::Acquire)
        }
    }

    /// Borrow a raw pointer to the latest published NV12 slot if `seq > last_seq` (or any frame if `seq > 0`).
    /// Returns `(seq, ptr, len)`.
    pub fn latest_frame_ptr(&self) -> Option<(u64, *const u8, usize)> {
        let seq = self.latest_seq();
        if seq == 0 {
            return None;
        }
        let slot = ((seq - 1) % (self.slot_count as u64)) as usize;
        let ptr = unsafe {
            self.ptr
                .as_ptr()
                .add(SHM_HEADER_SIZE + slot * self.slot_stride)
        };
        Some((seq, ptr, self.frame_size()))
    }
}

impl Drop for ShmCameraReader {
    fn drop(&mut self) {
        self.set_streaming(false);
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.map_len);
        }
    }
}

/// Built-in animated NV12 color-bar test pattern generator (zero external dependencies).
pub struct TestPatternSource {
    width: u32,
    height: u32,
    fps: u32,
    frame_buf: Vec<u8>,
    frame_seq: u64,
}

impl TestPatternSource {
    pub fn new(width: u32, height: u32, fps: u32) -> Self {
        let w = (width.max(64)) & !1;
        let h = (height.max(64)) & !1;
        let mut s = Self {
            width: w,
            height: h,
            fps: fps.max(1),
            frame_buf: vec![0u8; nv12_frame_size(w, h)],
            frame_seq: 0,
        };
        s.render_base_bars();
        s
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn fps(&self) -> u32 {
        self.fps
    }

    fn render_base_bars(&mut self) {
        // 8 SMPTE-like BT.709 YUV color bars: White, Yellow, Cyan, Green, Magenta, Red, Blue, Black
        const BARS: [(u8, u8, u8); 8] = [
            (235, 128, 128),
            (210, 16, 146),
            (170, 166, 16),
            (145, 54, 34),
            (106, 202, 222),
            (81, 90, 240),
            (41, 240, 110),
            (16, 128, 128),
        ];
        let w = self.width as usize;
        let h = self.height as usize;
        let y_len = w * h;
        let (y_plane, uv_plane) = self.frame_buf.split_at_mut(y_len);

        for row in 0..h {
            let y_row = &mut y_plane[row * w..(row + 1) * w];
            for (x, px) in y_row.iter_mut().enumerate() {
                let bar = (x * 8 / w).min(7);
                *px = BARS[bar].0;
            }
        }
        for row in 0..(h / 2) {
            let uv_row = &mut uv_plane[row * w..(row + 1) * w];
            for x in (0..w).step_by(2) {
                let bar = (x * 8 / w).min(7);
                uv_row[x] = BARS[bar].1;
                uv_row[x + 1] = BARS[bar].2;
            }
        }
    }

    /// Generate next animated NV12 frame (moving white vertical bar across the lower band).
    pub fn next_frame(&mut self) -> (u64, &[u8]) {
        let w = self.width as usize;
        let h = self.height as usize;
        let band_top = (h * 3 / 4) & !1;
        let band_bot = (h * 7 / 8) & !1;
        let prev_x = ((self.frame_seq as usize * 8) % w) & !1;
        self.frame_seq += 1;
        let cur_x = ((self.frame_seq as usize * 8) % w) & !1;
        let bar_w = 24usize.min(w);

        // Clear previous moving bar & draw new bar in Y plane
        for row in band_top..band_bot {
            let row_off = row * w;
            for dx in 0..bar_w {
                let px = (prev_x + dx) % w;
                self.frame_buf[row_off + px] = 32;
            }
            for dx in 0..bar_w {
                let px = (cur_x + dx) % w;
                self.frame_buf[row_off + px] = 235;
            }
        }
        (self.frame_seq, &self.frame_buf)
    }
}
