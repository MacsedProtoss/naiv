//! Standard VirtIO 1.1 GPU 2D PCI device (`0x1af4:0x1050`, class `0x038000`).
//!
//! Implements the VIRTIO 1.2 §5.7 2D command set (`controlq` + `cursorq`) for PureDarwin
//! `IOVirtIOGPU.kext` (and future Linux `virtio-gpu` guests) with zero-polling frame flushes
//! and dynamic `VIRTIO_GPU_EVENT_DISPLAY` resize notifications.

use super::{Descriptor, VirtioBackend, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC};
use crate::bus::GuestMemory;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

/// Modern VirtIO 1.1 GPU PCI Device ID (`0x1040 + 16 = 0x1050`).
pub const VIRTIO_PCI_DEVICE_GPU: u16 = 0x1050;
/// Display controller PCI class (`0x038000`).
const PCI_CLASS_DISPLAY_OTHER: u32 = 0x0380_0000;

/// Config space event bit 0: primary display geometry changed (`GET_DISPLAY_INFO` required).
pub const VIRTIO_GPU_EVENT_DISPLAY: u32 = 1 << 0;

// 2D control commands
const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
// Cursor commands
const VIRTIO_GPU_CMD_UPDATE_CURSOR: u32 = 0x0300;
const VIRTIO_GPU_CMD_MOVE_CURSOR: u32 = 0x0301;

// Response codes
const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// Pixel formats (VIRTIO 1.2 §5.7.6.8)
const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;
const VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM: u32 = 4;
const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
const VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM: u32 = 68;
const VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM: u32 = 121;
const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 134;

const CTRL_HDR_LEN: usize = 24;
const MAX_SCANOUTS: usize = 16;
const MAX_RESOURCE_DIM: u32 = 8192;

/// Host display consumer notified whenever the guest flushes scanout 0 or updates the cursor.
pub trait VirtioGpuDisplaySink: Send + Sync {
    /// Deliver a complete scanout frame in host-endian 32-bit `BGRA` (`B, G, R, A` byte order).
    /// Return true only after presenting the frame. Do not re-enter the GPU.
    fn on_flush_bgra(&self, width: u32, height: u32, stride_bytes: u32, bgra_pixels: &[u8])
        -> bool;

    /// Optional hardware cursor glyph/visibility update (`RGBA` bytes when `rgba_pixels` is `Some`).
    fn on_cursor(
        &self,
        _visible: bool,
        _width: u32,
        _height: u32,
        _hot_x: u32,
        _hot_y: u32,
        _rgba_pixels: Option<&[u8]>,
    ) {
    }
}

#[derive(Clone, Debug)]
struct BackingEntry {
    addr: u64,
    length: u32,
}

#[derive(Clone, Debug)]
struct Resource2D {
    format: u32,
    width: u32,
    height: u32,
    /// Host-side pixel buffer converted to 32-bit BGRA (4 bytes/pixel, stride = `width * 4`).
    bgra: Vec<u8>,
    backing: Vec<BackingEntry>,
}

struct GpuState {
    display_width: u32,
    display_height: u32,
    events_read: u32,
    scanout0_resource: u32,
    resources: HashMap<u32, Resource2D>,
    scanout_active: bool,
}

/// Standard VirtIO 1.1 GPU 2D backend (`0x1af4:0x1050`).
pub struct VirtioGpuBackend {
    state: Mutex<GpuState>,
    sink: Arc<dyn VirtioGpuDisplaySink>,
}

impl VirtioGpuBackend {
    pub fn new(width: u32, height: u32, sink: Arc<dyn VirtioGpuDisplaySink>) -> Self {
        Self {
            state: Mutex::new(GpuState {
                display_width: width.clamp(320, MAX_RESOURCE_DIM),
                display_height: height.clamp(200, MAX_RESOURCE_DIM),
                events_read: 0,
                scanout0_resource: 0,
                resources: HashMap::new(),
                scanout_active: false,
            }),
            sink,
        }
    }

    pub fn scanout_active(&self) -> bool {
        self.state.lock().scanout_active
    }

    /// Serialize fallback writes with the first scanout frame. Reading guest
    /// RAM can take long enough for ownership to change before presentation.
    pub fn present_if_inactive<T>(&self, present: impl FnOnce() -> T) -> Option<T> {
        let state = self.state.lock();
        (!state.scanout_active).then(present)
    }

    /// Current advertised scanout 0 dimensions `(width, height)`.
    pub fn display_size(&self) -> (u32, u32) {
        let g = self.state.lock();
        (g.display_width, g.display_height)
    }

    /// Propose a new display geometry and raise `VIRTIO_GPU_EVENT_DISPLAY`.
    /// Callers should follow up with `VirtioPciDevice::notify_config_change()` so the guest
    /// immediately re-queries `GET_DISPLAY_INFO` and recreates its 2D scanout resource.
    pub fn request_resize(&self, width: u32, height: u32) {
        let mut g = self.state.lock();
        g.display_width = width.clamp(320, MAX_RESOURCE_DIM);
        g.display_height = height.clamp(200, MAX_RESOURCE_DIM);
        g.events_read |= VIRTIO_GPU_EVENT_DISPLAY;
    }

    fn read_chain_request(chain: &[Descriptor], mem: &dyn GuestMemory) -> Option<Vec<u8>> {
        let total: usize = chain
            .iter()
            .filter(|d| !d.is_write_only())
            .map(|d| d.len as usize)
            .sum();
        if !(CTRL_HDR_LEN..=16 * 1024 * 1024).contains(&total) {
            return None;
        }
        let mut buf = vec![0u8; total];
        let mut off = 0usize;
        for d in chain.iter().filter(|d| !d.is_write_only()) {
            let n = d.len as usize;
            mem.read_bytes(d.addr, &mut buf[off..off + n]).ok()?;
            off += n;
        }
        Some(buf)
    }

    fn write_chain_response(chain: &[Descriptor], mem: &dyn GuestMemory, resp: &[u8]) -> u32 {
        let mut off = 0usize;
        for d in chain.iter().filter(|d| d.is_write_only()) {
            if off >= resp.len() {
                break;
            }
            let n = (d.len as usize).min(resp.len() - off);
            if mem.write_bytes(d.addr, &resp[off..off + n]).is_err() {
                break;
            }
            off += n;
        }
        off as u32
    }

    fn handle_control(&self, req: &[u8], mem: &dyn GuestMemory) -> Vec<u8> {
        let cmd_type = u32::from_le_bytes(req[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(req[4..8].try_into().unwrap());
        let fence_id = u64::from_le_bytes(req[8..16].try_into().unwrap());
        let ctx_id = u32::from_le_bytes(req[16..20].try_into().unwrap());

        let make_hdr = |resp_type: u32, extra_len: usize| -> Vec<u8> {
            let mut out = vec![0u8; CTRL_HDR_LEN + extra_len];
            out[0..4].copy_from_slice(&resp_type.to_le_bytes());
            out[4..8].copy_from_slice(&flags.to_le_bytes());
            out[8..16].copy_from_slice(&fence_id.to_le_bytes());
            out[16..20].copy_from_slice(&ctx_id.to_le_bytes());
            out
        };

        match cmd_type {
            VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                let (w, h) = {
                    let g = self.state.lock();
                    (g.display_width, g.display_height)
                };
                tracing::info!(width = w, height = h, "virtio-gpu: GET_DISPLAY_INFO");
                // 16 pmodes * 24 bytes = 384 bytes
                let mut out = make_hdr(VIRTIO_GPU_RESP_OK_DISPLAY_INFO, MAX_SCANOUTS * 24);
                // pmode[0]: rect { x=0, y=0, width=w, height=h }, enabled=1, flags=0
                let p0 = CTRL_HDR_LEN;
                out[p0 + 8..p0 + 12].copy_from_slice(&w.to_le_bytes());
                out[p0 + 12..p0 + 16].copy_from_slice(&h.to_le_bytes());
                out[p0 + 16..p0 + 20].copy_from_slice(&1u32.to_le_bytes());
                out
            }

            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                if req.len() < CTRL_HDR_LEN + 16 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let res_id = u32::from_le_bytes(req[24..28].try_into().unwrap());
                let format = u32::from_le_bytes(req[28..32].try_into().unwrap());
                let width = u32::from_le_bytes(req[32..36].try_into().unwrap());
                let height = u32::from_le_bytes(req[36..40].try_into().unwrap());
                if res_id == 0
                    || width == 0
                    || height == 0
                    || width > MAX_RESOURCE_DIM
                    || height > MAX_RESOURCE_DIM
                {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let byte_len = (width as usize)
                    .saturating_mul(height as usize)
                    .saturating_mul(4);
                let mut g = self.state.lock();
                if g.resources.contains_key(&res_id) {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, 0);
                }
                g.resources.insert(
                    res_id,
                    Resource2D {
                        format,
                        width,
                        height,
                        bgra: vec![0u8; byte_len],
                        backing: Vec::new(),
                    },
                );
                make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
            }

            VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                if req.len() < CTRL_HDR_LEN + 8 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let res_id = u32::from_le_bytes(req[24..28].try_into().unwrap());
                let mut g = self.state.lock();
                if g.scanout0_resource == res_id {
                    g.scanout0_resource = 0;
                    g.scanout_active = false;
                }
                g.resources.remove(&res_id);
                make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
            }

            VIRTIO_GPU_CMD_SET_SCANOUT => {
                if req.len() < CTRL_HDR_LEN + 24 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let scanout_id = u32::from_le_bytes(req[40..44].try_into().unwrap());
                let res_id = u32::from_le_bytes(req[44..48].try_into().unwrap());
                if scanout_id != 0 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID, 0);
                }
                let mut g = self.state.lock();
                if res_id != 0 && !g.resources.contains_key(&res_id) {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, 0);
                }
                if g.scanout0_resource != res_id {
                    g.scanout0_resource = res_id;
                    g.scanout_active = false;
                }
                make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
            }

            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                if req.len() < CTRL_HDR_LEN + 8 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let res_id = u32::from_le_bytes(req[24..28].try_into().unwrap());
                let nr_entries = u32::from_le_bytes(req[28..32].try_into().unwrap()) as usize;
                let needed = CTRL_HDR_LEN + 8 + nr_entries.saturating_mul(16);
                if req.len() < needed {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let mut entries = Vec::with_capacity(nr_entries);
                for i in 0..nr_entries {
                    let off = CTRL_HDR_LEN + 8 + i * 16;
                    let addr = u64::from_le_bytes(req[off..off + 8].try_into().unwrap());
                    let length = u32::from_le_bytes(req[off + 8..off + 12].try_into().unwrap());
                    entries.push(BackingEntry { addr, length });
                }
                let mut g = self.state.lock();
                let Some(res) = g.resources.get_mut(&res_id) else {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, 0);
                };
                res.backing = entries;
                make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
            }

            VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING => {
                if req.len() < CTRL_HDR_LEN + 8 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let res_id = u32::from_le_bytes(req[24..28].try_into().unwrap());
                let mut g = self.state.lock();
                if let Some(res) = g.resources.get_mut(&res_id) {
                    res.backing.clear();
                    make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
                } else {
                    make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, 0)
                }
            }

            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                if req.len() < CTRL_HDR_LEN + 32 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let rx = u32::from_le_bytes(req[24..28].try_into().unwrap());
                let ry = u32::from_le_bytes(req[28..32].try_into().unwrap());
                let rw = u32::from_le_bytes(req[32..36].try_into().unwrap());
                let rh = u32::from_le_bytes(req[36..40].try_into().unwrap());
                let offset = u64::from_le_bytes(req[40..48].try_into().unwrap());
                let res_id = u32::from_le_bytes(req[48..52].try_into().unwrap());

                let mut g = self.state.lock();
                let Some(res) = g.resources.get_mut(&res_id) else {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, 0);
                };
                if rx.saturating_add(rw) > res.width || ry.saturating_add(rh) > res.height {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let stride = (res.width as u64) * 4;
                let row_bytes = (rw as usize) * 4;
                let mut row_tmp = vec![0u8; row_bytes];
                for row in 0..rh {
                    let src_off = offset + (row as u64) * stride;
                    if read_from_backing(&res.backing, mem, src_off, &mut row_tmp).is_err() {
                        return make_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, 0);
                    }
                    let dst_off =
                        (((ry + row) as usize) * (res.width as usize) + (rx as usize)) * 4;
                    convert_pixels_to_bgra(
                        res.format,
                        &row_tmp,
                        &mut res.bgra[dst_off..dst_off + row_bytes],
                    );
                }
                make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
            }

            VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                if req.len() < CTRL_HDR_LEN + 24 {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0);
                }
                let res_id = u32::from_le_bytes(req[40..44].try_into().unwrap());
                let mut g = self.state.lock();
                let Some(res) = g.resources.get(&res_id) else {
                    return make_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, 0);
                };
                if g.scanout0_resource == res_id
                    && self
                        .sink
                        .on_flush_bgra(res.width, res.height, res.width * 4, &res.bgra)
                {
                    g.scanout_active = true;
                }
                make_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0)
            }

            _ => make_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, 0),
        }
    }

    fn handle_cursor(&self, req: &[u8]) {
        if req.len() < CTRL_HDR_LEN + 32 {
            return;
        }
        let cmd_type = u32::from_le_bytes(req[0..4].try_into().unwrap());
        let res_id = u32::from_le_bytes(req[40..44].try_into().unwrap());
        let hot_x = u32::from_le_bytes(req[44..48].try_into().unwrap());
        let hot_y = u32::from_le_bytes(req[48..52].try_into().unwrap());
        if cmd_type == VIRTIO_GPU_CMD_UPDATE_CURSOR {
            if res_id == 0 {
                self.sink.on_cursor(false, 0, 0, 0, 0, None);
            } else {
                let glyph = {
                    let g = self.state.lock();
                    g.resources.get(&res_id).map(|r| {
                        // Convert BGRA -> RGBA for CursorState glyph transport
                        let mut rgba = vec![0u8; r.bgra.len()];
                        for (src, dst) in r
                            .bgra
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
                        {
                            dst[0] = src[2];
                            dst[1] = src[1];
                            dst[2] = src[0];
                            dst[3] = src[3];
                        }
                        (r.width, r.height, rgba)
                    })
                };
                if let Some((w, h, rgba)) = glyph {
                    self.sink.on_cursor(true, w, h, hot_x, hot_y, Some(&rgba));
                }
            }
        } else if cmd_type == VIRTIO_GPU_CMD_MOVE_CURSOR {
            // Cursor movement is tracked natively by the host window pointer; ignore cleanly.
        }
    }
}

fn read_from_backing(
    backing: &[BackingEntry],
    mem: &dyn GuestMemory,
    mut byte_off: u64,
    dst: &mut [u8],
) -> anyhow::Result<()> {
    let mut written = 0usize;
    for entry in backing {
        let elen = entry.length as u64;
        if byte_off >= elen {
            byte_off -= elen;
            continue;
        }
        let avail = (elen - byte_off) as usize;
        let n = avail.min(dst.len() - written);
        mem.read_bytes(entry.addr + byte_off, &mut dst[written..written + n])?;
        written += n;
        byte_off = 0;
        if written == dst.len() {
            return Ok(());
        }
    }
    anyhow::bail!("virtio-gpu backing shorter than transfer length")
}

fn convert_pixels_to_bgra(format: u32, src: &[u8], dst: &mut [u8]) {
    match format {
        VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM => dst.copy_from_slice(src),
        VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM => {
            for (s, d) in src
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst.as_chunks_mut::<4>().0.iter_mut())
            {
                d[0] = s[0];
                d[1] = s[1];
                d[2] = s[2];
                d[3] = 0xff;
            }
        }
        VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM | VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM => {
            for (s, d) in src
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst.as_chunks_mut::<4>().0.iter_mut())
            {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = s[3];
            }
        }
        VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM | VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM => {
            for (s, d) in src
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst.as_chunks_mut::<4>().0.iter_mut())
            {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = 0xff;
            }
        }
        VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM | VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM => {
            for (s, d) in src
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst.as_chunks_mut::<4>().0.iter_mut())
            {
                d[0] = s[3];
                d[1] = s[2];
                d[2] = s[1];
                d[3] = if format == VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM {
                    0xff
                } else {
                    s[0]
                };
            }
        }
        _ => dst.copy_from_slice(src),
    }
}

impl VirtioBackend for VirtioGpuBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_GPU
    }

    fn pci_class_code(&self) -> u32 {
        PCI_CLASS_DISPLAY_OTHER
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn num_queues(&self) -> usize {
        2 // 0 = controlq, 1 = cursorq
    }

    fn read_config(&self, offset: u64, size: u8) -> u64 {
        let g = self.state.lock();
        let mut cfg = [0u8; 16];
        cfg[0..4].copy_from_slice(&g.events_read.to_le_bytes());
        cfg[4..8].copy_from_slice(&0u32.to_le_bytes()); // events_clear (write-only)
        cfg[8..12].copy_from_slice(&1u32.to_le_bytes()); // num_scanouts = 1
        cfg[12..16].copy_from_slice(&0u32.to_le_bytes()); // num_capsets = 0
        let off = offset as usize;
        if off >= cfg.len() {
            return 0;
        }
        let mut v = 0u64;
        for i in 0..(size as usize) {
            if off + i < cfg.len() {
                v |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        v
    }

    fn write_config(&self, offset: u64, _size: u8, value: u64) {
        if offset == 4 {
            let mut g = self.state.lock();
            g.events_read &= !(value as u32);
        }
    }

    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        let req = Self::read_chain_request(chain, mem)?;
        if q_idx == 1 {
            self.handle_cursor(&req);
            return Some(0);
        }
        let resp = self.handle_control(&req, mem);
        Some(Self::write_chain_response(chain, mem, &resp))
    }

    fn on_reset(&self) {
        let mut g = self.state.lock();
        g.events_read = 0;
        g.scanout0_resource = 0;
        g.scanout_active = false;
        g.resources.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::VRING_DESC_F_WRITE;

    struct VecMem(Mutex<Vec<u8>>);
    impl GuestMemory for VecMem {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            let g = self.0.lock();
            let off = gpa as usize;
            dst.copy_from_slice(&g[off..off + dst.len()]);
            Ok(())
        }
        fn write_bytes(&self, gpa: u64, src: &[u8]) -> anyhow::Result<()> {
            let mut g = self.0.lock();
            let off = gpa as usize;
            g[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    struct CaptureSink(Mutex<Vec<(u32, u32, Vec<u8>)>>);
    impl VirtioGpuDisplaySink for CaptureSink {
        fn on_flush_bgra(&self, width: u32, height: u32, _stride: u32, bgra_pixels: &[u8]) -> bool {
            self.0.lock().push((width, height, bgra_pixels.to_vec()));
            true
        }
    }

    fn run_cmd(gpu: &VirtioGpuBackend, mem: &VecMem, req: &[u8], resp_cap: usize) -> Vec<u8> {
        let req_addr = 0x1000u64;
        let resp_addr = 0x2000u64;
        mem.write_bytes(req_addr, req).unwrap();
        let chain = [
            Descriptor {
                addr: req_addr,
                len: req.len() as u32,
                flags: 0,
            },
            Descriptor {
                addr: resp_addr,
                len: resp_cap as u32,
                flags: VRING_DESC_F_WRITE,
            },
        ];
        let written = gpu.process_chain(0, &chain, mem).unwrap() as usize;
        let mut resp = vec![0u8; written];
        mem.read_bytes(resp_addr, &mut resp).unwrap();
        resp
    }

    #[test]
    fn only_successful_bound_scanout_owns_the_display() {
        struct FailFirst(std::sync::atomic::AtomicUsize);
        impl VirtioGpuDisplaySink for FailFirst {
            fn on_flush_bgra(&self, _: u32, _: u32, _: u32, _: &[u8]) -> bool {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 0
            }
        }
        let mem = VecMem(Mutex::new(vec![0; 64 * 1024]));
        let sink = Arc::new(FailFirst(0.into()));
        let gpu = VirtioGpuBackend::new(640, 480, sink.clone());
        let cmd = |op: u32, id: u32| {
            let mut req = [0u8; 48];
            req[..4].copy_from_slice(&op.to_le_bytes());
            let offset = match op {
                VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                    req[28..32].copy_from_slice(&VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM.to_le_bytes());
                    req[32..36].copy_from_slice(&4u32.to_le_bytes());
                    req[36..40].copy_from_slice(&2u32.to_le_bytes());
                    24
                }
                VIRTIO_GPU_CMD_SET_SCANOUT => 44,
                VIRTIO_GPU_CMD_RESOURCE_FLUSH => 40,
                VIRTIO_GPU_CMD_RESOURCE_UNREF => 24,
                _ => unreachable!(),
            };
            req[offset..offset + 4].copy_from_slice(&id.to_le_bytes());
            let reply = run_cmd(&gpu, &mem, &req, 24);
            assert_eq!(&reply[..4], &VIRTIO_GPU_RESP_OK_NODATA.to_le_bytes());
        };
        cmd(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, 7);
        cmd(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, 8);
        cmd(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 7);
        cmd(VIRTIO_GPU_CMD_SET_SCANOUT, 7);
        cmd(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 8);
        assert_eq!(sink.0.load(std::sync::atomic::Ordering::Relaxed), 0);
        cmd(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 7);
        assert!(!gpu.scanout_active());
        cmd(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 7);
        assert!(gpu.present_if_inactive(|| ()).is_none());
        cmd(VIRTIO_GPU_CMD_SET_SCANOUT, 0);
        assert!(!gpu.scanout_active());
        cmd(VIRTIO_GPU_CMD_SET_SCANOUT, 7);
        cmd(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 7);
        assert!(gpu.scanout_active());
        cmd(VIRTIO_GPU_CMD_RESOURCE_UNREF, 7);
        assert!(!gpu.scanout_active());
        cmd(VIRTIO_GPU_CMD_SET_SCANOUT, 8);
        cmd(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 8);
        assert!(gpu.scanout_active());
        gpu.on_reset();
        assert!(gpu.present_if_inactive(|| ()).is_some());
    }

    #[test]
    fn virtio_gpu_2d_full_scanout_transfer_flush_and_resize_event() {
        let mem = VecMem(Mutex::new(vec![0u8; 64 * 1024]));
        let sink = Arc::new(CaptureSink(Mutex::new(Vec::new())));
        let gpu = VirtioGpuBackend::new(640, 480, sink.clone());

        // 1. GET_DISPLAY_INFO
        let mut req = vec![0u8; 24];
        req[0..4].copy_from_slice(&VIRTIO_GPU_CMD_GET_DISPLAY_INFO.to_le_bytes());
        let resp = run_cmd(&gpu, &mem, &req, 512);
        assert_eq!(
            u32::from_le_bytes(resp[0..4].try_into().unwrap()),
            VIRTIO_GPU_RESP_OK_DISPLAY_INFO
        );
        assert_eq!(u32::from_le_bytes(resp[32..36].try_into().unwrap()), 640);
        assert_eq!(u32::from_le_bytes(resp[36..40].try_into().unwrap()), 480);

        // 2. RESOURCE_CREATE_2D (4x2 RGBA)
        let mut create = vec![0u8; 40];
        create[0..4].copy_from_slice(&VIRTIO_GPU_CMD_RESOURCE_CREATE_2D.to_le_bytes());
        create[24..28].copy_from_slice(&7u32.to_le_bytes()); // res_id = 7
        create[28..32].copy_from_slice(&VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM.to_le_bytes());
        create[32..36].copy_from_slice(&4u32.to_le_bytes());
        create[36..40].copy_from_slice(&2u32.to_le_bytes());
        let r = run_cmd(&gpu, &mem, &create, 24);
        assert_eq!(
            u32::from_le_bytes(r[0..4].try_into().unwrap()),
            VIRTIO_GPU_RESP_OK_NODATA
        );

        // 3. ATTACH_BACKING at GPA 0x8000 with known RGBA pixels [0x11, 0x22, 0x33, 0xff]
        let backing_gpa = 0x8000u64;
        let mut rgba = Vec::new();
        for _ in 0..8 {
            rgba.extend_from_slice(&[0x11, 0x22, 0x33, 0xff]);
        }
        mem.write_bytes(backing_gpa, &rgba).unwrap();
        let mut attach = vec![0u8; 48];
        attach[0..4].copy_from_slice(&VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING.to_le_bytes());
        attach[24..28].copy_from_slice(&7u32.to_le_bytes());
        attach[28..32].copy_from_slice(&1u32.to_le_bytes());
        attach[32..40].copy_from_slice(&backing_gpa.to_le_bytes());
        attach[40..44].copy_from_slice(&32u32.to_le_bytes());
        let r = run_cmd(&gpu, &mem, &attach, 24);
        assert_eq!(
            u32::from_le_bytes(r[0..4].try_into().unwrap()),
            VIRTIO_GPU_RESP_OK_NODATA
        );

        // 4. SET_SCANOUT (scanout 0 -> res 7)
        let mut scanout = vec![0u8; 48];
        scanout[0..4].copy_from_slice(&VIRTIO_GPU_CMD_SET_SCANOUT.to_le_bytes());
        scanout[40..44].copy_from_slice(&0u32.to_le_bytes());
        scanout[44..48].copy_from_slice(&7u32.to_le_bytes());
        let r = run_cmd(&gpu, &mem, &scanout, 24);
        assert_eq!(
            u32::from_le_bytes(r[0..4].try_into().unwrap()),
            VIRTIO_GPU_RESP_OK_NODATA
        );

        // 5. TRANSFER_TO_HOST_2D + RESOURCE_FLUSH
        let mut xfer = vec![0u8; 56];
        xfer[0..4].copy_from_slice(&VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D.to_le_bytes());
        xfer[32..36].copy_from_slice(&4u32.to_le_bytes());
        xfer[36..40].copy_from_slice(&2u32.to_le_bytes());
        xfer[48..52].copy_from_slice(&7u32.to_le_bytes());
        let r = run_cmd(&gpu, &mem, &xfer, 24);
        assert_eq!(
            u32::from_le_bytes(r[0..4].try_into().unwrap()),
            VIRTIO_GPU_RESP_OK_NODATA
        );

        let mut flush = vec![0u8; 48];
        flush[0..4].copy_from_slice(&VIRTIO_GPU_CMD_RESOURCE_FLUSH.to_le_bytes());
        flush[40..44].copy_from_slice(&7u32.to_le_bytes());
        let r = run_cmd(&gpu, &mem, &flush, 24);
        assert_eq!(
            u32::from_le_bytes(r[0..4].try_into().unwrap()),
            VIRTIO_GPU_RESP_OK_NODATA
        );

        let frames = sink.0.lock();
        assert_eq!(frames.len(), 1);
        assert_eq!((frames[0].0, frames[0].1), (4, 2));
        // RGBA [0x11, 0x22, 0x33, 0xff] converted to BGRA [0x33, 0x22, 0x11, 0xff]
        assert_eq!(&frames[0].2[0..4], &[0x33, 0x22, 0x11, 0xff]);

        // 6. Dynamic resize event -> events_read bit 0 set & cleared via events_clear
        gpu.request_resize(1920, 1080);
        assert_eq!(gpu.read_config(0, 4) as u32, VIRTIO_GPU_EVENT_DISPLAY);
        gpu.write_config(4, 4, VIRTIO_GPU_EVENT_DISPLAY as u64);
        assert_eq!(gpu.read_config(0, 4) as u32, 0);
    }
}
