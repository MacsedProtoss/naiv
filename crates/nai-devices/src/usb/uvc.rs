//! USB 3.0 UVC 1.1 Virtual Camera (Bulk IN, uncompressed NV12).
//!
//! Designed to bind natively to stock macOS `IOUSBHostFamily` +
//! `com.apple.DriverKit-UVCUserService.dext` + `UVCAssistant` / `AVFoundation`
//! with zero guest kernel code.
//!
//! Key performance optimizations:
//! - End-to-end uncompressed NV12 (zero Host encode, zero Guest decode, zero CSC).
//! - Negotiates frame-sized `dwMaxPayloadTransferSize` in `VS_PROBE`/`VS_COMMIT`
//!   so Guest posts full-frame Bulk IN TDs -> 1 MSI-X interrupt per frame.
//! - Supports arbitrary TD sizes gracefully (multi-TD payloads emit EOF + Short Packet
//!   on the final TD).
//! - Consumer-driven `active_readers` accounting in `ShmCameraReader`.

use crate::usb::overlay::LabelOverlay;
use crate::usb::shm::{nv12_frame_size, ShmCameraReader, TestPatternSource};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// Standard USB descriptor types
const USB_DT_DEVICE: u8 = 0x01;
const USB_DT_CONFIG: u8 = 0x02;
const USB_DT_STRING: u8 = 0x03;
const USB_DT_INTERFACE: u8 = 0x04;
const USB_DT_ENDPOINT: u8 = 0x05;
const USB_DT_IAD: u8 = 0x0B;
const USB_DT_BOS: u8 = 0x0F;
const USB_DT_DEVICE_CAPABILITY: u8 = 0x10;
const USB_DT_CS_INTERFACE: u8 = 0x24;
const USB_DT_SS_ENDPOINT_COMP: u8 = 0x30;

// Standard USB requests
const USB_REQ_GET_STATUS: u8 = 0x00;
const USB_REQ_CLEAR_FEATURE: u8 = 0x01;
const USB_REQ_SET_FEATURE: u8 = 0x03;
const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
const USB_REQ_GET_CONFIGURATION: u8 = 0x08;
const USB_REQ_SET_CONFIGURATION: u8 = 0x09;
const USB_REQ_GET_INTERFACE: u8 = 0x0A;
const USB_REQ_SET_INTERFACE: u8 = 0x0B;
const USB_REQ_SET_SEL: u8 = 0x30;
const USB_REQ_SET_ISOCH_DELAY: u8 = 0x31;

// UVC Class-specific requests
const UVC_SET_CUR: u8 = 0x01;
const UVC_GET_CUR: u8 = 0x81;
const UVC_GET_MIN: u8 = 0x82;
const UVC_GET_MAX: u8 = 0x83;
const UVC_GET_RES: u8 = 0x84;
const UVC_GET_LEN: u8 = 0x85;
const UVC_GET_INFO: u8 = 0x86;
const UVC_GET_DEF: u8 = 0x87;

// UVC VideoStreaming control selectors
const UVC_VS_PROBE_CONTROL: u8 = 0x01;
const UVC_VS_COMMIT_CONTROL: u8 = 0x02;

// UVC VideoControl control selectors
const UVC_VC_REQUEST_ERROR_CODE_CONTROL: u8 = 0x02;

// UVC Bulk IN endpoint address (EP 1 IN -> xHCI DCI = 3)
pub const UVC_BULK_IN_EP: u8 = 0x81;
pub const UVC_BULK_IN_DCI: u8 = 3;

/// NV12 GUID: `{3231564E-0000-0010-8000-00AA00389B71}`
const UVC_GUID_NV12: [u8; 16] = [
    b'N', b'V', b'1', b'2', 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// UVC 1.1 `VideoProbeCommitControl` wire size (26 bytes).
const UVC_PROBE_COMMIT_LEN: usize = 26;

/// UVC payload header length (minimal 2-byte header: `[bHeaderLength=2, bmHeaderInfo]`).
pub const UVC_PAYLOAD_HDR_LEN: usize = 2;

/// Camera frame source specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CameraSourceSpec {
    /// Read NV12 frames from a shared-memory ring file (`NAICAM01`).
    Shm { path: PathBuf },
    /// Built-in animated NV12 SMPTE color bars.
    TestPattern {
        #[serde(default = "default_width")]
        width: u32,
        #[serde(default = "default_height")]
        height: u32,
        #[serde(default = "default_fps")]
        fps: u32,
    },
}

fn default_width() -> u32 {
    640
}
fn default_height() -> u32 {
    480
}
fn default_fps() -> u32 {
    30
}

impl CameraSourceSpec {
    /// Parse a CLI / config camera spec string:
    /// - `"test-pattern"` (640x480@30)
    /// - `"test-pattern:1280x720@30"` or `"test-pattern:640x480"`
    /// - `"shm:/path/to/camera.shm"` or `"/path/to/camera.shm"`
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s == "test-pattern" || s == "test" {
            return Ok(Self::TestPattern {
                width: default_width(),
                height: default_height(),
                fps: default_fps(),
            });
        }
        if let Some(rest) = s.strip_prefix("test-pattern:") {
            let (dims, fps) = match rest.split_once('@') {
                Some((d, f)) => (
                    d,
                    f.parse::<u32>()
                        .map_err(|e| anyhow::anyhow!("invalid fps '{f}': {e}"))?,
                ),
                None => (rest, default_fps()),
            };
            let (w_s, h_s) = dims
                .split_once('x')
                .ok_or_else(|| anyhow::anyhow!("expected WxH in '{raw}'"))?;
            let width = w_s
                .parse::<u32>()
                .map_err(|e| anyhow::anyhow!("invalid width '{w_s}': {e}"))?;
            let height = h_s
                .parse::<u32>()
                .map_err(|e| anyhow::anyhow!("invalid height '{h_s}': {e}"))?;
            anyhow::ensure!(
                (16..=4096).contains(&width)
                    && (16..=4096).contains(&height)
                    && width % 2 == 0
                    && height % 2 == 0
                    && (1..=120).contains(&fps),
                "invalid test-pattern geometry {}x{}@{} (must be even 16..=4096, fps 1..=120)",
                width,
                height,
                fps
            );
            return Ok(Self::TestPattern { width, height, fps });
        }
        if let Some(path) = s.strip_prefix("shm:") {
            anyhow::ensure!(!path.is_empty(), "empty shm path in '{raw}'");
            return Ok(Self::Shm {
                path: PathBuf::from(path),
            });
        }
        if s.starts_with('/') || s.ends_with(".shm") {
            return Ok(Self::Shm {
                path: PathBuf::from(s),
            });
        }
        anyhow::bail!(
            "invalid camera spec '{raw}'; expected 'test-pattern[:WxH[@fps]]' or 'shm:/path/to/file.shm'"
        )
    }
}

/// Live camera status returned by `status` / `camera_status` RPC.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CameraStatus {
    pub attached: bool,
    pub streaming: bool,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub label: Option<String>,
    pub source: Option<String>,
    pub frames_delivered: u64,
}

enum FrameSource {
    Shm(ShmCameraReader),
    Test(TestPatternSource),
}

impl FrameSource {
    fn width(&self) -> u32 {
        match self {
            FrameSource::Shm(r) => r.width(),
            FrameSource::Test(t) => t.width(),
        }
    }

    fn height(&self) -> u32 {
        match self {
            FrameSource::Shm(r) => r.height(),
            FrameSource::Test(t) => t.height(),
        }
    }

    fn fps(&self) -> u32 {
        match self {
            FrameSource::Shm(r) => r.fps(),
            FrameSource::Test(t) => t.fps(),
        }
    }

    fn set_streaming(&mut self, active: bool) {
        if let FrameSource::Shm(r) = self {
            r.set_streaming(active);
        }
    }

    fn description(&self) -> String {
        match self {
            FrameSource::Shm(r) => format!("shm:{}", r.path().display()),
            FrameSource::Test(t) => format!("test:{}x{}@{}", t.width(), t.height(), t.fps()),
        }
    }
}

/// USB EP0 control transfer result.
pub enum ControlResult {
    /// Device-to-Host data response (already truncated to `wLength`).
    DataIn(Vec<u8>),
    /// Control request succeeded with no data (Status stage ACK).
    Ack,
    /// Protocol STALL (unsupported request).
    Stall,
}

/// USB Setup Packet (8 bytes).
#[derive(Clone, Copy, Debug)]
pub struct UsbSetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl UsbSetupPacket {
    pub fn from_le_u64(v: u64) -> Self {
        let b = v.to_le_bytes();
        Self {
            bm_request_type: b[0],
            b_request: b[1],
            w_value: u16::from_le_bytes([b[2], b[3]]),
            w_index: u16::from_le_bytes([b[4], b[5]]),
            w_length: u16::from_le_bytes([b[6], b[7]]),
        }
    }

    pub fn is_in(&self) -> bool {
        (self.bm_request_type & 0x80) != 0
    }

    pub fn req_type(&self) -> u8 {
        (self.bm_request_type >> 5) & 0x03
    }
}

/// In-flight frame payload staging buffer for multi-TD Bulk transfers (when a TD is smaller than 1 frame).
struct ActiveFrame {
    data: Vec<u8>,
    offset: usize,
    fid: u8,
}

/// USB 3.0 UVC 1.1 Virtual Camera device state.
pub struct UvcCamera {
    source: Option<FrameSource>,
    overlay: Option<LabelOverlay>,
    serial: String,
    product_name: String,
    product_id: u16,
    configuration: u8,
    streaming: bool,
    probe: [u8; UVC_PROBE_COMMIT_LEN],
    commit: [u8; UVC_PROBE_COMMIT_LEN],
    fid: u8,
    last_frame_seq: u64,
    last_frame_sent: Option<Instant>,
    frames_delivered: u64,
    /// Scratch buffer used only when applying overlay or handling multi-TD chunking.
    scratch_frame: Vec<u8>,
    /// Active multi-TD frame when guest submits TDs smaller than 1 full frame.
    active_frame: Option<ActiveFrame>,
}

impl UvcCamera {
    pub fn new(serial: String, product_name: String) -> Self {
        Self::new_with_pid(serial, product_name, 0x0010)
    }

    pub fn new_with_pid(serial: String, product_name: String, product_id: u16) -> Self {
        let mut cam = Self {
            product_id,
            source: None,
            overlay: None,
            serial,
            product_name,
            configuration: 0,
            streaming: false,
            probe: [0u8; UVC_PROBE_COMMIT_LEN],
            commit: [0u8; UVC_PROBE_COMMIT_LEN],
            fid: 0,
            last_frame_seq: 0,
            last_frame_sent: None,
            frames_delivered: 0,
            scratch_frame: Vec::new(),
            active_frame: None,
        };
        cam.init_probe_commit(640, 480, 30);
        cam
    }

    pub fn is_attached(&self) -> bool {
        self.source.is_some()
    }

    pub fn is_streaming(&self) -> bool {
        self.streaming && self.source.is_some()
    }

    pub fn attach(&mut self, spec: CameraSourceSpec, label: Option<&str>) -> Result<()> {
        let src = match spec {
            CameraSourceSpec::Shm { path } => FrameSource::Shm(ShmCameraReader::open(&path)?),
            CameraSourceSpec::TestPattern { width, height, fps } => {
                FrameSource::Test(TestPatternSource::new(width, height, fps))
            }
        };
        let (w, h, fps) = (src.width(), src.height(), src.fps());
        self.detach();
        self.source = Some(src);
        self.overlay = label.and_then(|t| LabelOverlay::new(t, if w >= 960 { 3 } else { 2 }));
        self.init_probe_commit(w, h, fps);
        self.scratch_frame.resize(nv12_frame_size(w, h), 0);
        Ok(())
    }

    pub fn set_label(&mut self, label: Option<&str>) {
        let w = self.width();
        self.overlay = label.and_then(|t| LabelOverlay::new(t, if w >= 960 { 3 } else { 2 }));
    }

    pub fn detach(&mut self) {
        if let Some(ref mut src) = self.source {
            src.set_streaming(false);
        }
        self.source = None;
        self.streaming = false;
        self.configuration = 0;
        self.active_frame = None;
        self.last_frame_seq = 0;
        self.last_frame_sent = None;
    }

    pub fn reset(&mut self) {
        if let Some(ref mut src) = self.source {
            src.set_streaming(false);
        }
        self.streaming = false;
        self.configuration = 0;
        self.active_frame = None;
        self.last_frame_sent = None;
    }

    pub fn width(&self) -> u32 {
        self.source.as_ref().map(|s| s.width()).unwrap_or(640)
    }

    pub fn height(&self) -> u32 {
        self.source.as_ref().map(|s| s.height()).unwrap_or(480)
    }

    pub fn fps(&self) -> u32 {
        self.source.as_ref().map(|s| s.fps()).unwrap_or(30)
    }

    pub fn status(&self) -> CameraStatus {
        CameraStatus {
            attached: self.source.is_some(),
            streaming: self.streaming,
            width: self.width(),
            height: self.height(),
            fps: self.fps(),
            label: self.overlay.as_ref().map(|o| o.text().to_string()),
            source: self.source.as_ref().map(|s| s.description()),
            frames_delivered: self.frames_delivered,
        }
    }

    fn init_probe_commit(&mut self, width: u32, height: u32, fps: u32) {
        let frame_size = nv12_frame_size(width, height) as u32;
        let payload_size = frame_size + UVC_PAYLOAD_HDR_LEN as u32;
        let interval = 10_000_000u32 / fps.max(1);
        let mut p = [0u8; UVC_PROBE_COMMIT_LEN];
        // bmHint = 0x0001 (dwFrameInterval fixed)
        p[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
        // bFormatIndex = 1, bFrameIndex = 1
        p[2] = 1;
        p[3] = 1;
        // dwFrameInterval
        p[4..8].copy_from_slice(&interval.to_le_bytes());
        // wKeyFrameRate = 0, wPFrameRate = 0, wCompQuality = 0, wCompWindowSize = 0, wDelay = 0
        // dwMaxVideoFrameSize (offset 18..22)
        p[18..22].copy_from_slice(&frame_size.to_le_bytes());
        // dwMaxPayloadTransferSize (offset 22..26) — full frame + 2B header -> 1 IRQ/frame!
        p[22..26].copy_from_slice(&payload_size.to_le_bytes());
        self.probe = p;
        self.commit = p;
    }

    /// Handle a USB EP0 Control Request (Setup + optional Data OUT payload).
    pub fn handle_control(&mut self, setup: UsbSetupPacket, data_out: &[u8]) -> ControlResult {
        match setup.req_type() {
            0 => self.handle_standard_request(setup),
            1 => self.handle_uvc_class_request(setup, data_out),
            _ => ControlResult::Stall,
        }
    }

    fn handle_standard_request(&mut self, setup: UsbSetupPacket) -> ControlResult {
        match setup.b_request {
            USB_REQ_GET_STATUS => {
                let mut v = vec![0u8, 0u8];
                v.truncate(setup.w_length as usize);
                ControlResult::DataIn(v)
            }
            USB_REQ_CLEAR_FEATURE => {
                // CLEAR_FEATURE(ENDPOINT_HALT) on Bulk IN EP stops streaming cleanly
                if setup.w_value == 0 && (setup.w_index as u8) == UVC_BULK_IN_EP {
                    self.set_streaming(false);
                }
                ControlResult::Ack
            }
            USB_REQ_SET_FEATURE | USB_REQ_SET_SEL | USB_REQ_SET_ISOCH_DELAY => ControlResult::Ack,
            USB_REQ_GET_DESCRIPTOR => {
                let desc_type = (setup.w_value >> 8) as u8;
                let desc_index = (setup.w_value & 0xFF) as u8;
                let bytes = match desc_type {
                    USB_DT_DEVICE => self.device_descriptor(),
                    USB_DT_CONFIG => self.config_descriptor(),
                    USB_DT_BOS => self.bos_descriptor(),
                    USB_DT_STRING => match self.string_descriptor(desc_index) {
                        Some(s) => s,
                        None => return ControlResult::Stall,
                    },
                    _ => return ControlResult::Stall,
                };
                let max_len = (setup.w_length as usize).min(bytes.len());
                ControlResult::DataIn(bytes[..max_len].to_vec())
            }
            USB_REQ_GET_CONFIGURATION => {
                let mut v = vec![self.configuration];
                v.truncate(setup.w_length as usize);
                ControlResult::DataIn(v)
            }
            USB_REQ_SET_CONFIGURATION => {
                self.configuration = (setup.w_value & 0xFF) as u8;
                if self.configuration == 0 {
                    self.set_streaming(false);
                }
                ControlResult::Ack
            }
            USB_REQ_GET_INTERFACE => {
                let mut v = vec![0u8];
                v.truncate(setup.w_length as usize);
                ControlResult::DataIn(v)
            }
            USB_REQ_SET_INTERFACE => {
                // Bulk streaming uses AltSetting 0
                ControlResult::Ack
            }
            _ => ControlResult::Stall,
        }
    }

    fn handle_uvc_class_request(
        &mut self,
        setup: UsbSetupPacket,
        data_out: &[u8],
    ) -> ControlResult {
        let iface = (setup.w_index & 0xFF) as u8;
        let cs = (setup.w_value >> 8) as u8;

        match iface {
            // VideoControl interface (0)
            0 => match (cs, setup.b_request) {
                (UVC_VC_REQUEST_ERROR_CODE_CONTROL, UVC_GET_CUR | UVC_GET_DEF) => {
                    let mut v = vec![0u8];
                    v.truncate(setup.w_length as usize);
                    ControlResult::DataIn(v)
                }
                (_, UVC_GET_INFO) => {
                    let mut v = vec![0x03u8]; // GET + SET
                    v.truncate(setup.w_length as usize);
                    ControlResult::DataIn(v)
                }
                _ => ControlResult::Stall,
            },
            // VideoStreaming interface (1)
            1 => match cs {
                UVC_VS_PROBE_CONTROL | UVC_VS_COMMIT_CONTROL => match setup.b_request {
                    UVC_SET_CUR => {
                        let frame_size = nv12_frame_size(self.width(), self.height()) as u32;
                        let payload_size = frame_size + UVC_PAYLOAD_HDR_LEN as u32;
                        let target = if cs == UVC_VS_PROBE_CONTROL {
                            &mut self.probe
                        } else {
                            &mut self.commit
                        };
                        let copy_len = data_out.len().min(UVC_PROBE_COMMIT_LEN);
                        if copy_len >= 8 {
                            // Keep format/frame indices locked to 1 and enforce our frame/payload sizes
                            target[0..2].copy_from_slice(&data_out[0..2]);
                            target[2] = 1;
                            target[3] = 1;
                            target[4..8].copy_from_slice(&data_out[4..8]);
                        }
                        target[18..22].copy_from_slice(&frame_size.to_le_bytes());
                        target[22..26].copy_from_slice(&payload_size.to_le_bytes());
                        if cs == UVC_VS_COMMIT_CONTROL {
                            self.set_streaming(true);
                            tracing::info!(
                                width = self.width(),
                                height = self.height(),
                                fps = self.fps(),
                                payload_size,
                                "UVC VS_COMMIT_CONTROL: camera streaming started"
                            );
                        }
                        ControlResult::Ack
                    }
                    UVC_GET_CUR | UVC_GET_MIN | UVC_GET_MAX | UVC_GET_DEF => {
                        let src = if cs == UVC_VS_COMMIT_CONTROL {
                            &self.commit
                        } else {
                            &self.probe
                        };
                        let len = (setup.w_length as usize).min(src.len());
                        ControlResult::DataIn(src[..len].to_vec())
                    }
                    UVC_GET_LEN => {
                        let len_bytes = (UVC_PROBE_COMMIT_LEN as u16).to_le_bytes();
                        let max_len = (setup.w_length as usize).min(2);
                        ControlResult::DataIn(len_bytes[..max_len].to_vec())
                    }
                    UVC_GET_INFO => {
                        let mut v = vec![0x03u8]; // Supports GET + SET
                        v.truncate(setup.w_length as usize);
                        ControlResult::DataIn(v)
                    }
                    UVC_GET_RES => {
                        let mut v = vec![0u8; UVC_PROBE_COMMIT_LEN];
                        v.truncate(setup.w_length as usize);
                        ControlResult::DataIn(v)
                    }
                    _ => ControlResult::Stall,
                },
                _ => ControlResult::Stall,
            },
            _ => ControlResult::Stall,
        }
    }

    fn set_streaming(&mut self, active: bool) {
        if self.streaming == active {
            return;
        }
        self.streaming = active;
        if let Some(ref mut src) = self.source {
            src.set_streaming(active);
        }
        if !active {
            self.active_frame = None;
            self.last_frame_sent = None;
        }
    }

    /// Check whether a new video frame is due to be delivered right now (rate-limited to `fps`).
    pub fn frame_ready(&self) -> bool {
        if !self.is_streaming() {
            return false;
        }
        if self.active_frame.is_some() {
            return true;
        }
        let interval = Duration::from_nanos(1_000_000_000 / (self.fps().max(1) as u64));
        if let Some(last) = self.last_frame_sent {
            if last.elapsed() < interval {
                return false;
            }
        }
        match self.source.as_ref() {
            Some(FrameSource::Shm(r)) => r.latest_seq() > 0,
            Some(FrameSource::Test(_)) => true,
            None => false,
        }
    }

    /// Fill a Bulk IN transfer buffer (up to `max_len` bytes) with a UVC payload packet
    /// (2-byte UVC header + NV12 frame data).
    ///
    /// Returns `Some((bytes_written, is_eof))` if data was produced, or `None` if no frame is ready yet.
    /// The caller writes directly into guest DMA buffers via the provided `write_chunk` callback.
    pub fn fill_bulk_in_payload<F>(
        &mut self,
        max_len: usize,
        mut write_chunk: F,
    ) -> Result<Option<(usize, bool)>>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if max_len <= UVC_PAYLOAD_HDR_LEN || !self.is_streaming() {
            return Ok(None);
        }

        // Continue an in-progress multi-TD frame if one exists
        if let Some(mut af) = self.active_frame.take() {
            let remaining = af.data.len() - af.offset;
            let payload_cap = max_len - UVC_PAYLOAD_HDR_LEN;
            let chunk = remaining.min(payload_cap);
            let is_eof = af.offset + chunk >= af.data.len();
            let hdr = [
                UVC_PAYLOAD_HDR_LEN as u8,
                0x80 | (af.fid & 1) | if is_eof { 0x02 } else { 0x00 },
            ];
            write_chunk(&hdr)?;
            write_chunk(&af.data[af.offset..af.offset + chunk])?;
            af.offset += chunk;
            if is_eof {
                self.frames_delivered += 1;
            } else {
                self.active_frame = Some(af);
            }
            return Ok(Some((UVC_PAYLOAD_HDR_LEN + chunk, is_eof)));
        }

        if !self.frame_ready() {
            return Ok(None);
        }

        let w = self.width() as usize;
        let h = self.height() as usize;
        let frame_len = nv12_frame_size(w as u32, h as u32);
        let fid = self.fid;
        self.fid ^= 1;
        self.last_frame_sent = Some(Instant::now());

        // Fast path: full frame fits in a single TD AND no overlay is needed AND source is shm -> zero scratch copy!
        if max_len >= UVC_PAYLOAD_HDR_LEN + frame_len && self.overlay.is_none() {
            if let Some(FrameSource::Shm(ref reader)) = self.source {
                if let Some((seq, ptr, len)) = reader.latest_frame_ptr() {
                    self.last_frame_seq = seq;
                    let hdr = [UVC_PAYLOAD_HDR_LEN as u8, 0x80 | (fid & 1) | 0x02];
                    write_chunk(&hdr)?;
                    // SAFETY: shm mapping outlives `reader` and `len == frame_len <= slot_stride`.
                    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
                    write_chunk(slice)?;
                    self.frames_delivered += 1;
                    return Ok(Some((UVC_PAYLOAD_HDR_LEN + len, true)));
                }
                return Ok(None);
            }
        }

        // Standard path: populate `scratch_frame`, optionally stamp per-VM bitmap label (< 2 us), then write.
        self.scratch_frame.resize(frame_len, 0);
        match self.source.as_mut() {
            Some(FrameSource::Shm(reader)) => {
                let Some((seq, ptr, len)) = reader.latest_frame_ptr() else {
                    return Ok(None);
                };
                self.last_frame_seq = seq;
                let copy_len = len.min(frame_len);
                unsafe {
                    std::ptr::copy_nonoverlapping(ptr, self.scratch_frame.as_mut_ptr(), copy_len);
                }
            }
            Some(FrameSource::Test(tp)) => {
                let (seq, data) = tp.next_frame();
                self.last_frame_seq = seq;
                let copy_len = data.len().min(frame_len);
                self.scratch_frame[..copy_len].copy_from_slice(&data[..copy_len]);
            }
            None => return Ok(None),
        }

        if let Some(ref overlay) = self.overlay {
            overlay.apply_nv12(&mut self.scratch_frame, w, h, 16, 16);
        }

        let payload_cap = max_len - UVC_PAYLOAD_HDR_LEN;
        let chunk = frame_len.min(payload_cap);
        let is_eof = chunk >= frame_len;
        let hdr = [
            UVC_PAYLOAD_HDR_LEN as u8,
            0x80 | (fid & 1) | if is_eof { 0x02 } else { 0x00 },
        ];
        write_chunk(&hdr)?;
        write_chunk(&self.scratch_frame[..chunk])?;
        if is_eof {
            self.frames_delivered += 1;
        } else {
            self.active_frame = Some(ActiveFrame {
                data: self.scratch_frame.clone(),
                offset: chunk,
                fid,
            });
        }
        Ok(Some((UVC_PAYLOAD_HDR_LEN + chunk, is_eof)))
    }

    // -------------------------------------------------------------------------
    // USB 3.0 + UVC 1.1 Descriptors
    // -------------------------------------------------------------------------

    fn device_descriptor(&self) -> Vec<u8> {
        vec![
            18,            // bLength
            USB_DT_DEVICE, // bDescriptorType
            0x00,
            0x03, // bcdUSB = 3.00
            0xEF, // bDeviceClass = Miscellaneous
            0x02, // bDeviceSubClass = Common Class
            0x01, // bDeviceProtocol = Interface Association Descriptor
            9,    // bMaxPacketSize0 = 2^9 = 512 (SuperSpeed mandatory)
            0x36,
            0x1B, // idVendor = 0x1B36 (RedHat/QEMU generic)
            (self.product_id & 0xFF) as u8,
            (self.product_id >> 8) as u8, // idProduct (0x0010 primary, 0x0011 secondary)
            0x00,
            0x01, // bcdDevice = 1.00
            1,    // iManufacturer
            2,    // iProduct
            3,    // iSerialNumber
            1,    // bNumConfigurations
        ]
    }

    fn bos_descriptor(&self) -> Vec<u8> {
        vec![
            // BOS Header (5 bytes)
            5,
            USB_DT_BOS,
            22,
            0,
            2,
            // USB 2.0 Extension Capability (7 bytes)
            7,
            USB_DT_DEVICE_CAPABILITY,
            0x02,
            0x02,
            0x00,
            0x00,
            0x00,
            // SuperSpeed USB Device Capability (10 bytes)
            10,
            USB_DT_DEVICE_CAPABILITY,
            0x03,
            0x00, // bmAttributes
            0x0E,
            0x00, // wSpeedsSupported (Full | High | Super)
            0x03, // bFunctionalitySupport (SuperSpeed)
            0x0A, // bU1DevExitLat (10 us)
            0xFF,
            0x07, // wU2DevExitLat (2047 us)
        ]
    }

    fn config_descriptor(&self) -> Vec<u8> {
        let w = self.width() as u16;
        let h = self.height() as u16;
        let fps = self.fps().max(1);
        let frame_size = nv12_frame_size(w as u32, h as u32) as u32;
        let bit_rate = (w as u32) * (h as u32) * 12 * fps;
        let interval = 10_000_000u32 / fps;

        // Build VC class-specific descriptors first so we know exact total length
        let mut vc = Vec::new();
        // VC Header (13 bytes, placeholder wTotalLength at bytes 5..7)
        vc.extend_from_slice(&[
            13,
            USB_DT_CS_INTERFACE,
            0x01,
            0x10,
            0x01, // bcdUVC = 1.10
            0x00,
            0x00, // wTotalLength (patched below)
            0xC0,
            0xE1,
            0xE4,
            0x00, // dwClockFrequency = 15,000,000 Hz
            1,    // bInCollection = 1
            1,    // baInterfaceNr(1) = 1
        ]);
        // Camera Input Terminal (18 bytes)
        vc.extend_from_slice(&[
            18,
            USB_DT_CS_INTERFACE,
            0x02,
            1, // bTerminalID = 1
            0x01,
            0x02, // wTerminalType = ITT_CAMERA (0x0201)
            0,    // bAssocTerminal = 0
            0,    // iTerminal = 0
            0,
            0, // wObjectiveFocalLengthMin
            0,
            0, // wObjectiveFocalLengthMax
            0,
            0, // wOcularFocalLength
            3, // bControlSize = 3
            0,
            0,
            0, // bmControls
        ]);
        // Processing Unit (11 bytes, UVC 1.1)
        vc.extend_from_slice(&[
            11,
            USB_DT_CS_INTERFACE,
            0x05,
            2, // bUnitID = 2
            1, // bSourceID = 1 (Camera Terminal)
            0,
            0, // wMaxMultiplier
            2, // bControlSize = 2
            0,
            0, // bmControls
            0, // iProcessing
        ]);
        // Streaming Output Terminal (9 bytes)
        vc.extend_from_slice(&[
            9,
            USB_DT_CS_INTERFACE,
            0x03,
            3, // bTerminalID = 3
            0x01,
            0x01, // wTerminalType = TT_STREAMING (0x0101)
            0,    // bAssocTerminal = 0
            2,    // bSourceID = 2 (Processing Unit)
            0,    // iTerminal = 0
        ]);
        let vc_len = (vc.len() as u16).to_le_bytes();
        vc[5..7].copy_from_slice(&vc_len);

        // Build VS class-specific descriptors
        let mut vs = Vec::new();
        // VS Input Header (14 bytes, placeholder wTotalLength at bytes 4..6)
        vs.extend_from_slice(&[
            14,
            USB_DT_CS_INTERFACE,
            0x01,
            1, // bNumFormats = 1
            0x00,
            0x00,           // wTotalLength (patched below)
            UVC_BULK_IN_EP, // bEndpointAddress = 0x81
            0x00,           // bmInfo
            3,              // bTerminalLink = 3 (Output Terminal)
            0,              // bStillCaptureMethod = 0
            0,              // bTriggerSupport = 0
            0,              // bTriggerUsage = 0
            1,              // bControlSize = 1
            0,              // bmaControls(1) = 0
        ]);
        // VS Format Uncompressed (27 bytes)
        vs.extend_from_slice(&[
            27,
            USB_DT_CS_INTERFACE,
            0x04,
            1, // bFormatIndex = 1
            1, // bNumFrameDescriptors = 1
        ]);
        vs.extend_from_slice(&UVC_GUID_NV12);
        vs.extend_from_slice(&[
            12, // bBitsPerPixel = 12 (NV12)
            1,  // bDefaultFrameIndex = 1
            0,  // bAspectRatioX
            0,  // bAspectRatioY
            0,  // bmInterlaceFlags
            0,  // bCopyProtect
        ]);
        // VS Frame Uncompressed (30 bytes, 1 discrete frame interval)
        vs.extend_from_slice(&[
            30,
            USB_DT_CS_INTERFACE,
            0x05,
            1,    // bFrameIndex = 1
            0x00, // bmCapabilities
        ]);
        vs.extend_from_slice(&w.to_le_bytes());
        vs.extend_from_slice(&h.to_le_bytes());
        vs.extend_from_slice(&bit_rate.to_le_bytes());
        vs.extend_from_slice(&bit_rate.to_le_bytes());
        vs.extend_from_slice(&frame_size.to_le_bytes());
        vs.extend_from_slice(&interval.to_le_bytes());
        vs.push(1); // bFrameIntervalType = 1 discrete interval
        vs.extend_from_slice(&interval.to_le_bytes());
        // VS Color Matching Descriptor (6 bytes, BT.709)
        vs.extend_from_slice(&[6, USB_DT_CS_INTERFACE, 0x0D, 1, 1, 1]);
        let vs_len = (vs.len() as u16).to_le_bytes();
        vs[4..6].copy_from_slice(&vs_len);

        // Assemble full Configuration Descriptor
        let mut cfg = Vec::new();
        // Config Header (9 bytes, placeholder wTotalLength at bytes 2..4)
        cfg.extend_from_slice(&[
            9,
            USB_DT_CONFIG,
            0x00,
            0x00, // wTotalLength (patched below)
            2,    // bNumInterfaces = 2
            1,    // bConfigurationValue = 1
            0,    // iConfiguration
            0x80, // bmAttributes (Bus powered)
            50,   // bMaxPower (400mA in SuperSpeed 8mA units)
        ]);
        // Interface Association Descriptor (8 bytes)
        cfg.extend_from_slice(&[
            8, USB_DT_IAD, 0,    // bFirstInterface = 0
            2,    // bInterfaceCount = 2
            0x0E, // bFunctionClass = CC_VIDEO
            0x03, // bFunctionSubClass = SC_VIDEO_INTERFACE_COLLECTION
            0x00, // bFunctionProtocol
            2,    // iFunction
        ]);
        // Interface 0: VideoControl (9 bytes)
        cfg.extend_from_slice(&[
            9,
            USB_DT_INTERFACE,
            0,    // bInterfaceNumber = 0
            0,    // bAlternateSetting = 0
            0,    // bNumEndpoints = 0
            0x0E, // bInterfaceClass = CC_VIDEO
            0x01, // bInterfaceSubClass = SC_VIDEOCONTROL
            0x00, // bInterfaceProtocol
            2,    // iInterface
        ]);
        cfg.extend_from_slice(&vc);

        // Interface 1: VideoStreaming Bulk IN (9 bytes)
        cfg.extend_from_slice(&[
            9,
            USB_DT_INTERFACE,
            1,    // bInterfaceNumber = 1
            0,    // bAlternateSetting = 0
            1,    // bNumEndpoints = 1
            0x0E, // bInterfaceClass = CC_VIDEO
            0x02, // bInterfaceSubClass = SC_VIDEOSTREAMING
            0x00, // bInterfaceProtocol
            0,    // iInterface
        ]);
        cfg.extend_from_slice(&vs);

        // Bulk IN Endpoint Descriptor (7 bytes)
        cfg.extend_from_slice(&[
            7,
            USB_DT_ENDPOINT,
            UVC_BULK_IN_EP, // bEndpointAddress = 0x81 (EP 1 IN)
            0x02,           // bmAttributes = Bulk
            0x00,
            0x04, // wMaxPacketSize = 1024 (SuperSpeed Bulk)
            0x00, // bInterval = 0
        ]);
        // SuperSpeed Endpoint Companion Descriptor (6 bytes)
        cfg.extend_from_slice(&[
            6,
            USB_DT_SS_ENDPOINT_COMP,
            15,   // bMaxBurst = 15 (16 packets/burst)
            0x00, // bmAttributes = 0 (no streams)
            0x00,
            0x00, // wBytesPerInterval = 0 (Bulk)
        ]);

        let total_len = (cfg.len() as u16).to_le_bytes();
        cfg[2..4].copy_from_slice(&total_len);
        cfg
    }

    fn string_descriptor(&self, index: u8) -> Option<Vec<u8>> {
        if index == 0 {
            return Some(vec![4, USB_DT_STRING, 0x09, 0x04]); // en-US
        }
        let s = match index {
            1 => "nai",
            2 => &self.product_name,
            3 => &self.serial,
            _ => return None,
        };
        let utf16: Vec<u16> = s.encode_utf16().collect();
        let mut out = Vec::with_capacity(2 + utf16.len() * 2);
        out.push((2 + utf16.len() * 2) as u8);
        out.push(USB_DT_STRING);
        for cu in utf16 {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        Some(out)
    }
}
