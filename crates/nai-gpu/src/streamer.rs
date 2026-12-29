//! Safe Rust wrappers over Apple Silicon VideoToolbox hardware H.264/HEVC encoder
//! (`VtScreenEncoder`, supporting both zero-copy `IOSurfaceID` and cross-platform SHM pixel
//! buffers) and hardware BGRA-IOSurface decoder (`VtScreenDecoder`, directly compatible with
//! `MetalWindow::update_frame`).

use crate::DisplayFrameInfo;
use anyhow::{bail, Result};
use nai_protocol::{StreamPixelFormat, StreamVideoCodec};
use std::ffi::{c_char, CStr};

#[repr(C)]
struct NaiVtScreenEncoder {
    _private: [u8; 0],
}

#[repr(C)]
struct NaiVtScreenDecoder {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Default)]
struct NaiVtEncodeOut {
    status: u32,
    session_seq: u64,
    is_key: bool,
    out_w: u32,
    out_h: u32,
    src_w: u32,
    src_h: u32,
    pts_us: u64,
    payload_ptr: *mut u8,
    payload_len: usize,
    record_ptr: *mut u8,
    record_len: usize,
}

struct EncodeOutGuard(NaiVtEncodeOut);

impl Drop for EncodeOutGuard {
    fn drop(&mut self) {
        unsafe { nai_vt_encode_out_free(&mut self.0) };
    }
}

unsafe extern "C" {
    fn nai_vt_encoder_create() -> *mut NaiVtScreenEncoder;
    fn nai_vt_encoder_allow_h264_fallback(e: *mut NaiVtScreenEncoder, slots: u32);
    fn nai_vt_encoder_destroy(e: *mut NaiVtScreenEncoder);
    fn nai_vt_encode_out_free(out: *mut NaiVtEncodeOut);
    fn nai_vt_encoder_encode_surface(
        e: *mut NaiVtScreenEncoder,
        surface_id: u32,
        frame_seq: u64,
        codec_tag: u32,
        box_w: u32,
        box_h: u32,
        fps: u32,
        bitrate: u32,
        force_key: bool,
        out: *mut NaiVtEncodeOut,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;
    fn nai_vt_encoder_encode_shm(
        e: *mut NaiVtScreenEncoder,
        ptr: *const u8,
        len: usize,
        src_w: u32,
        src_h: u32,
        stride: u32,
        pixel_format: u32,
        frame_seq: u64,
        codec_tag: u32,
        box_w: u32,
        box_h: u32,
        fps: u32,
        bitrate: u32,
        force_key: bool,
        out: *mut NaiVtEncodeOut,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    fn nai_vt_decoder_create() -> *mut NaiVtScreenDecoder;
    fn nai_vt_decoder_destroy(d: *mut NaiVtScreenDecoder);
    fn nai_vt_decoder_decode(
        d: *mut NaiVtScreenDecoder,
        codec_tag: u32,
        width: u32,
        height: u32,
        scale: u32,
        record_ptr: *const u8,
        record_len: usize,
        payload_ptr: *const u8,
        payload_len: usize,
        pts_us: u64,
        out_info: *mut DisplayFrameInfo,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    #[cfg(test)]
    fn nai_vt_test_create_bgra_surface(
        width: u32,
        height: u32,
        out_ref: *mut *mut std::ffi::c_void,
    ) -> u32;
    #[cfg(test)]
    fn nai_vt_test_release_surface(r: *mut std::ffi::c_void);
}

#[derive(Clone, Copy, Debug)]
pub struct EncodeParams {
    pub codec: StreamVideoCodec,
    pub box_w: u32,
    pub box_h: u32,
    pub fps: u32,
    pub bitrate: u32,
    pub force_key: bool,
}

#[derive(Clone, Debug)]
pub enum EncodedFrameOutcome {
    Frame {
        session_seq: u64,
        is_key: bool,
        out_w: u32,
        out_h: u32,
        src_w: u32,
        src_h: u32,
        pts_us: u64,
        payload: Vec<u8>,
        record: Option<Vec<u8>>,
    },
    Unchanged {
        session_seq: u64,
        out_w: u32,
        out_h: u32,
        src_w: u32,
        src_h: u32,
    },
    Dropped {
        session_seq: u64,
    },
}

/// Hardware VideoToolbox low-latency H.264/HEVC encoder (picked & generalized from PR #10).
pub struct VtScreenEncoder {
    raw: *mut NaiVtScreenEncoder,
}

unsafe impl Send for VtScreenEncoder {}

impl VtScreenEncoder {
    pub fn new() -> Result<Self> {
        let raw = unsafe { nai_vt_encoder_create() };
        if raw.is_null() {
            bail!("nai_vt_encoder_create returned NULL");
        }
        Ok(Self { raw })
    }

    /// Permit a software retry on a hardware H.264 failure. Count active
    /// software sessions across encoders in this process. Disabled by default.
    pub fn allow_h264_fallback(&mut self, slots: u32) {
        unsafe { nai_vt_encoder_allow_h264_fallback(self.raw, slots) }
    }

    pub fn encode_iosurface(
        &mut self,
        surface_id: u32,
        frame_seq: u64,
        params: EncodeParams,
    ) -> Result<EncodedFrameOutcome> {
        let mut guard = EncodeOutGuard(NaiVtEncodeOut::default());
        let mut err_buf = [0 as c_char; 256];
        let rc = unsafe {
            nai_vt_encoder_encode_surface(
                self.raw,
                surface_id,
                frame_seq,
                params.codec.tag(),
                params.box_w,
                params.box_h,
                params.fps,
                params.bitrate,
                params.force_key,
                &mut guard.0,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if rc != 0 {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!("{msg}");
        }
        Ok(extract_encode_outcome(&guard.0))
    }

    /// Encode a cross-platform SHM pixel buffer (`BGRA8` or `RGBA8`) via zero-copy
    /// `CVPixelBufferCreateWithBytes` -> VideoToolbox hardware encode.
    pub fn encode_shm(
        &mut self,
        pixels: &[u8],
        src_w: u32,
        src_h: u32,
        stride: u32,
        format: StreamPixelFormat,
        frame_seq: u64,
        params: EncodeParams,
    ) -> Result<EncodedFrameOutcome> {
        let fmt_tag = match format {
            StreamPixelFormat::Bgra8 => 0,
            StreamPixelFormat::Rgba8 => 1,
            StreamPixelFormat::Nv12 => {
                bail!("NV12 SHM input not yet supported on VideoToolbox path")
            }
        };
        let mut guard = EncodeOutGuard(NaiVtEncodeOut::default());
        let mut err_buf = [0 as c_char; 256];
        let rc = unsafe {
            nai_vt_encoder_encode_shm(
                self.raw,
                pixels.as_ptr(),
                pixels.len(),
                src_w,
                src_h,
                stride,
                fmt_tag,
                frame_seq,
                params.codec.tag(),
                params.box_w,
                params.box_h,
                params.fps,
                params.bitrate,
                params.force_key,
                &mut guard.0,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if rc != 0 {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!("{msg}");
        }
        Ok(extract_encode_outcome(&guard.0))
    }
}

impl Drop for VtScreenEncoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { nai_vt_encoder_destroy(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

fn extract_encode_outcome(out: &NaiVtEncodeOut) -> EncodedFrameOutcome {
    match out.status {
        1 => EncodedFrameOutcome::Unchanged {
            session_seq: out.session_seq,
            out_w: out.out_w,
            out_h: out.out_h,
            src_w: out.src_w,
            src_h: out.src_h,
        },
        2 => EncodedFrameOutcome::Dropped {
            session_seq: out.session_seq,
        },
        _ => {
            let payload = if !out.payload_ptr.is_null() && out.payload_len > 0 {
                unsafe { std::slice::from_raw_parts(out.payload_ptr, out.payload_len) }.to_vec()
            } else {
                Vec::new()
            };
            let record = if !out.record_ptr.is_null() && out.record_len > 0 {
                Some(unsafe { std::slice::from_raw_parts(out.record_ptr, out.record_len) }.to_vec())
            } else {
                None
            };
            EncodedFrameOutcome::Frame {
                session_seq: out.session_seq,
                is_key: out.is_key,
                out_w: out.out_w,
                out_h: out.out_h,
                src_w: out.src_w,
                src_h: out.src_h,
                pts_us: out.pts_us,
                payload,
                record,
            }
        }
    }
}

/// Hardware VideoToolbox AVCC/HVCC decoder outputting a 3-slot global BGRA `IOSurface` ring
/// (`DisplayFrameInfo`) directly consumable by `MetalWindow::update_frame`.
pub struct VtScreenDecoder {
    raw: *mut NaiVtScreenDecoder,
}

unsafe impl Send for VtScreenDecoder {}

impl VtScreenDecoder {
    pub fn new() -> Result<Self> {
        let raw = unsafe { nai_vt_decoder_create() };
        if raw.is_null() {
            bail!("nai_vt_decoder_create returned NULL");
        }
        Ok(Self { raw })
    }

    pub fn decode(
        &mut self,
        codec: StreamVideoCodec,
        width: u32,
        height: u32,
        scale: u32,
        record: Option<&[u8]>,
        payload: &[u8],
        pts_us: u64,
    ) -> Result<DisplayFrameInfo> {
        let (rec_ptr, rec_len) = match record {
            Some(r) if !r.is_empty() => (r.as_ptr(), r.len()),
            _ => (std::ptr::null(), 0),
        };
        let mut info = DisplayFrameInfo::default();
        let mut err_buf = [0 as c_char; 256];
        let rc = unsafe {
            nai_vt_decoder_decode(
                self.raw,
                codec.tag(),
                width,
                height,
                scale,
                rec_ptr,
                rec_len,
                payload.as_ptr(),
                payload.len(),
                pts_us,
                &mut info,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if rc != 0 {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!("{msg}");
        }
        Ok(info)
    }
}

impl Drop for VtScreenDecoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { nai_vt_decoder_destroy(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_hardware_iosurface_and_shm_videotoolbox_encode_decode_roundtrip() {
        let mut surf_ref: *mut std::ffi::c_void = std::ptr::null_mut();
        let sid = unsafe { nai_vt_test_create_bgra_surface(640, 400, &mut surf_ref) };
        assert_ne!(sid, 0, "expected non-zero global IOSurfaceID");

        let mut enc = VtScreenEncoder::new().unwrap();
        let mut dec = VtScreenDecoder::new().unwrap();

        for codec in [StreamVideoCodec::Hevc, StreamVideoCodec::H264] {
            let params = EncodeParams {
                codec,
                box_w: 640,
                box_h: 400,
                fps: 30,
                bitrate: 4_000_000,
                force_key: true,
            };
            let out = enc.encode_iosurface(sid, 1, params).unwrap();
            let (is_key, w, h, pts_us, payload, record) = match out {
                EncodedFrameOutcome::Frame {
                    is_key,
                    out_w,
                    out_h,
                    pts_us,
                    payload,
                    record,
                    ..
                } => (is_key, out_w, out_h, pts_us, payload, record),
                other => panic!("expected encoded frame for {codec:?}, got {other:?}"),
            };
            assert!(is_key, "first frame must be keyframe");
            assert_eq!((w, h), (640, 400));
            assert!(!payload.is_empty());
            assert!(record.as_ref().is_some_and(|r| !r.is_empty()));

            // Unchanged frame with same surface_id + same seq -> Unchanged (0 bytes encoded!).
            let dup = enc
                .encode_iosurface(
                    sid,
                    1,
                    EncodeParams {
                        force_key: false,
                        ..params
                    },
                )
                .unwrap();
            assert!(matches!(dup, EncodedFrameOutcome::Unchanged { .. }));

            // Decode 4 consecutive frames of the same resolution -> fixed 3-slot global BGRA ring
            // keeps `epoch` and `surface_ids` 100% constant (zero Metal texture rebuilds)!
            let info1 = dec
                .decode(codec, w, h, 1, record.as_deref(), &payload, pts_us)
                .unwrap();
            assert_eq!((info1.width, info1.height), (640, 400));
            assert_ne!(info1.surface_ids[info1.active_slot as usize], 0);
            for seq in 2..=4u64 {
                let p_out = enc
                    .encode_iosurface(
                        sid,
                        seq,
                        EncodeParams {
                            force_key: false,
                            ..params
                        },
                    )
                    .unwrap();
                if let EncodedFrameOutcome::Frame {
                    out_w,
                    out_h,
                    pts_us: p_pts,
                    payload: p_pay,
                    record: p_rec,
                    ..
                } = p_out
                {
                    let info_n = dec
                        .decode(codec, out_w, out_h, 1, p_rec.as_deref(), &p_pay, p_pts)
                        .unwrap();
                    assert_eq!(
                        info_n.epoch, info1.epoch,
                        "steady-state decode must NOT bump epoch or force Metal texture rebuild"
                    );
                    assert_eq!(info_n.surface_ids, info1.surface_ids);
                }
            }
        }

        // Cross-platform SHM BGRA8 buffer -> VideoToolbox hardware encode -> decode + static-frame dedup!
        let shm = vec![0x66u8; 320 * 200 * 4];
        let shm_params = EncodeParams {
            codec: StreamVideoCodec::Hevc,
            box_w: 320,
            box_h: 200,
            fps: 30,
            bitrate: 2_000_000,
            force_key: true,
        };
        let shm_out = enc
            .encode_shm(
                &shm,
                320,
                200,
                320 * 4,
                StreamPixelFormat::Bgra8,
                10,
                shm_params,
            )
            .unwrap();
        let shm_dup = enc
            .encode_shm(
                &shm,
                320,
                200,
                320 * 4,
                StreamPixelFormat::Bgra8,
                10,
                EncodeParams {
                    force_key: false,
                    ..shm_params
                },
            )
            .unwrap();
        assert!(
            matches!(shm_dup, EncodedFrameOutcome::Unchanged { .. }),
            "SHM encoder must skip duplicate frame_seq without re-encoding"
        );
        match shm_out {
            EncodedFrameOutcome::Frame {
                out_w,
                out_h,
                payload,
                record,
                pts_us,
                ..
            } => {
                let info = dec
                    .decode(
                        StreamVideoCodec::Hevc,
                        out_w,
                        out_h,
                        1,
                        record.as_deref(),
                        &payload,
                        pts_us,
                    )
                    .unwrap();
                assert_eq!((info.width, info.height), (320, 200));
                assert_ne!(info.surface_ids[info.active_slot as usize], 0);
            }
            other => panic!("expected encoded SHM frame, got {other:?}"),
        }

        unsafe { nai_vt_test_release_surface(surf_ref) };
    }
}
