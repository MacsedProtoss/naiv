//! Zero-copy Apple Silicon hardware video recorder (`IOSurface` -> `VTPixelTransferSession`
//! -> NV12 `CVPixelBufferPool` -> hardware `VTCompressionSession` -> pass-through `AVAssetWriter` fMP4).

use crate::DisplayFrameInfo;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::{c_char, c_void, CStr, CString};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[repr(C)]
struct NaiRecorderConfig {
    output_path_utf8: *const c_char,
    width: u32,
    height: u32,
    codec: u32,
    max_fps: u32,
    bitrate_bps: u32,
    keyframe_interval_sec: u32,
    fragment_interval_sec: u32,
    faststart: u8,
    realtime: bool,
    enable_audio: bool,
    audio_sample_rate: u32,
    audio_channels: u32,
    audio_bitrate_bps: u32,
}

#[repr(C)]
#[derive(Default)]
struct NaiRecorderStatsC {
    width: u32,
    height: u32,
    codec: u32,
    frames_submitted: u64,
    frames_encoded: u64,
    frames_dropped_backpressure: u64,
    frames_dropped_encoder: u64,
    frames_dropped_writer: u64,
    duration_ms: u64,
    hardware_accelerated: bool,
    audio_frames_written: u64,
    has_audio_track: bool,
}

#[repr(C)]
#[derive(Default)]
struct NaiVideoProbeInfoC {
    width: u32,
    height: u32,
    codec_fourcc: u32,
    duration_ms: u64,
    decoded_frames: u64,
    first_frame_rgb: [u8; 3],
    last_frame_rgb: [u8; 3],
}

#[repr(C)]
struct NaiVideoRecorder {
    _private: [u8; 0],
}

extern "C" {
    fn nai_recorder_create(
        cfg: *const NaiRecorderConfig,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> *mut NaiVideoRecorder;
    fn nai_recorder_submit_frame(
        r: *mut NaiVideoRecorder,
        info: *const DisplayFrameInfo,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_recorder_submit_audio_pcm(
        r: *mut NaiVideoRecorder,
        pcm: *const i16,
        num_frames: u32,
        pts_ns: u64,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_recorder_get_stats(r: *mut NaiVideoRecorder, out_stats: *mut NaiRecorderStatsC);
    fn nai_recorder_finish(
        r: *mut NaiVideoRecorder,
        out_stats: *mut NaiRecorderStatsC,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_recorder_destroy(r: *mut NaiVideoRecorder);
    fn nai_clock_uptime_ns() -> u64;
    fn nai_probe_video_file(
        path_utf8: *const c_char,
        out_info: *mut NaiVideoProbeInfoC,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    fn nai_test_iosurface_create_bgra(
        width: u32,
        height: u32,
        out_surface_id: *mut u32,
    ) -> *mut c_void;
    fn nai_test_iosurface_fill_bgra(
        surface_ref: *mut c_void,
        r: u8,
        g: u8,
        b: u8,
        bar_x: u32,
        bar_w: u32,
    ) -> bool;
    fn nai_test_iosurface_release(surface_ref: *mut c_void);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    #[default]
    Hevc,
    H264,
}

impl VideoCodec {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hevc" | "h265" | "h.265" => Ok(Self::Hevc),
            "h264" | "h.264" | "avc" => Ok(Self::H264),
            other => bail!("unsupported video codec '{other}' (expected 'hevc' or 'h264')"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hevc => "hevc",
            Self::H264 => "h264",
        }
    }

    fn to_c_u32(self) -> u32 {
        match self {
            Self::Hevc => 0,
            Self::H264 => 1,
        }
    }

    fn from_c_u32(v: u32) -> &'static str {
        if v == 1 {
            "h264"
        } else {
            "hevc"
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecorderConfig {
    pub output_path: PathBuf,
    /// Optional fixed output width (even, 64..=4096). `None` adopts first frame width.
    pub width: Option<u32>,
    /// Optional fixed output height (even, 64..=4096). `None` adopts first frame height.
    pub height: Option<u32>,
    #[serde(default)]
    pub codec: VideoCodec,
    /// Maximum encoded frame rate (`None` or `Some(0)` = uncapped VFR).
    #[serde(default = "default_max_fps")]
    pub max_fps: Option<u32>,
    /// Target average bitrate in bits/sec (`None` = auto based on resolution/fps/codec).
    pub bitrate_bps: Option<u32>,
    #[serde(default = "default_keyframe_sec")]
    pub keyframe_interval_sec: u32,
    #[serde(default = "default_fragment_sec")]
    pub fragment_interval_sec: u32,
    #[serde(default)]
    pub faststart: bool,
    #[serde(default = "default_realtime")]
    pub realtime: bool,
    /// Mux guest `virtio-snd` audio (`audio.shm`) into an AAC track alongside video.
    #[serde(default)]
    pub enable_audio: bool,
    #[serde(default = "default_audio_sample_rate")]
    pub audio_sample_rate: u32,
    #[serde(default = "default_audio_channels")]
    pub audio_channels: u32,
    #[serde(default = "default_audio_bitrate_bps")]
    pub audio_bitrate_bps: u32,
}
fn default_audio_sample_rate() -> u32 {
    48_000
}
fn default_audio_channels() -> u32 {
    2
}
fn default_audio_bitrate_bps() -> u32 {
    128_000
}

fn default_max_fps() -> Option<u32> {
    Some(30)
}
fn default_keyframe_sec() -> u32 {
    2
}
fn default_fragment_sec() -> u32 {
    2
}
fn default_realtime() -> bool {
    true
}

impl RecorderConfig {
    pub fn new(output_path: impl Into<PathBuf>) -> Self {
        Self {
            output_path: output_path.into(),
            width: None,
            height: None,
            codec: VideoCodec::Hevc,
            max_fps: Some(30),
            bitrate_bps: None,
            keyframe_interval_sec: 2,
            fragment_interval_sec: 2,
            faststart: false,
            realtime: true,
            enable_audio: false,
            audio_sample_rate: 48_000,
            audio_channels: 2,
            audio_bitrate_bps: 128_000,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RecorderStats {
    pub output_path: String,
    pub width: u32,
    pub height: u32,
    pub codec: String,
    pub frames_submitted: u64,
    pub frames_encoded: u64,
    pub frames_dropped_backpressure: u64,
    pub frames_dropped_encoder: u64,
    pub frames_dropped_writer: u64,
    pub duration_ms: u64,
    pub hardware_accelerated: bool,
    #[serde(default)]
    pub audio_frames_written: u64,
    #[serde(default)]
    pub has_audio_track: bool,
}

impl RecorderStats {
    fn from_c(output_path: &Path, c: &NaiRecorderStatsC) -> Self {
        Self {
            output_path: output_path.display().to_string(),
            width: c.width,
            height: c.height,
            codec: VideoCodec::from_c_u32(c.codec).to_string(),
            frames_submitted: c.frames_submitted,
            frames_encoded: c.frames_encoded,
            frames_dropped_backpressure: c.frames_dropped_backpressure,
            frames_dropped_encoder: c.frames_dropped_encoder,
            frames_dropped_writer: c.frames_dropped_writer,
            duration_ms: c.duration_ms,
            hardware_accelerated: c.hardware_accelerated,
            audio_frames_written: c.audio_frames_written,
            has_audio_track: c.has_audio_track,
        }
    }
}

/// Owned handle to a hardware-accelerated Apple Silicon video recording session.
pub struct VideoRecorder {
    handle: *mut NaiVideoRecorder,
    output_path: PathBuf,
}

unsafe impl Send for VideoRecorder {}

impl VideoRecorder {
    pub fn create(cfg: &RecorderConfig) -> Result<Self> {
        let out_str = cfg
            .output_path
            .to_str()
            .context("output path must be valid UTF-8")?;
        let c_out = CString::new(out_str).context("output path contains NUL byte")?;
        let c_cfg = NaiRecorderConfig {
            output_path_utf8: c_out.as_ptr(),
            width: cfg.width.unwrap_or(0),
            height: cfg.height.unwrap_or(0),
            codec: cfg.codec.to_c_u32(),
            max_fps: cfg.max_fps.unwrap_or(0),
            bitrate_bps: cfg.bitrate_bps.unwrap_or(0),
            keyframe_interval_sec: cfg.keyframe_interval_sec,
            fragment_interval_sec: cfg.fragment_interval_sec,
            faststart: u8::from(cfg.faststart),
            realtime: cfg.realtime,
            enable_audio: cfg.enable_audio,
            audio_sample_rate: cfg.audio_sample_rate,
            audio_channels: cfg.audio_channels,
            audio_bitrate_bps: cfg.audio_bitrate_bps,
        };
        let mut err_buf = [0 as c_char; 512];
        let handle = unsafe { nai_recorder_create(&c_cfg, err_buf.as_mut_ptr(), err_buf.len()) };
        if handle.is_null() {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!("failed to create VideoRecorder: {msg}");
        }
        Ok(Self {
            handle,
            output_path: cfg.output_path.clone(),
        })
    }

    pub fn submit_frame(&mut self, info: &DisplayFrameInfo) -> Result<()> {
        let mut err_buf = [0 as c_char; 512];
        let ok = unsafe {
            nai_recorder_submit_frame(self.handle, info, err_buf.as_mut_ptr(), err_buf.len())
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!("failed to encode frame seq {}: {msg}", info.frame_seq);
        }
        Ok(())
    }

    pub fn submit_audio_pcm(&mut self, pcm: &[i16], num_frames: u32, pts_ns: u64) -> Result<()> {
        if pcm.is_empty() || num_frames == 0 {
            return Ok(());
        }
        let mut err_buf = [0 as c_char; 512];
        let ok = unsafe {
            nai_recorder_submit_audio_pcm(
                self.handle,
                pcm.as_ptr(),
                num_frames,
                pts_ns,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!("submit_audio_pcm failed: {msg}");
        }
        Ok(())
    }

    pub fn stats(&self) -> RecorderStats {
        let mut raw = NaiRecorderStatsC::default();
        unsafe { nai_recorder_get_stats(self.handle, &mut raw) };
        RecorderStats::from_c(&self.output_path, &raw)
    }

    pub fn finish(mut self) -> Result<RecorderStats> {
        let mut raw = NaiRecorderStatsC::default();
        let mut err_buf = [0 as c_char; 512];
        let ok = unsafe {
            nai_recorder_finish(self.handle, &mut raw, err_buf.as_mut_ptr(), err_buf.len())
        };
        let stats = RecorderStats::from_c(&self.output_path, &raw);
        let handle = self.handle;
        self.handle = std::ptr::null_mut();
        unsafe { nai_recorder_destroy(handle) };
        if !ok {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            bail!(
                "failed to finalize recording {}: {msg}",
                self.output_path.display()
            );
        }
        Ok(stats)
    }
}

impl Drop for VideoRecorder {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { nai_recorder_destroy(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}

/// Monotonic uptime clock in nanoseconds matching `DisplayFrameInfo::pts_ns`.
pub fn clock_uptime_ns() -> u64 {
    unsafe { nai_clock_uptime_ns() }
}

/// Video container metadata and decoded pixel verification from native `AVFoundation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoProbeInfo {
    pub width: u32,
    pub height: u32,
    pub codec_fourcc: String,
    pub duration_ms: u64,
    pub decoded_frames: u64,
    pub first_frame_rgb: [u8; 3],
    pub last_frame_rgb: [u8; 3],
}

pub fn probe_video_file(path: &Path) -> Result<VideoProbeInfo> {
    let path_str = path.to_str().context("video path must be valid UTF-8")?;
    let c_path = CString::new(path_str).context("video path contains NUL byte")?;
    let mut raw = NaiVideoProbeInfoC::default();
    let mut err_buf = [0 as c_char; 512];
    let ok = unsafe {
        nai_probe_video_file(
            c_path.as_ptr(),
            &mut raw,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if !ok {
        let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        bail!("failed to probe video {}: {msg}", path.display());
    }
    let b = raw.codec_fourcc.to_be_bytes();
    let codec_fourcc = String::from_utf8_lossy(&b).into_owned();
    Ok(VideoProbeInfo {
        width: raw.width,
        height: raw.height,
        codec_fourcc,
        duration_ms: raw.duration_ms,
        decoded_frames: raw.decoded_frames,
        first_frame_rgb: raw.first_frame_rgb,
        last_frame_rgb: raw.last_frame_rgb,
    })
}

static SIGNAL_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    SIGNAL_STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Install `SIGINT` and `SIGTERM` handlers (without `SA_RESTART`) so a standalone
/// recorder process wakes immediately from blocking socket reads and flushes the MP4.
pub fn install_signal_handlers() {
    SIGNAL_STOP_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_stop_signal as *const () as usize;
        sa.sa_flags = 0; // no SA_RESTART -> interrupts blocking read() with EINTR
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

fn should_stop(external_stop: Option<&AtomicBool>, deadline: Option<Instant>) -> bool {
    if SIGNAL_STOP_REQUESTED.load(Ordering::Acquire) {
        return true;
    }
    if let Some(flag) = external_stop {
        if flag.load(Ordering::Acquire) {
            return true;
        }
    }
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return true;
        }
    }
    false
}

fn connect_ctrl_sock_with_retry(
    ctrl_sock: &Path,
    external_stop: Option<&AtomicBool>,
    timeout: Duration,
) -> Result<UnixStream> {
    let start = Instant::now();
    loop {
        match UnixStream::connect(ctrl_sock) {
            Ok(s) => return Ok(s),
            Err(e) => {
                let retryable = matches!(
                    e.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::Interrupted
                );
                if !retryable || start.elapsed() >= timeout || should_stop(external_stop, None) {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to connect to VM control socket {}",
                            ctrl_sock.display()
                        )
                    });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Subscribe to a running VM's zero-copy `display_subscribe` stream on `ctrl_sock`
/// and record its frames to disk using hardware VideoToolbox + AVAssetWriter fMP4.
///
/// Stops cleanly and finalizes the MP4 on:
/// - `ctrl.sock` EOF (VM exited or was killed),
/// - `SIGINT` / `SIGTERM` (when `install_signal_handlers()` is active),
/// - `external_stop` toggled to `true`,
/// - or `max_duration` elapsing.
pub fn run_recorder_on_ctrl_sock(
    ctrl_sock: &Path,
    cfg: &RecorderConfig,
    external_stop: Option<Arc<AtomicBool>>,
    max_duration: Option<Duration>,
    install_signals: bool,
) -> Result<RecorderStats> {
    if install_signals {
        install_signal_handlers();
    }
    let stop_ref = external_stop.as_deref();
    let mut stream = connect_ctrl_sock_with_retry(ctrl_sock, stop_ref, Duration::from_secs(5))?;

    let mut params = serde_json::Map::new();
    params.insert("cursor".to_string(), serde_json::Value::Bool(false));
    params.insert("recorder".to_string(), serde_json::Value::Bool(true));
    if let Some(fps) = cfg.max_fps.filter(|&f| f > 0) {
        params.insert("max_fps".to_string(), serde_json::Value::from(fps));
    }
    let req = serde_json::json!({
        "id": 1,
        "method": "display_subscribe",
        "params": params,
    });
    stream
        .write_all(format!("{req}\n").as_bytes())
        .context("failed to send display_subscribe request")?;
    stream.flush()?;

    let audio_shm_path = ctrl_sock.parent().map(|d| d.join("audio.shm"));
    let mut audio_reader = audio_shm_path.as_deref().and_then(AudioShmReader::open);
    let mut effective_cfg = cfg.clone();
    if audio_reader.is_some() {
        effective_cfg.enable_audio = true;
    }
    let mut recorder = VideoRecorder::create(&effective_cfg)?;
    let deadline = max_duration.map(|d| Instant::now() + d);
    let min_interval = cfg
        .max_fps
        .filter(|&f| f > 0)
        .map(|f| Duration::from_nanos(1_000_000_000u64 / u64::from(f)));
    // 90% tolerance avoids 30Hz->15Hz beat-frequency drops from +-2ms display jitter,
    // while still cleanly halving a 60Hz (16.6ms) stream to 30fps.
    let pts_pacing_threshold_ns = min_interval.map(|d| (d.as_nanos() as u64) * 9 / 10);

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut last_submit_wall: Option<Instant> = None;
    let mut last_submit_pts_ns: Option<u64> = None;
    let mut pending_frame: Option<DisplayFrameInfo> = None;
    let mut audio_start_wall: Option<Instant> = None;
    let mut audio_frames_fed: u64 = 0;
    let silence_chunk = vec![0i16; 960 * 2]; // 20ms @ 48kHz stereo

    loop {
        if should_stop(stop_ref, deadline) {
            break;
        }

        // Flush any coalesced trailing frame once wall-clock cooldown has elapsed
        // (guarantees the final static frame is never lost after activity stops).
        if let (Some(interval), Some(last_at), Some(frame)) =
            (min_interval, last_submit_wall, pending_frame)
        {
            if last_at.elapsed() >= interval {
                recorder.submit_frame(&frame)?;
                last_submit_wall = Some(Instant::now());
                if frame.pts_ns > 0 {
                    last_submit_pts_ns = Some(frame.pts_ns);
                }
                pending_frame = None;
            }
        }

        if let Some(ref mut ar) = audio_reader {
            if audio_start_wall.is_none() && last_submit_wall.is_some() {
                audio_start_wall = last_submit_wall;
            }
            let (_n, real_frames) = ar.drain_into(&mut recorder);
            if real_frames > 0 {
                audio_frames_fed = audio_frames_fed.saturating_add(real_frames);
            } else if let Some(t0) = audio_start_wall {
                // Strictly pace silence fill 1:1 against wall clock (48kHz) so AVAssetWriter
                // never stalls video frames AND real virtio-snd audio stays lip-synced.
                let target_frames =
                    (t0.elapsed().as_nanos() as u128 * 48_000u128 / 1_000_000_000u128) as u64;
                if target_frames > audio_frames_fed + 4_800 {
                    let mut deficit = (target_frames - audio_frames_fed).min(9_600);
                    while deficit >= 960 {
                        let _ = recorder.submit_audio_pcm(&silence_chunk, 960, 0);
                        audio_frames_fed = audio_frames_fed.saturating_add(960);
                        deficit -= 960;
                    }
                }
            }
        }
        let mut timeout = if audio_reader.is_some() {
            Duration::from_millis(20)
        } else {
            Duration::from_millis(100)
        };
        if let (Some(interval), Some(last_at)) = (min_interval, last_submit_wall) {
            if pending_frame.is_some() {
                let rem = interval.saturating_sub(last_at.elapsed());
                timeout = timeout.min(rem.max(Duration::from_millis(1)));
            }
        }
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            timeout = timeout.min(rem.max(Duration::from_millis(1)));
        }
        let _ = reader.get_ref().set_read_timeout(Some(timeout));

        match reader.read_line(&mut line) {
            Ok(0) => {
                // VM exited or ctrl.sock closed -> finalize cleanly!
                break;
            }
            Ok(_) => {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                        if let Some(err) = v.get("error") {
                            let msg = err
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("display_subscribe rejected");
                            bail!("VM display_subscribe error: {msg}");
                        }
                        if v.get("event").and_then(|e| e.as_str()) == Some("frame") {
                            if let Some(frame_val) = v.get("frame") {
                                if let Ok(frame) =
                                    serde_json::from_value::<DisplayFrameInfo>(frame_val.clone())
                                {
                                    if frame.epoch > 0
                                        && frame.frame_seq > 0
                                        && frame.surface_ids[0] != 0
                                    {
                                        let ready_now = match (
                                            pts_pacing_threshold_ns,
                                            min_interval,
                                            last_submit_pts_ns,
                                            last_submit_wall,
                                        ) {
                                            (Some(thresh_ns), _, Some(last_pts), _)
                                                if frame.pts_ns > 0 =>
                                            {
                                                frame.pts_ns.saturating_sub(last_pts) >= thresh_ns
                                            }
                                            (_, Some(iv), _, Some(last_wall)) => {
                                                last_wall.elapsed() >= iv
                                            }
                                            _ => true,
                                        };
                                        if ready_now {
                                            recorder.submit_frame(&frame)?;
                                            last_submit_wall = Some(Instant::now());
                                            if frame.pts_ns > 0 {
                                                last_submit_pts_ns = Some(frame.pts_ns);
                                            }
                                            pending_frame = None;
                                        } else {
                                            pending_frame = Some(frame);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                line.clear();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                // Keep any partial bytes in `line`; re-check stop/deadline/pending_frame.
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "display_subscribe stream read failed; finalizing MP4");
                break;
            }
        }
    }

    // Flush any coalesced trailing frame before finalizing.
    if let Some(frame) = pending_frame.take() {
        let _ = recorder.submit_frame(&frame);
    }

    if let Some(ref mut ar) = audio_reader {
        let _ = ar.drain_into(&mut recorder);
    }
    recorder.finish()
}

// Lock-free reader for `<run_dir>/audio.shm` (`NAIAUD01`) written by `VirtioSndBackend`.
const AUDIO_SHM_MAGIC: [u8; 8] = *b"NAIAUD01";
const AUDIO_SHM_HEADER_SIZE: usize = 64;
const AUDIO_SHM_SLOT_HEADER_SIZE: usize = 32;

#[repr(C)]
struct AudioShmHeader {
    magic: [u8; 8],
    version: u32,
    sample_rate: u32,
    channels: u32,
    slot_count: u32,
    slot_stride: u32,
    max_pcm_bytes: u32,
    write_seq: std::sync::atomic::AtomicU64,
    total_frames: std::sync::atomic::AtomicU64,
    active_streams: std::sync::atomic::AtomicU32,
    _pad: [u32; 3],
}

#[repr(C)]
struct AudioShmSlotHeader {
    seq: std::sync::atomic::AtomicU64,
    pts_ns: u64,
    sample_rate: u32,
    channels: u16,
    _pad: u16,
    num_frames: u32,
    byte_len: u32,
}

struct AudioShmReader {
    _file: std::fs::File,
    ptr: std::ptr::NonNull<u8>,
    map_len: usize,
    slot_count: usize,
    slot_stride: usize,
    max_pcm_bytes: usize,
    last_seq: u64,
}

impl AudioShmReader {
    fn open(path: &Path) -> Option<Self> {
        let file = std::fs::OpenOptions::new().read(true).open(path).ok()?;
        let map_len = file.metadata().ok()?.len() as usize;
        if map_len < AUDIO_SHM_HEADER_SIZE {
            return None;
        }
        use std::os::unix::io::AsRawFd;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return None;
        }
        let nn = std::ptr::NonNull::new(ptr as *mut u8)?;
        let hdr = unsafe { &*(nn.as_ptr() as *const AudioShmHeader) };
        if hdr.magic != AUDIO_SHM_MAGIC || hdr.version != 1 || hdr.slot_count == 0 {
            unsafe { libc::munmap(ptr, map_len) };
            return None;
        }
        let last_seq = hdr.write_seq.load(Ordering::Acquire);
        Some(Self {
            _file: file,
            ptr: nn,
            map_len,
            slot_count: hdr.slot_count as usize,
            slot_stride: hdr.slot_stride as usize,
            max_pcm_bytes: hdr.max_pcm_bytes as usize,
            last_seq,
        })
    }

    /// Drains any newly published PCM slots and feeds them to `recorder`.
    /// Returns `(drained_slots, drained_frames)`.
    fn drain_into(&mut self, recorder: &mut VideoRecorder) -> (usize, u64) {
        let hdr = unsafe { &*(self.ptr.as_ptr() as *const AudioShmHeader) };
        let head = hdr.write_seq.load(Ordering::Acquire);
        if head <= self.last_seq {
            return (0, 0);
        }
        let mut next = if head - self.last_seq > self.slot_count as u64 {
            head - self.slot_count as u64 + 1
        } else {
            self.last_seq + 1
        };
        let mut drained = 0usize;
        let mut drained_frames = 0u64;
        let mut pcm_buf: Vec<i16> = Vec::new();
        while next <= head {
            let slot_idx = ((next - 1) as usize) % self.slot_count;
            let off = AUDIO_SHM_HEADER_SIZE + slot_idx * self.slot_stride;
            if off + AUDIO_SHM_SLOT_HEADER_SIZE <= self.map_len {
                let slot_ptr = unsafe { self.ptr.as_ptr().add(off) };
                let sh = unsafe { &*(slot_ptr as *const AudioShmSlotHeader) };
                let seq_before = sh.seq.load(Ordering::Acquire);
                if seq_before == next {
                    let byte_len = (sh.byte_len as usize).min(self.max_pcm_bytes);
                    let num_frames = sh.num_frames;
                    let pts_ns = sh.pts_ns;
                    let sample_count = byte_len / 2;
                    pcm_buf.resize(sample_count, 0);
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            slot_ptr.add(AUDIO_SHM_SLOT_HEADER_SIZE),
                            pcm_buf.as_mut_ptr() as *mut u8,
                            sample_count * 2,
                        );
                    }
                    let seq_after = sh.seq.load(Ordering::Acquire);
                    if seq_after == next && num_frames > 0 {
                        let _ = recorder.submit_audio_pcm(&pcm_buf, num_frames, pts_ns);
                        drained_frames = drained_frames.saturating_add(u64::from(num_frames));
                        drained += 1;
                    }
                }
            }
            next += 1;
        }
        self.last_seq = head;
        (drained, drained_frames)
    }
}

impl Drop for AudioShmReader {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.map_len) };
    }
}

/// Test helper that allocates a real triple-buffered global BGRA `IOSurface` ring
/// (identical to `ParavirtualizedGraphics`'s display ring) for cross-process integration tests.
#[doc(hidden)]
pub struct TestSurfaceRing {
    refs: [*mut c_void; 3],
    pub ids: [u32; 3],
    pub width: u32,
    pub height: u32,
}

unsafe impl Send for TestSurfaceRing {}

impl TestSurfaceRing {
    pub fn new(width: u32, height: u32) -> Self {
        let mut refs = [std::ptr::null_mut(); 3];
        let mut ids = [0u32; 3];
        for i in 0..3 {
            let mut sid = 0u32;
            let r = unsafe { nai_test_iosurface_create_bgra(width, height, &mut sid) };
            assert!(!r.is_null(), "failed to allocate test BGRA IOSurface");
            assert_ne!(sid, 0);
            refs[i] = r;
            ids[i] = sid;
        }
        Self {
            refs,
            ids,
            width,
            height,
        }
    }

    pub fn fill(&self, slot: usize, rgb: [u8; 3], bar_x: u32, bar_w: u32) {
        let ok = unsafe {
            nai_test_iosurface_fill_bgra(self.refs[slot], rgb[0], rgb[1], rgb[2], bar_x, bar_w)
        };
        assert!(ok, "failed to fill test BGRA IOSurface");
    }

    pub fn frame_info(&self, epoch: u64, seq: u64, slot: u32, pts_ns: u64) -> DisplayFrameInfo {
        DisplayFrameInfo {
            width: self.width,
            height: self.height,
            epoch,
            frame_seq: seq,
            pts_ns,
            active_slot: slot,
            surface_ids: self.ids,
            scale_factor: 1,
        }
    }
}

impl Drop for TestSurfaceRing {
    fn drop(&mut self) {
        for r in self.refs {
            if !r.is_null() {
                unsafe { nai_test_iosurface_release(r) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn temp_mp4(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nai-gpu-rec-test-{}-{}", std::process::id(), name));
        let _ = std::fs::create_dir_all(&dir);
        dir.join("out.mp4")
    }

    #[test]
    fn test_hevc_hardware_recording_and_pixel_decode() {
        let out = temp_mp4("hevc");
        let ring = TestSurfaceRing::new(640, 360);
        let mut cfg = RecorderConfig::new(&out);
        cfg.codec = VideoCodec::Hevc;
        cfg.max_fps = Some(30);
        cfg.realtime = false;

        let mut rec = VideoRecorder::create(&cfg).expect("create HEVC recorder");
        let mut base_ns = clock_uptime_ns();
        for i in 0..30u64 {
            let slot = (i % 3) as usize;
            let rgb = if i < 15 { [20, 40, 220] } else { [220, 50, 30] };
            ring.fill(slot, rgb, ((i * 18) % 560) as u32, 60);
            let info = ring.frame_info(1, i + 1, slot as u32, base_ns + i * 33_333_333);
            rec.submit_frame(&info).expect("submit frame");
            // The first submit initializes VideoToolbox and may re-anchor a stale PTS.
            if i == 0 {
                base_ns = clock_uptime_ns();
            }
        }
        let stats = rec.finish().expect("finish HEVC recording");
        assert!(stats.hardware_accelerated, "expected hardware HEVC encoder");
        assert_eq!(stats.width, 640);
        assert_eq!(stats.height, 360);
        assert_eq!(stats.codec, "hevc");
        assert!(stats.frames_encoded >= 30, "stats={stats:?}");

        let probe = probe_video_file(&out).expect("probe HEVC MP4");
        assert_eq!(probe.width, 640);
        assert_eq!(probe.height, 360);
        assert_eq!(probe.codec_fourcc, "hvc1");
        assert!(probe.decoded_frames >= 30, "probe={probe:?}");
        assert!(probe.duration_ms >= 900, "probe={probe:?}");
        // Verify first frame is strongly blue and last frame is strongly red.
        assert!(
            probe.first_frame_rgb[2] > 170 && probe.first_frame_rgb[0] < 80,
            "first={:?}",
            probe.first_frame_rgb
        );
        assert!(
            probe.last_frame_rgb[0] > 170 && probe.last_frame_rgb[2] < 80,
            "last={:?}",
            probe.last_frame_rgb
        );

        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }

    #[test]
    fn test_h264_hardware_recording_and_dynamic_resize() {
        let out = temp_mp4("h264-resize");
        let ring1 = TestSurfaceRing::new(640, 360);
        let ring2 = TestSurfaceRing::new(800, 300); // different aspect -> letterboxed

        let mut cfg = RecorderConfig::new(&out);
        cfg.codec = VideoCodec::H264;
        cfg.max_fps = Some(30);
        cfg.realtime = false;

        let mut rec = VideoRecorder::create(&cfg).expect("create H264 recorder");
        let base_ns = clock_uptime_ns();
        for i in 0..10u64 {
            let slot = (i % 3) as usize;
            ring1.fill(slot, [30, 190, 40], (i * 20) as u32, 40);
            let info = ring1.frame_info(1, i + 1, slot as u32, base_ns + i * 33_333_333);
            rec.submit_frame(&info).expect("submit epoch 1 frame");
        }
        // Guest resizes display -> epoch 2 with new IOSurface IDs & dimensions.
        for i in 10..20u64 {
            let slot = (i % 3) as usize;
            ring2.fill(slot, [210, 180, 20], (i * 20) as u32, 40);
            let info = ring2.frame_info(2, i + 1, slot as u32, base_ns + i * 33_333_333);
            rec.submit_frame(&info)
                .expect("submit epoch 2 resized frame");
        }
        let stats = rec.finish().expect("finish H264 resize recording");
        assert!(stats.hardware_accelerated, "expected hardware H264 encoder");
        assert_eq!(stats.width, 640);
        assert_eq!(stats.height, 360);
        assert_eq!(stats.codec, "h264");
        assert!(stats.frames_encoded >= 20, "stats={stats:?}");

        let probe = probe_video_file(&out).expect("probe H264 MP4");
        assert_eq!(probe.codec_fourcc, "avc1");
        assert_eq!(probe.width, 640);
        assert_eq!(probe.height, 360);
        assert!(probe.decoded_frames >= 20, "probe={probe:?}");

        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }

    #[test]
    fn test_static_screen_vfr_hold_frame_preserves_duration() {
        let out = temp_mp4("hold-frame");
        let ring = TestSurfaceRing::new(320, 240);
        ring.fill(0, [40, 160, 200], 0, 0);

        let mut cfg = RecorderConfig::new(&out);
        cfg.codec = VideoCodec::Hevc;
        cfg.max_fps = Some(30);
        let mut rec = VideoRecorder::create(&cfg).expect("create recorder");
        let info = ring.frame_info(1, 1, 0, clock_uptime_ns());
        rec.submit_frame(&info).expect("submit single frame");

        // Screen stays completely idle for 400ms before stop.
        std::thread::sleep(Duration::from_millis(400));
        let stats = rec.finish().expect("finish static screen recording");
        assert!(
            stats.frames_encoded >= 2,
            "expected final hold-frame, stats={stats:?}"
        );

        let probe = probe_video_file(&out).expect("probe static MP4");
        assert!(
            probe.duration_ms >= 350,
            "expected >= 350ms duration, got {:?}",
            probe
        );

        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }

    #[test]
    fn test_ctrl_sock_eof_flushes_playable_mp4() {
        let out = temp_mp4("ctrl-sock-eof");
        // Keep Unix domain socket path well under macOS SUN_LEN (104 bytes).
        let sock_path = PathBuf::from(format!("/tmp/nai-rec-eof-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind mock ctrl.sock");

        let server = std::thread::spawn(move || {
            let ring = TestSurfaceRing::new(480, 320);
            let (mut conn, _) = listener.accept().expect("accept recorder");
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("read subscribe");
            let req: serde_json::Value = serde_json::from_str(&req_line).unwrap();
            assert_eq!(req["method"], "display_subscribe");
            assert_eq!(req["params"]["cursor"], false);
            assert_eq!(req["params"]["max_fps"], 30);

            for i in 1..=12u64 {
                let slot = (i % 3) as usize;
                ring.fill(slot, [100, 50, 200], (i * 25) as u32, 30);
                let info = ring.frame_info(1, i, slot as u32, clock_uptime_ns());
                let msg = serde_json::json!({ "event": "frame", "frame": info });
                conn.write_all(format!("{msg}\n").as_bytes()).unwrap();
                std::thread::sleep(Duration::from_millis(35));
            }
            // Abruptly drop connection to simulate VM exit / SIGKILL!
            drop(conn);
        });

        let cfg = RecorderConfig::new(&out);
        let stats = run_recorder_on_ctrl_sock(&sock_path, &cfg, None, None, false)
            .expect("run_recorder_on_ctrl_sock should flush cleanly on EOF");
        server.join().unwrap();

        assert!(stats.frames_encoded >= 10, "stats={stats:?}");
        let probe = probe_video_file(&out).expect("probe EOF-flushed MP4");
        assert_eq!(probe.width, 480);
        assert_eq!(probe.height, 320);
        assert!(probe.decoded_frames >= 10, "probe={probe:?}");

        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }

    #[test]
    fn test_four_concurrent_vm_recorders_hardware_accelerated() {
        let mut handles = Vec::new();
        for idx in 0..4usize {
            handles.push(std::thread::spawn(move || {
                let out = temp_mp4(&format!("concurrent-{idx}"));
                let ring = TestSurfaceRing::new(640, 360);
                let mut cfg = RecorderConfig::new(&out);
                cfg.codec = if idx % 2 == 0 {
                    VideoCodec::Hevc
                } else {
                    VideoCodec::H264
                };
                cfg.max_fps = Some(30);
                let mut rec = VideoRecorder::create(&cfg).expect("create concurrent recorder");
                let base_ns = clock_uptime_ns();
                for f in 0..24u64 {
                    let slot = (f % 3) as usize;
                    let r = ((idx * 60 + 40) % 255) as u8;
                    let g = ((f * 10 + 30) % 255) as u8;
                    let b = ((255 - idx * 50) % 255) as u8;
                    ring.fill(slot, [r, g, b], ((f * 20) % 580) as u32, 40);
                    let info = ring.frame_info(1, f + 1, slot as u32, base_ns + f * 33_333_333);
                    rec.submit_frame(&info).expect("submit concurrent frame");
                }
                let stats = rec.finish().expect("finish concurrent recorder");
                assert!(
                    stats.hardware_accelerated,
                    "session {idx} not HW accelerated"
                );
                assert!(stats.frames_encoded >= 24, "session {idx} stats={stats:?}");
                let probe = probe_video_file(&out).expect("probe concurrent MP4");
                assert!(probe.decoded_frames >= 24, "session {idx} probe={probe:?}");
                let _ = std::fs::remove_dir_all(out.parent().unwrap());
            }));
        }
        for h in handles {
            h.join().expect("concurrent recorder thread panicked");
        }
    }
}
