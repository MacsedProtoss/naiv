//! Unified WebSocket display streaming (`GET /v1/vms/{id}/display/stream`) for `nai-manager`.
//!
//! Architecture:
//! 1. **Layer 1 (`FrameHandle` / `FrameSource`)**: Platform-agnostic frame delivery covering
//!    macOS `IOSurfaceID`, future Linux `DmaBuf`, cross-platform
//!    `Shm` (HarmonyOS / QEMU / software renderers), and `Encoded` pass-through.
//! 2. **Layer 2 (`FrameEncoder`)**: Host hardware encoder (`nai-gpu::VtScreenEncoder` on macOS,
//!    pluggable VA-API/NVENC on future Linux hosts); `FrameHandle::Encoded` bypasses encoding.
//! 3. **Layer 3 (WS Transport)**: Single RFC 6455 WebSocket passing unchanged through local
//!    `nai.sock`, LAN TCP, HTTPS/WSS, `nai-gateway`, and `nai-relay`, using 3 KISS rules:
//!    - Idle 0 fps / 0 Kbps (`display_subscribe` push + `IOSurfaceGetSeed ^ frame_seq` dedup)
//!    - Client-configurable `config { codec, box, fps, bitrate }` capped by node hard ceiling
//!    - Credit window (default `max_in_flight = 2` + `ack`) + simple reactive AIMD + inline input

use crate::http_api::ApiResult;
use crate::state::ManagerState;
use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::response::IntoResponse;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use nai_protocol::{
    pack_display_binary_frame, DisplayInputEvent, DisplayStreamClientMsg, DisplayStreamServerMsg,
    StreamPixelFormat, StreamVideoCodec,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};
use tokio_util::task::AbortOnDropHandle;

const DEFAULT_NODE_MAX_STREAM_MBPS: u64 = 20;
const MIN_ADAPTIVE_BITRATE_BPS: u32 = 500_000;
const DEFAULT_STREAM_CREDITS: u64 = 2;

/// Host-level zero-copy / low-copy frame handle decoupled from both Guest OS and Host OS.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) enum FrameHandle {
    #[cfg(target_os = "macos")]
    Iosurface {
        id: u32,
        width: u32,
        height: u32,
        scale: u32,
        seq: u64,
    },
    #[cfg(target_os = "linux")]
    DmaBuf {
        fd: Arc<std::os::fd::OwnedFd>,
        width: u32,
        height: u32,
        fourcc: u32,
        stride: u32,
        seq: u64,
    },
    Shm {
        pixels: Arc<[u8]>,
        width: u32,
        height: u32,
        stride: u32,
        format: StreamPixelFormat,
        scale: u32,
        seq: u64,
    },
    Encoded {
        codec: StreamVideoCodec,
        is_key: bool,
        width: u32,
        height: u32,
        src_width: u32,
        src_height: u32,
        scale: u32,
        pts_us: u64,
        seq: u64,
        record: Option<Vec<u8>>,
        data: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
struct CursorFrame {
    visible: bool,
    has_glyph: bool,
    non_premultiplied: bool,
    w: u32,
    h: u32,
    hot_x: u32,
    hot_y: u32,
    hash: u64,
    rgba: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamEncodeRequest {
    codec: StreamVideoCodec,
    box_w: u32,
    box_h: u32,
    fps: u32,
    bitrate: u32,
    force_key: bool,
}

enum EncodeOutput {
    Frame {
        session: u64,
        codec: StreamVideoCodec,
        is_key: bool,
        w: u32,
        h: u32,
        src_w: u32,
        src_h: u32,
        scale: u32,
        pts_us: u64,
        record: Option<Vec<u8>>,
        payload: Vec<u8>,
    },
    Skip,
}

trait FrameEncoder: Send {
    fn encode(&mut self, frame: &FrameHandle, req: StreamEncodeRequest) -> Result<EncodeOutput>;
}

#[cfg(target_os = "macos")]
struct MacVtFrameEncoder {
    inner: nai_gpu::streamer::VtScreenEncoder,
}

#[cfg(target_os = "macos")]
impl MacVtFrameEncoder {
    fn new() -> Result<Self> {
        let mut inner = nai_gpu::streamer::VtScreenEncoder::new()?;
        let slots = std::env::var("NAI_H264_FALLBACK_SLOTS").ok();
        inner.allow_h264_fallback(h264_fallback_slots(slots.as_deref()));
        Ok(Self { inner })
    }
}

#[cfg(target_os = "macos")]
impl FrameEncoder for MacVtFrameEncoder {
    fn encode(&mut self, frame: &FrameHandle, req: StreamEncodeRequest) -> Result<EncodeOutput> {
        use nai_gpu::streamer::{EncodeParams, EncodedFrameOutcome};
        let params = EncodeParams {
            codec: req.codec,
            box_w: req.box_w,
            box_h: req.box_h,
            fps: req.fps,
            bitrate: req.bitrate,
            force_key: req.force_key,
        };
        let (scale, outcome) = match frame {
            FrameHandle::Iosurface { id, scale, seq, .. } => {
                (*scale, self.inner.encode_iosurface(*id, *seq, params)?)
            }
            FrameHandle::Shm {
                pixels,
                width,
                height,
                stride,
                format,
                scale,
                seq,
            } => (
                *scale,
                self.inner
                    .encode_shm(pixels, *width, *height, *stride, *format, *seq, params)?,
            ),
            FrameHandle::Encoded { .. } => {
                unreachable!("FrameHandle::Encoded bypasses FrameEncoder")
            }
        };
        match outcome {
            EncodedFrameOutcome::Frame {
                session_seq,
                is_key,
                out_w,
                out_h,
                src_w,
                src_h,
                pts_us,
                payload,
                record,
            } => Ok(EncodeOutput::Frame {
                session: session_seq,
                codec: req.codec,
                is_key,
                w: out_w,
                h: out_h,
                src_w,
                src_h,
                scale,
                pts_us,
                record,
                payload,
            }),
            EncodedFrameOutcome::Unchanged { .. } | EncodedFrameOutcome::Dropped { .. } => {
                Ok(EncodeOutput::Skip)
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
struct UnavailableEncoder;

#[cfg(not(target_os = "macos"))]
impl FrameEncoder for UnavailableEncoder {
    fn encode(&mut self, _frame: &FrameHandle, _req: StreamEncodeRequest) -> Result<EncodeOutput> {
        anyhow::bail!("no hardware FrameEncoder compiled for this host platform yet")
    }
}

#[cfg(any(target_os = "macos", test))]
fn h264_fallback_slots(value: Option<&str>) -> u32 {
    value
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|v| (1..=4).contains(v))
        .unwrap_or(0)
}

#[cfg(any(target_os = "macos", test))]
fn start_standby<E>(enabled: bool, create: impl FnOnce() -> Result<E>) -> Option<E> {
    if !enabled {
        return None;
    }
    match create() {
        Ok(encoder) => Some(encoder),
        Err(error) => {
            tracing::warn!(%error, "H.264 hardware encoder standby init failed");
            None
        }
    }
}

#[cfg(target_os = "macos")]
struct VtStandby(#[allow(dead_code)] nai_gpu::streamer::VtScreenEncoder);

// unsafe impl Send: the standby encoder is warmed once on a dedicated background
// thread and held read-only inside OnceLock until process exit without cross-thread mutation.
#[cfg(target_os = "macos")]
unsafe impl Send for VtStandby {}
#[cfg(target_os = "macos")]
unsafe impl Sync for VtStandby {}

#[cfg(target_os = "macos")]
pub(crate) fn warm_h264_standby() {
    static STANDBY: std::sync::OnceLock<Option<VtStandby>> = std::sync::OnceLock::new();
    let enabled = std::env::var("NAI_H264_STANDBY").as_deref() == Ok("1");
    if !enabled || STANDBY.get().is_some() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("nai-vt-standby".into())
        .spawn(|| {
            let _ = STANDBY.get_or_init(|| {
                start_standby(true, || {
                    use nai_gpu::streamer::{EncodeParams, VtScreenEncoder};
                    let mut encoder = VtScreenEncoder::new()?;
                    let (w, h) = (128u32, 128u32);
                    let pixels = vec![0u8; (w * h * 4) as usize];
                    let params = EncodeParams {
                        codec: StreamVideoCodec::H264,
                        box_w: w,
                        box_h: h,
                        fps: 1,
                        bitrate: 200_000,
                        force_key: true,
                    };
                    let _ = encoder.encode_shm(
                        &pixels,
                        w,
                        h,
                        w * 4,
                        StreamPixelFormat::Bgra8,
                        1,
                        params,
                    )?;
                    tracing::info!("H.264 hardware encoder standby session ready");
                    Ok(VtStandby(encoder))
                })
            });
        });
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn warm_h264_standby() {}

fn create_platform_encoder() -> Result<Box<dyn FrameEncoder>> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(MacVtFrameEncoder::new()?))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(Box::new(UnavailableEncoder))
    }
}

fn node_max_stream_bps() -> u32 {
    let mbps = std::env::var("NAI_DISPLAY_MAX_STREAM_MBPS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_NODE_MAX_STREAM_MBPS);
    (mbps.saturating_mul(1_000_000)).min(u32::MAX as u64) as u32
}

/// KISS 3-rule stream flow & adaptive bitrate controller:
/// 1. Credit window (default two frames) prevents TCP Bufferbloat.
/// 2. Server hard ceiling clamps client bitrate (`min(client_bps, node_cap_bps)`).
/// 3. Simple AIMD: drops / RTT spike -> `x 0.75`; 3s clear -> `+15%`.
#[derive(Debug)]
pub(crate) struct StreamFlowController {
    node_cap_bps: u32,
    codec: StreamVideoCodec,
    box_w: u32,
    box_h: u32,
    fps: u32,
    ceiling_bps: u32,
    cur_bps: u32,
    force_key: bool,
    sent_seq: u64,
    acked_seq: u64,
    credit_ceiling: u64,
    drops_in_window: u32,
    window_start: Instant,
    clean_secs: u32,
    baseline_rtt_ms: Option<f64>,
    smooth_rtt_ms: Option<f64>,
    pacing_anchor: Instant,
}

impl StreamFlowController {
    pub(crate) fn new(node_cap_bps: u32) -> Self {
        let initial_ceiling = 10_000_000u32.min(node_cap_bps.max(MIN_ADAPTIVE_BITRATE_BPS));
        let now = Instant::now();
        Self {
            node_cap_bps: node_cap_bps.max(MIN_ADAPTIVE_BITRATE_BPS),
            codec: StreamVideoCodec::Hevc,
            box_w: 1920,
            box_h: 1200,
            fps: 60,
            ceiling_bps: initial_ceiling,
            cur_bps: initial_ceiling,
            force_key: true,
            sent_seq: 0,
            acked_seq: 0,
            credit_ceiling: DEFAULT_STREAM_CREDITS,
            drops_in_window: 0,
            window_start: now,
            clean_secs: 0,
            baseline_rtt_ms: None,
            smooth_rtt_ms: None,
            pacing_anchor: now - Duration::from_secs(1),
        }
    }

    pub(crate) fn apply_config(
        &mut self,
        codec: StreamVideoCodec,
        box_dims: [u32; 2],
        fps: u32,
        client_bitrate: u32,
        request_key: bool,
    ) {
        self.codec = codec;
        if box_dims[0] > 0 && box_dims[1] > 0 {
            self.box_w = box_dims[0].clamp(64, 8192);
            self.box_h = box_dims[1].clamp(64, 8192);
        }
        self.fps = fps.clamp(1, 60);
        let clamped = client_bitrate.clamp(MIN_ADAPTIVE_BITRATE_BPS, self.node_cap_bps);
        self.ceiling_bps = clamped;
        self.cur_bps = clamped;
        if request_key {
            self.force_key = true;
        }
    }

    pub(crate) fn can_send(&self) -> bool {
        let window = adaptive_credit_window(self.credit_ceiling, self.fps, self.baseline_rtt_ms);
        self.sent_seq.saturating_sub(self.acked_seq) < window
    }

    pub(crate) fn min_frame_interval(&self) -> Duration {
        Duration::from_secs_f64(1.0 / (self.fps.max(1) as f64))
    }

    pub(crate) fn next_allowed_send_at(&self) -> Instant {
        self.pacing_anchor + self.min_frame_interval()
    }

    pub(crate) fn record_credit_drop(&mut self, now: Instant) {
        self.drops_in_window = self.drops_in_window.saturating_add(1);
        self.tick_aimd(now);
    }

    pub(crate) fn on_ack(&mut self, seq: u64, rtt_ms: Option<f64>, now: Instant) {
        if seq > self.acked_seq {
            self.acked_seq = seq.min(self.sent_seq);
        }
        if let Some(rtt) = rtt_ms {
            let sm = match self.smooth_rtt_ms {
                Some(prev) => prev * 0.75 + rtt * 0.25,
                None => rtt,
            };
            self.smooth_rtt_ms = Some(sm);
            let base = match self.baseline_rtt_ms {
                Some(b) => b.min(sm),
                None => sm,
            };
            self.baseline_rtt_ms = Some(base);
        }
        self.tick_aimd(now);
    }

    pub(crate) fn next_encode_request(&mut self) -> StreamEncodeRequest {
        let fk = self.force_key;
        self.force_key = false;
        StreamEncodeRequest {
            codec: self.codec,
            box_w: self.box_w,
            box_h: self.box_h,
            fps: self.fps,
            bitrate: self.cur_bps,
            force_key: fk,
        }
    }

    pub(crate) fn on_frame_sent(&mut self, now: Instant) -> u64 {
        self.sent_seq = self.sent_seq.saturating_add(1);
        self.pacing_anchor = now;
        self.sent_seq
    }

    pub(crate) fn tick_aimd(&mut self, now: Instant) {
        if now.duration_since(self.window_start) < Duration::from_secs(1) {
            return;
        }
        self.window_start = now;
        let rtt_congested = match (self.smooth_rtt_ms, self.baseline_rtt_ms) {
            (Some(sm), Some(base)) => sm > base + 120.0,
            _ => false,
        };
        if self.drops_in_window >= 3 || rtt_congested {
            self.cur_bps =
                ((self.cur_bps as u64 * 3) / 4).max(MIN_ADAPTIVE_BITRATE_BPS as u64) as u32;
            self.clean_secs = 0;
        } else if self.drops_in_window == 0 {
            self.clean_secs = self.clean_secs.saturating_add(1);
            if self.clean_secs >= 3 && self.cur_bps < self.ceiling_bps {
                self.cur_bps =
                    (((self.cur_bps as u64) * 115) / 100).min(self.ceiling_bps as u64) as u32;
                self.clean_secs = 0;
            }
        }
        self.drops_in_window = 0;
    }
}

/// Local and low-latency streams retain the two-frame window. An opt-in
/// link with a steady RTT above one frame may need more credits:
/// use the minimum observed RTT so queueing can't inflate the window.
fn adaptive_credit_window(ceiling: u64, fps: u32, baseline_ms: Option<f64>) -> u64 {
    if ceiling == DEFAULT_STREAM_CREDITS {
        return ceiling;
    }
    let link_frames = (baseline_ms.unwrap_or(0.0) * fps as f64 / 1000.0).ceil() as u64;
    link_frames
        .saturating_add(1)
        .max(DEFAULT_STREAM_CREDITS)
        .min(ceiling)
}

fn stream_credit_ceiling() -> u64 {
    std::env::var("NAI_STREAM_CREDITS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| (DEFAULT_STREAM_CREDITS..=4).contains(v))
        .unwrap_or(DEFAULT_STREAM_CREDITS)
}

/// Keep the target cadence relative to the start of encoding. Compensate for
/// small timer delays, but don't send catch-up bursts after long stalls.
fn pace_anchor(previous: Instant, start: Instant, interval: Duration) -> Instant {
    let due = previous + interval;
    if start >= due && start.duration_since(due) < interval / 2 {
        due
    } else {
        start
    }
}

/// `GET /v1/vms/{id}/display/stream` — RFC 6455 WebSocket handler.
pub(crate) async fn vm_display_stream_ws(
    State(state): State<Arc<ManagerState>>,
    AxumPath(id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> ApiResult<axum::response::Response> {
    let ctrl_sock = state.vm_control_sock(&id)?;
    Ok(ws
        .on_upgrade(move |socket| async move {
            if let Err(e) =
                run_display_stream_session(&state.shutdown, &id, ctrl_sock, socket).await
            {
                tracing::debug!(vm_id = %id, error = %e, "display stream session ended");
            }
        })
        .into_response())
}

async fn run_display_stream_session(
    shutdown: &tokio::sync::Notify,
    vm_id: &str,
    ctrl_sock: PathBuf,
    socket: WebSocket,
) -> Result<()> {
    let (mut ws_tx, mut ws_rx) = socket.split();

    // Lazy encoder init: only instantiated on the first uncompressed frame (`Iosurface`/`Shm`/`DmaBuf`),
    // so `FrameHandle::Encoded` pass-through sources work on any host OS with zero encoder dependency.
    let encoder_slot: Arc<tokio::sync::Mutex<Option<Box<dyn FrameEncoder>>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let (frame_tx, mut frame_rx) = watch::channel::<Option<FrameHandle>>(None);
    let (cursor_tx, mut cursor_rx) = mpsc::channel::<CursorFrame>(4);
    let (input_tx, input_rx) = mpsc::channel::<DisplayInputEvent>(64);

    // Subscribe only after Config. Replacing the handle cancels the previous subscription.
    let mut source = None;
    // Spawn ONE persistent, strictly-FIFO input writer over `control.sock` (eliminates per-event
    // UDS connect storms and guarantees KeyDown/MouseBtn ordering while coalescing MouseMove).
    // Dropping a cancelled session must also stop all its tasks.
    let _input = AbortOnDropHandle::new(tokio::spawn(run_control_sock_input_writer(
        ctrl_sock.clone(),
        input_rx,
    )));

    let mut flow = StreamFlowController::new(node_max_stream_bps());
    flow.credit_ceiling = stream_credit_ceiling();
    let mut sent_times: std::collections::HashMap<u64, Instant> = std::collections::HashMap::new();
    let mut pending_frame: Option<FrameHandle> = None;

    loop {
        // Pure event-driven pacing: NO timer is armed when idle, unconfigured, or waiting for ACK
        // (0 CPU wakeups at idle, and zero phantom drops while waiting on healthy WAN RTT!).
        let send_deadline = if pending_frame.is_some() && flow.can_send() {
            Some(tokio::time::Instant::from_std(flow.next_allowed_send_at()))
        } else {
            None
        };

        tokio::select! {
            _ = shutdown.notified() => break,
            ws_msg = ws_rx.next() => {
                let Some(msg_res) = ws_msg else { break };
                match msg_res {
                    Ok(Message::Text(txt)) => {
                        match serde_json::from_str::<DisplayStreamClientMsg>(&txt) {
                            Ok(DisplayStreamClientMsg::Config { codec, box_dims, fps, bitrate, key }) => {
                                let previous_fps = flow.fps;
                                flow.apply_config(codec, box_dims, fps, bitrate, key);
                                if source.is_none() || previous_fps != flow.fps {
                                    let frames = run_control_sock_frame_source(
                                        ctrl_sock.clone(), frame_tx.clone(), cursor_tx.clone(), flow.fps,
                                    );
                                    source = Some(AbortOnDropHandle::new(tokio::spawn(frames)));
                                }
                                // Trigger immediate encode of latest frame if already available.
                                if let Some(cur) = frame_rx.borrow().clone() {
                                    pending_frame = Some(cur);
                                }
                            }
                            Ok(DisplayStreamClientMsg::Ack { seq, .. }) => {
                                let now = Instant::now();
                                let rtt_ms = sent_times.remove(&seq).map(|t| now.duration_since(t).as_secs_f64() * 1000.0);
                                flow.on_ack(seq, rtt_ms, now);
                            }
                            Ok(DisplayStreamClientMsg::Input(ev)) => {
                                if input_tx.try_send(ev).is_err() {
                                    tracing::debug!(vm_id = %vm_id, "display input queue full; dropping event");
                                }
                            }
                            Err(e) => {
                                let err_txt = serde_json::to_string(&DisplayStreamServerMsg::Error {
                                    code: "bad_request".to_string(),
                                    message: format!("invalid display stream JSON: {e}"),
                                })?;
                                if ws_tx.send(Message::Text(err_txt.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(Message::Ping(p)) => {
                        if ws_tx.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                }
            }
            changed = frame_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                if let Some(frame) = frame_rx.borrow().clone() {
                    // Only count a real credit drop when a newer frame genuinely overwrites an
                    // unsent frame while the credit window is full.
                    if pending_frame.is_some() && !flow.can_send() {
                        flow.record_credit_drop(Instant::now());
                    }
                    pending_frame = Some(frame);
                }
            }
            Some(cur) = cursor_rx.recv() => {
                let hdr = DisplayStreamServerMsg::Cursor {
                    visible: cur.visible,
                    has_glyph: cur.has_glyph,
                    non_premultiplied: cur.non_premultiplied,
                    w: cur.w,
                    h: cur.h,
                    hot_x: cur.hot_x,
                    hot_y: cur.hot_y,
                    hash: cur.hash,
                };
                if let Ok(packed) = pack_display_binary_frame(&hdr, &cur.rgba) {
                    if ws_tx.send(Message::Binary(packed.into())).await.is_err() {
                        break;
                    }
                }
            }
            _ = async {
                let deadline = send_deadline.unwrap();
                if deadline > tokio::time::Instant::now() {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if send_deadline.is_some() => {
                let now = Instant::now();
                flow.tick_aimd(now);
                let Some(frame) = pending_frame.take() else {
                    continue;
                };

                // Direct zero-transcode pass-through for heterogeneous pre-encoded sources
                // (e.g. HarmonyOS / external hardware encoders).
                let encoded_out = match frame {
                    FrameHandle::Encoded {
                        codec,
                        is_key,
                        width,
                        height,
                        src_width,
                        src_height,
                        scale,
                        pts_us,
                        record,
                        data,
                        ..
                    } => Ok(EncodeOutput::Frame {
                        session: 1,
                        codec,
                        is_key,
                        w: width,
                        h: height,
                        src_w: src_width,
                        src_h: src_height,
                        scale,
                        pts_us,
                        record,
                        payload: data,
                    }),
                    raw_frame => {
                        let enc_req = flow.next_encode_request();
                        let enc_arc = Arc::clone(&encoder_slot);
                        tokio::task::spawn_blocking(move || -> Result<EncodeOutput> {
                            let mut guard = enc_arc.blocking_lock();
                            if guard.is_none() {
                                *guard = Some(create_platform_encoder()?);
                            }
                            let enc = guard.as_mut().expect("encoder initialized");
                            enc.encode(&raw_frame, enc_req)
                        })
                        .await
                        .unwrap_or_else(|e| Err(anyhow::anyhow!("encode join error: {e}")))
                    }
                };

                match encoded_out {
                    Ok(EncodeOutput::Frame {
                        session,
                        codec,
                        is_key,
                        w,
                        h,
                        src_w,
                        src_h,
                        scale,
                        pts_us,
                        record,
                        payload,
                    }) => {
                        let sent_now = Instant::now();
                        let anchor = pace_anchor(flow.pacing_anchor, now, flow.min_frame_interval());
                        let seq = flow.on_frame_sent(anchor);
                        sent_times.insert(seq, sent_now);
                        if sent_times.len() > 64 {
                            let cutoff = seq.saturating_sub(32);
                            sent_times.retain(|&k, _| k >= cutoff);
                        }
                        let hdr = DisplayStreamServerMsg::Frame {
                            seq,
                            session,
                            codec,
                            key: is_key,
                            w,
                            h,
                            src_w,
                            src_h,
                            scale,
                            pts_us,
                            record: record.map(|r| B64.encode(r)),
                        };
                        if let Ok(packed) = pack_display_binary_frame(&hdr, &payload) {
                            if ws_tx.send(Message::Binary(packed.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Ok(EncodeOutput::Skip) => {}
                    Err(e) => {
                        let err_txt = serde_json::to_string(&DisplayStreamServerMsg::Error {
                            code: "encoder_failed".to_string(),
                            message: e.to_string(),
                        })?;
                        if ws_tx.send(Message::Text(err_txt.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    drop(input_tx);
    Ok(())
}

/// Layer-1 `control.sock` FrameSource: uses push-driven `display_subscribe` on `nai-vmm` and
/// automatically falls back to `display_info` polling on runtimes that do not yet implement
/// `display_subscribe`.
async fn run_control_sock_frame_source(
    ctrl_sock: PathBuf,
    frame_tx: watch::Sender<Option<FrameHandle>>,
    cursor_tx: mpsc::Sender<CursorFrame>,
    max_fps: u32,
) {
    let sub_req = format!(
        "{}\n",
        json!({"id":1,"method":"display_subscribe","params":{"max_fps":max_fps}})
    );
    loop {
        let Ok(mut stream) = UnixStream::connect(&ctrl_sock).await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        if stream.write_all(sub_req.as_bytes()).await.is_err() {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        }
        let (rd, mut wr) = stream.into_split();
        let mut lines = BufReader::new(rd).lines();
        let mut fallback_poll = false;

        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
                if code == -32601 {
                    fallback_poll = true;
                    break;
                }
                continue;
            }
            if let Some(cv) = v.get("cursor") {
                if let Some(cur) = parse_cursor_frame(cv) {
                    let _ = cursor_tx.try_send(cur);
                }
                continue;
            }
            let frame_val = v.get("frame").or_else(|| v.get("result"));
            if let Some(fv) = frame_val {
                if let Some(handle) = parse_display_frame_handle(fv) {
                    let _ = frame_tx.send(Some(handle));
                }
            }
        }

        if fallback_poll {
            let mut poll_id: u64 = 2;
            loop {
                let req =
                    format!("{{\"id\":{poll_id},\"method\":\"display_info\",\"params\":{{}}}}\n");
                poll_id = poll_id.wrapping_add(1);
                if wr.write_all(req.as_bytes()).await.is_err() {
                    break;
                }
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&line) {
                            if let Some(res) = v.get("result") {
                                if let Some(handle) = parse_display_frame_handle(res) {
                                    let _ = frame_tx.send(Some(handle));
                                }
                            }
                        }
                    }
                    _ => break,
                }
                tokio::time::sleep(Duration::from_secs_f64(1.0 / f64::from(max_fps))).await;
            }
        }

        if frame_tx.is_closed() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn parse_display_frame_handle(val: &Value) -> Option<FrameHandle> {
    #[cfg(target_os = "macos")]
    {
        let width = val.get("width").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let height = val.get("height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let seq = val
            .get("frame_seq")
            .or_else(|| val.get("frameSeq"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let scale = val
            .get("scale_factor")
            .or_else(|| val.get("scale"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .clamp(1, 3) as u32;

        // Shape A: `nai-vmm` DisplayFrameInfo (`surface_ids` ring + `active_slot`).
        if let Some(ids) = val.get("surface_ids").and_then(|v| v.as_array()) {
            let slot = val.get("active_slot").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let sid = ids
                .get(slot % ids.len().max(1))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            if sid != 0 && width > 0 && height > 0 {
                return Some(FrameHandle::Iosurface {
                    id: sid,
                    width,
                    height,
                    scale,
                    seq,
                });
            }
        }

        // Shape B: direct `iosurface_id` in `display_info`.
        if let Some(sid) = val.get("iosurface_id").and_then(|v| v.as_u64()) {
            if sid != 0 && width > 0 && height > 0 {
                return Some(FrameHandle::Iosurface {
                    id: sid as u32,
                    width,
                    height,
                    scale,
                    seq,
                });
            }
        }
    }
    let _ = val;
    None
}

fn parse_cursor_frame(val: &Value) -> Option<CursorFrame> {
    let visible = val
        .get("visible")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_glyph = val
        .get("has_glyph")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let non_premultiplied = val
        .get("non_premultiplied")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let w = val.get("width").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let h = val.get("height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let hot_x = val.get("hot_x").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let hot_y = val.get("hot_y").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let hash = val.get("glyph_hash").and_then(|v| v.as_u64()).unwrap_or(0);
    let rgba = val
        .get("rgba_b64")
        .or_else(|| val.get("rgba_base64"))
        .and_then(|v| v.as_str())
        .and_then(|s| B64.decode(s).ok())
        .unwrap_or_default();
    Some(CursorFrame {
        visible,
        has_glyph,
        non_premultiplied,
        w,
        h,
        hot_x,
        hot_y,
        hash,
        rgba,
    })
}

fn norm_to_u32_15bit(v: f64) -> u32 {
    (v.clamp(0.0, 1.0) * 32767.0).round() as u32
}

fn input_event_to_rpc(id: u64, ev: DisplayInputEvent) -> Value {
    let (method, params) = match ev {
        DisplayInputEvent::MouseMove { x, y } => (
            "input_mouse_move",
            json!({
                "x_norm": norm_to_u32_15bit(x),
                "y_norm": norm_to_u32_15bit(y),
            }),
        ),
        DisplayInputEvent::MouseBtn { button, down, x, y } => (
            "input_mouse_button",
            json!({
                "button": button,
                "pressed": down,
                "x_norm": norm_to_u32_15bit(x),
                "y_norm": norm_to_u32_15bit(y),
            }),
        ),
        DisplayInputEvent::Scroll { dx, dy } => {
            // Preserve smooth sub-line trackpad scrolls via `input_scroll_precise` instead of
            // rounding fractional deltas (e.g. `0.2`) to `0`.
            if dx.fract() != 0.0 || dy.fract() != 0.0 {
                (
                    "input_scroll_precise",
                    json!({
                        "dx_lines": dx,
                        "dy_lines": dy,
                        "dx_pixels": dx * 10.0,
                        "dy_pixels": dy * 10.0,
                        "phase": 2u8,
                        "momentum": 0u8,
                    }),
                )
            } else {
                (
                    "input_mouse_scroll",
                    json!({
                        "dx": dx.round() as i32,
                        "dy": dy.round() as i32,
                    }),
                )
            }
        }
        DisplayInputEvent::Key { vk, down, .. } => (
            "input_key",
            json!({
                "macos_vk": vk,
                "pressed": down,
            }),
        ),
        DisplayInputEvent::Touch { x, y, down } => (
            "input_touch",
            json!({
                "x": x.clamp(0.0, 1.0),
                "y": y.clamp(0.0, 1.0),
                "down": down,
            }),
        ),
        DisplayInputEvent::Button { name, down } => (
            "input_button",
            json!({
                "name": name,
                "down": down,
            }),
        ),
        DisplayInputEvent::Resize { w, h } => (
            "display_resize",
            json!({
                "width": w,
                "height": h,
            }),
        ),
    };
    json!({ "id": id, "method": method, "params": params })
}

/// Persistent, strictly-FIFO input forwarder over ONE `UnixStream` to `control.sock`.
/// Coalesces consecutive queued `MouseMove` events while strictly preserving order of all
/// `Key`, `MouseBtn`, `Scroll`, `Touch`, `Button`, and `Resize` events.
async fn run_control_sock_input_writer(
    ctrl_sock: PathBuf,
    mut rx: mpsc::Receiver<DisplayInputEvent>,
) {
    let mut writer: Option<(tokio::net::unix::OwnedWriteHalf, AbortOnDropHandle<()>)> = None;
    let mut next_id: u64 = 1;

    while let Some(mut ev) = rx.recv().await {
        // Coalesce back-to-back queued MouseMove events without reordering subsequent events.
        let mut follow_up: Option<DisplayInputEvent> = None;
        if matches!(ev, DisplayInputEvent::MouseMove { .. }) {
            while let Ok(next) = rx.try_recv() {
                if matches!(next, DisplayInputEvent::MouseMove { .. }) {
                    ev = next;
                } else {
                    follow_up = Some(next);
                    break;
                }
            }
        }

        for item in std::iter::once(ev).chain(follow_up) {
            if writer.is_none() {
                if let Ok(stream) = UnixStream::connect(&ctrl_sock).await {
                    let (rd, wr) = stream.into_split();
                    // Drain RPC replies asynchronously so the kernel socket buffer never blocks.
                    let drain = tokio::spawn(async move {
                        let mut lines = BufReader::new(rd).lines();
                        while let Ok(Some(_)) = lines.next_line().await {}
                    });
                    writer = Some((wr, AbortOnDropHandle::new(drain)));
                } else {
                    continue;
                }
            }
            let rpc = input_event_to_rpc(next_id, item);
            next_id = next_id.wrapping_add(1);
            let line = format!("{rpc}\n");
            if let Some((ref mut wr, _)) = writer {
                if wr.write_all(line.as_bytes()).await.is_err() {
                    if let Some((_, drain)) = writer.take() {
                        drain.abort();
                    }
                }
            }
        }
    }

    if let Some((_, drain)) = writer.take() {
        drain.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_fallback_is_opt_in_and_bounded() {
        for value in [None, Some("0"), Some("-2"), Some("5"), Some("invalid")] {
            assert_eq!(h264_fallback_slots(value), 0);
        }
        assert_eq!(h264_fallback_slots(Some("1")), 1);
        assert_eq!(h264_fallback_slots(Some("4")), 4);
    }

    #[test]
    fn standby_encoder_is_opt_in_and_non_fatal_on_failure() {
        assert_eq!(start_standby(false, || -> Result<u8> { panic!("disabled") }), None);
        assert_eq!(start_standby(true, || Ok::<u8, anyhow::Error>(7)), Some(7));
        assert_eq!(
            start_standby::<u8>(true, || anyhow::bail!("vt unavailable")),
            None
        );
    }

    #[test]
    fn pace_only_compensates_small_delays() {
        let start = Instant::now();
        let period = Duration::from_millis(16);
        let next = start + period;
        assert_eq!(pace_anchor(start, next + period / 4, period), next);
        assert_eq!(pace_anchor(start, next + period, period), next + period);
        assert_eq!(pace_anchor(start, start, period), start);
    }

    #[test]
    fn credit_window_adapts_to_rtt_within_the_configured_limit() {
        assert_eq!(adaptive_credit_window(4, 60, None), 2);
        assert_eq!(adaptive_credit_window(4, 60, Some(3.5)), 2);
        assert_eq!(adaptive_credit_window(4, 60, Some(22.0)), 3);
        assert_eq!(adaptive_credit_window(4, 60, Some(42.0)), 4);
        assert_eq!(adaptive_credit_window(4, 30, Some(42.0)), 3);
        assert_eq!(adaptive_credit_window(2, 60, Some(250.0)), 2);
        assert_eq!(adaptive_credit_window(4, 60, Some(250.0)), 4);
    }

    #[tokio::test]
    async fn subscription_follows_config_and_forwards_initial_cursor() {
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.sock");
        let server = tokio::net::UnixListener::bind(&path).unwrap();
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(move |ws: WebSocketUpgrade| async move {
                ws.on_upgrade(move |socket| async move {
                    run_display_stream_session(&tokio::sync::Notify::new(), "test", path, socket)
                        .await
                        .unwrap();
                })
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        let _http = AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let config = |fps: u32| WsMsg::Text(json!({"t":"config","fps":fps}).to_string().into());
        let idle = Duration::from_millis(50);
        assert!(tokio::time::timeout(idle, server.accept()).await.is_err());
        tokio::time::timeout(Duration::from_secs(3), async {
            // The first Config must start the source even when clamped to the default 60 fps.
            ws.send(config(120)).await.unwrap();
            for (fps, next) in [(60, Some(15)), (15, Some(30)), (30, None)] {
                let (stream, _) = server.accept().await.unwrap();
                let (rd, mut wr) = stream.into_split();
                let mut lines = BufReader::new(rd).lines();
                let req: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(req["method"], "display_subscribe");
                assert_eq!(req["params"]["max_fps"], fps);
                wr.write_all(b"{\"cursor\":{\"visible\":true,\"glyph_hash\":42}}\n")
                    .await
                    .unwrap();
                let WsMsg::Binary(packet) = ws.next().await.unwrap().unwrap() else {
                    panic!("expected cursor")
                };
                let (header, _) =
                    nai_protocol::unpack_display_binary_frame::<DisplayStreamServerMsg>(&packet)
                        .unwrap();
                assert!(matches!(
                    header,
                    DisplayStreamServerMsg::Cursor {
                        visible: true,
                        hash: 42,
                        ..
                    }
                ));
                ws.send(config(fps)).await.unwrap();
                assert!(tokio::time::timeout(idle, server.accept()).await.is_err());
                match next {
                    Some(next_fps) => ws.send(config(next_fps)).await.unwrap(),
                    None => ws.close(None).await.unwrap(),
                }
                // Changing FPS and ending the session both release the old viewer.
                assert!(lines.next_line().await.unwrap().is_none());
            }
        })
        .await
        .expect("display subscription stalled");
    }

    #[test]
    fn flow_controller_enforces_credit_window_server_cap_and_aimd() {
        let mut fc = StreamFlowController::new(15_000_000);
        // Client asks for 50 Mbps -> clamped to node hard cap (15 Mbps)!
        fc.apply_config(StreamVideoCodec::Hevc, [1920, 1200], 60, 50_000_000, false);
        assert_eq!(fc.ceiling_bps, 15_000_000);
        assert_eq!(fc.cur_bps, 15_000_000);

        // Credit window allows max_in_flight = 2 frames, then blocks until ACK!
        let t0 = Instant::now();
        assert!(fc.can_send());
        let s1 = fc.on_frame_sent(t0);
        assert!(fc.can_send());
        let s2 = fc.on_frame_sent(t0);
        assert!(!fc.can_send(), "3rd unacked frame must be gated");

        // Trigger >= 3 drops across 1s window -> bitrate drops by 25%!
        fc.record_credit_drop(t0);
        fc.record_credit_drop(t0);
        fc.record_credit_drop(t0 + Duration::from_millis(1100));
        assert_eq!(fc.cur_bps, 11_250_000);

        // Ack frees credit window!
        fc.on_ack(s1, Some(15.0), t0 + Duration::from_millis(1200));
        assert!(fc.can_send());
        fc.on_ack(s2, Some(15.0), t0 + Duration::from_millis(1300));

        // 3 consecutive clean 1s windows -> bitrate ramps back up by +15%!
        fc.tick_aimd(t0 + Duration::from_millis(2200));
        fc.tick_aimd(t0 + Duration::from_millis(3300));
        fc.tick_aimd(t0 + Duration::from_millis(4400));
        // Healthy WAN link (60ms RTT, zero frame overwrites) must NEVER drop bitrate!
        let mut wan = StreamFlowController::new(15_000_000);
        wan.apply_config(StreamVideoCodec::Hevc, [1920, 1200], 60, 10_000_000, false);
        let s_a = wan.on_frame_sent(t0);
        let s_b = wan.on_frame_sent(t0 + Duration::from_millis(16));
        assert!(!wan.can_send());
        wan.on_ack(s_a, Some(60.0), t0 + Duration::from_millis(60));
        wan.on_ack(s_b, Some(62.0), t0 + Duration::from_millis(78));
        wan.tick_aimd(t0 + Duration::from_millis(1100));
        assert_eq!(
            wan.cur_bps, 10_000_000,
            "healthy 60ms WAN RTT with no overwritten frames must keep full bitrate"
        );
    }

    #[test]
    fn parse_display_frame_handle_accepts_ring_and_direct_surfaces() {
        #[cfg(target_os = "macos")]
        {
            let vmm_val = json!({
                "width": 1280,
                "height": 800,
                "scale_factor": 2,
                "frame_seq": 42,
                "active_slot": 1,
                "surface_ids": [10, 20, 30]
            });
            match parse_display_frame_handle(&vmm_val) {
                Some(FrameHandle::Iosurface {
                    id,
                    width,
                    height,
                    scale,
                    seq,
                }) => {
                    assert_eq!((id, width, height, scale, seq), (20, 1280, 800, 2, 42));
                }
                other => panic!("unexpected vmm handle: {other:?}"),
            }

            let ios_val = json!({
                "iosurface_id": 77,
                "width": 1179,
                "height": 2556,
                "scale": 3,
                "frame_seq": 99
            });
            match parse_display_frame_handle(&ios_val) {
                Some(FrameHandle::Iosurface {
                    id,
                    width,
                    height,
                    scale,
                    seq,
                }) => {
                    assert_eq!((id, width, height, scale, seq), (77, 1179, 2556, 3, 99));
                }
                other => panic!("unexpected ios handle: {other:?}"),
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn ws_display_stream_end_to_end_encode_decode_ack_and_inline_input() {
        use nai_protocol::unpack_display_binary_frame;
        use tokio::net::{TcpListener, UnixListener};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        // 1. Allocate a real global BGRA IOSurface via VideoToolbox test helper.
        unsafe extern "C" {
            fn nai_vt_test_create_bgra_surface(
                width: u32,
                height: u32,
                out_ref: *mut *mut std::ffi::c_void,
            ) -> u32;
            fn nai_vt_test_release_surface(r: *mut std::ffi::c_void);
        }
        let mut surf_ref: *mut std::ffi::c_void = std::ptr::null_mut();
        let sid = unsafe { nai_vt_test_create_bgra_surface(640, 400, &mut surf_ref) };
        assert_ne!(sid, 0);

        let tmp = tempfile::tempdir().unwrap();
        let ctrl_sock = tmp.path().join("vm-ws-1.ctrl.sock");
        let ulistener = UnixListener::bind(&ctrl_sock).unwrap();

        let seen_input = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let seen_in_bg = Arc::clone(&seen_input);
        let input_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let input_conns_bg = Arc::clone(&input_conns);
        let mock_vmm = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = ulistener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_in_bg);
                let conns = Arc::clone(&input_conns_bg);
                tokio::spawn(async move {
                    let (rd, mut wr) = stream.into_split();
                    let mut lines = BufReader::new(rd).lines();
                    let mut counted_input_conn = false;
                    while let Ok(Some(line)) = lines.next_line().await {
                        let Ok(v) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(1);
                        let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
                        if method == "display_subscribe" {
                            let frame_msg = json!({
                                "frame": {
                                    "width": 640,
                                    "height": 400,
                                    "epoch": 1,
                                    "frame_seq": 1,
                                    "pts_ns": 1000,
                                    "active_slot": 0,
                                    "surface_ids": [sid, sid, sid],
                                    "scale_factor": 1
                                }
                            });
                            let _ = wr.write_all(format!("{frame_msg}\n").as_bytes()).await;
                            // Keep subscription open.
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            break;
                        } else {
                            if !counted_input_conn {
                                conns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                counted_input_conn = true;
                            }
                            seen.lock().push(v);
                            let ok = json!({ "id": id, "result": { "ok": true } });
                            let _ = wr.write_all(format!("{ok}\n").as_bytes()).await;
                        }
                    }
                });
            }
        });

        // 2. Register VM in ManagerState and start real HTTP/WS TCP listener.
        let state = ManagerState::new(
            tmp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
        )
        .unwrap();
        let vm_cfg: nai_protocol::LaunchConfig = serde_json::from_value(json!({
            "vm_id": "vm-ws-1",
            "name": "vm-ws-1",
            "profile": "macos-gui",
            "machine": { "kind": "vmapple-v1", "firmware_path": "/dev/null" },
            "cpus": 4,
            "memory_mib": 4096,
            "disk_backend": "raw-apfs",
            "root_disk": "/dev/null",
            "control_sock": ctrl_sock,
            "dial_sock": tmp.path().join("vm-ws-1.dial.sock"),
        }))
        .unwrap();
        let _ = state
            .dispatch_rpc("create_vm", json!({ "config": vm_cfg }))
            .await
            .unwrap();
        {
            let mut vms = state.vms.lock();
            if let Some(p) = vms.get_mut("vm-ws-1") {
                p.record.state = nai_protocol::VmState::Running;
                p.record.control_sock = ctrl_sock.clone();
                p.config.runtime.control_sock = ctrl_sock.clone();
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(crate::http_api::serve_tcp_listener(
            listener,
            Arc::clone(&state),
        ));

        // 3. Connect WS client to `/v1/vms/vm-ws-1/display/stream`, send Config, decode real HEVC
        //    frame with VtScreenDecoder, send Ack + inline MouseMove, and verify control.sock!
        let ws_url = format!("ws://{api_addr}/v1/vms/vm-ws-1/display/stream");
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

        // Verify server waits for client's first Config (does NOT blindly encode with defaults).
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws.next())
                .await
                .is_err(),
            "server must wait for client's initial Config before encoding frames"
        );

        let cfg_msg = DisplayStreamClientMsg::Config {
            codec: StreamVideoCodec::Hevc,
            box_dims: [640, 400],
            fps: 30,
            bitrate: 4_000_000,
            key: true,
        };
        ws.send(WsMsg::Text(serde_json::to_string(&cfg_msg).unwrap().into()))
            .await
            .unwrap();

        let frame_ws = tokio::time::timeout(Duration::from_secs(15), ws.next())
            .await
            .expect("timed out waiting for encoded WS frame")
            .unwrap()
            .unwrap();
        let WsMsg::Binary(bin) = frame_ws else {
            panic!("expected Binary WS video frame, got {frame_ws:?}");
        };
        let (hdr, payload): (DisplayStreamServerMsg, &[u8]) =
            unpack_display_binary_frame(&bin).unwrap();
        let (seq, pts_us, w, h, record) = match hdr {
            DisplayStreamServerMsg::Frame {
                seq,
                key,
                w,
                h,
                pts_us,
                record,
                ..
            } => {
                assert!(key, "first streamed frame must be a keyframe");
                (seq, pts_us, w, h, record)
            }
            other => panic!("expected Frame header, got {other:?}"),
        };
        let rec_bytes = B64
            .decode(record.expect("keyframe must carry hvcC record"))
            .unwrap();
        let mut dec = nai_gpu::streamer::VtScreenDecoder::new().unwrap();
        let decoded = dec
            .decode(
                StreamVideoCodec::Hevc,
                w,
                h,
                1,
                Some(&rec_bytes),
                payload,
                pts_us,
            )
            .unwrap();
        assert_eq!((decoded.width, decoded.height), (640, 400));
        assert_ne!(decoded.surface_ids[decoded.active_slot as usize], 0);

        // Send Ack + 5 strictly-ordered input events (including fractional trackpad scroll) over
        // the same WebSocket and verify strict FIFO arrival over ONE persistent UDS connection!
        let ack = DisplayStreamClientMsg::Ack { seq, pts_us };
        ws.send(WsMsg::Text(serde_json::to_string(&ack).unwrap().into()))
            .await
            .unwrap();
        let ordered_inputs = vec![
            DisplayInputEvent::MouseMove { x: 0.5, y: 0.5 },
            DisplayInputEvent::Key {
                vk: 56,
                down: true,
                mods: 0,
            },
            DisplayInputEvent::Key {
                vk: 0,
                down: true,
                mods: 0,
            },
            DisplayInputEvent::Key {
                vk: 0,
                down: false,
                mods: 0,
            },
            DisplayInputEvent::Scroll { dx: 0.0, dy: -0.25 },
        ];
        for ev in ordered_inputs {
            let msg = DisplayStreamClientMsg::Input(ev);
            ws.send(WsMsg::Text(serde_json::to_string(&msg).unwrap().into()))
                .await
                .unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if seen_input.lock().len() >= 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let inputs = seen_input.lock().clone();
        assert_eq!(
            inputs.len(),
            5,
            "expected all 5 ordered input RPCs on control.sock"
        );
        assert_eq!(
            input_conns.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "all input events must share ONE persistent UnixStream connection"
        );
        assert_eq!(inputs[0]["method"], "input_mouse_move");
        assert_eq!(inputs[0]["params"]["x_norm"], 16384);
        assert_eq!(inputs[1]["method"], "input_key");
        assert_eq!(inputs[1]["params"]["macos_vk"], 56);
        assert_eq!(inputs[1]["params"]["pressed"], true);
        assert_eq!(inputs[2]["params"]["macos_vk"], 0);
        assert_eq!(inputs[2]["params"]["pressed"], true);
        assert_eq!(inputs[3]["params"]["macos_vk"], 0);
        assert_eq!(inputs[3]["params"]["pressed"], false);
        assert_eq!(inputs[4]["method"], "input_scroll_precise");
        assert_eq!(inputs[4]["params"]["dy_lines"], -0.25);

        let _ = ws.close(None).await;
        mock_vmm.abort();
        state.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
        unsafe { nai_vt_test_release_surface(surf_ref) };
    }
}
