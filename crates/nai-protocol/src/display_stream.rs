//! Cross-platform WebSocket display streaming protocol (`GET /v1/vms/{id}/display/stream`).
//!
//! Framing (UNIX / KISS — JSON for control & headers, raw binary only for bulk payload):
//! - **Binary WS frame**: `[u32_le json_len][UTF-8 JSON header][raw binary payload]`
//!   - Video frame payload: native AVCC (H.264) / HVCC (HEVC) length-prefixed NALUs.
//!   - Cursor payload: optional RGBA8888 glyph pixels (`w * h * 4` bytes).
//! - **Text WS frame**: pure UTF-8 JSON (`config`, `ack`, `input`, `error`).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Compressed video codec carried over `/v1/vms/{id}/display/stream`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamVideoCodec {
    H264,
    #[default]
    Hevc,
}

impl StreamVideoCodec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "h264" | "avc" | "avc1" => Ok(Self::H264),
            "hevc" | "h265" | "hvc1" => Ok(Self::Hevc),
            other => Err(format!(
                "unsupported video codec '{other}' (expected 'hevc' or 'h264')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
        }
    }

    pub fn tag(self) -> u32 {
        match self {
            Self::H264 => 0,
            Self::Hevc => 1,
        }
    }
}

/// Uncompressed pixel format for cross-platform `FrameHandle::Shm` producers (HarmonyOS / QEMU /
/// software renderers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamPixelFormat {
    Bgra8,
    Rgba8,
    Nv12,
}

/// Server-to-client message header (sent as Text WS frame for `Error`, or inside Binary WS frame
/// `[u32_le json_len][JSON][payload]` for `Frame` and `Cursor`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum DisplayStreamServerMsg {
    /// Compressed AVCC/HVCC video frame (payload = raw length-prefixed NALUs).
    Frame {
        seq: u64,
        session: u64,
        codec: StreamVideoCodec,
        key: bool,
        w: u32,
        h: u32,
        src_w: u32,
        src_h: u32,
        #[serde(default = "default_scale")]
        scale: u32,
        pts_us: u64,
        /// Base64-encoded `avcC` (H.264) or `hvcC` (HEVC) decoder configuration record;
        /// always present on keyframes (`key == true`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        record: Option<String>,
    },
    /// Optional hardware cursor update for desktop guests (payload = optional RGBA8888 glyph).
    Cursor {
        visible: bool,
        #[serde(default)]
        has_glyph: bool,
        #[serde(default)]
        non_premultiplied: bool,
        #[serde(default)]
        w: u32,
        #[serde(default)]
        h: u32,
        #[serde(default)]
        hot_x: u32,
        #[serde(default)]
        hot_y: u32,
        #[serde(default)]
        hash: u64,
    },
    /// Non-fatal or fatal stream status/error notification.
    Error { code: String, message: String },
}

fn default_scale() -> u32 {
    1
}

/// Client-to-server message (always sent as a Text WS JSON frame).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum DisplayStreamClientMsg {
    /// Initial handshake and live runtime parameter update (codec, bounding box, fps, bitrate).
    Config {
        #[serde(default)]
        codec: StreamVideoCodec,
        /// Target bounding box `[max_w, max_h]` in pixels (aspect ratio preserved, even-aligned).
        #[serde(rename = "box", default = "default_box")]
        box_dims: [u32; 2],
        #[serde(default = "default_fps")]
        fps: u32,
        /// Client-requested bitrate ceiling in bits/sec (server clamps to `node_max_stream_bps`).
        #[serde(default = "default_bitrate")]
        bitrate: u32,
        /// Request an immediate IDR keyframe (with `record`) on the next encoded frame.
        #[serde(default)]
        key: bool,
    },
    /// Flow-control acknowledgment for a received video frame (drives `max_in_flight` & RTT).
    Ack { seq: u64, pts_us: u64 },
    /// Inline HID/touch/button input event forwarded directly to the VM's `control.sock`.
    Input(DisplayInputEvent),
}

fn default_box() -> [u32; 2] {
    [1920, 1200]
}

fn default_fps() -> u32 {
    60
}

fn default_bitrate() -> u32 {
    10_000_000
}

/// Unified platform-agnostic input event covering desktop (macOS / Linux) and mobile (iOS /
/// HarmonyOS) guests. Coordinates `(x, y)` are normalized to `[0.0, 1.0]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DisplayInputEvent {
    MouseMove {
        x: f64,
        y: f64,
    },
    MouseBtn {
        button: u8,
        down: bool,
        x: f64,
        y: f64,
    },
    Scroll {
        dx: f64,
        dy: f64,
    },
    Key {
        vk: u16,
        down: bool,
        #[serde(default)]
        mods: u32,
    },
    Touch {
        x: f64,
        y: f64,
        down: bool,
    },
    Button {
        name: String,
        down: bool,
    },
    Resize {
        w: u32,
        h: u32,
    },
}

/// Pack `[u32_le json_len][UTF-8 JSON header][raw payload]` for a Binary WebSocket frame.
pub fn pack_display_binary_frame<T: Serialize>(
    header: &T,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let json_bytes =
        serde_json::to_vec(header).map_err(|e| format!("serialize display frame header: {e}"))?;
    let json_len = u32::try_from(json_bytes.len())
        .map_err(|_| "display stream header exceeds u32::MAX".to_string())?;
    let mut out = Vec::with_capacity(4 + json_bytes.len() + payload.len());
    out.extend_from_slice(&json_len.to_le_bytes());
    out.extend_from_slice(&json_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Unpack `[u32_le json_len][UTF-8 JSON header][raw payload]` from a Binary WebSocket frame.
pub fn unpack_display_binary_frame<T: DeserializeOwned>(raw: &[u8]) -> Result<(T, &[u8]), String> {
    if raw.len() < 4 {
        return Err(format!(
            "display binary frame too short ({} bytes)",
            raw.len()
        ));
    }
    let json_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if raw.len() < 4 + json_len {
        return Err(format!(
            "display binary frame truncated: header len {json_len}, total {}",
            raw.len()
        ));
    }
    let header: T = serde_json::from_slice(&raw[4..4 + json_len])
        .map_err(|e| format!("deserialize display frame header: {e}"))?;
    Ok((header, &raw[4 + json_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frame_pack_and_unpack_roundtrips_frame_and_cursor() {
        let hdr = DisplayStreamServerMsg::Frame {
            seq: 42,
            session: 3,
            codec: StreamVideoCodec::Hevc,
            key: true,
            w: 1920,
            h: 1200,
            src_w: 2560,
            src_h: 1600,
            scale: 2,
            pts_us: 123_456,
            record: Some("AAAA".to_string()),
        };
        let payload = b"\x00\x00\x00\x04test";
        let packed = pack_display_binary_frame(&hdr, payload).unwrap();
        let (decoded, rest): (DisplayStreamServerMsg, &[u8]) =
            unpack_display_binary_frame(&packed).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(rest, payload);

        let cur = DisplayStreamServerMsg::Cursor {
            visible: true,
            has_glyph: true,
            non_premultiplied: false,
            w: 16,
            h: 16,
            hot_x: 2,
            hot_y: 3,
            hash: 99,
        };
        let packed_cur = pack_display_binary_frame(&cur, &[0xff; 16]).unwrap();
        let (dec_cur, cur_bytes): (DisplayStreamServerMsg, &[u8]) =
            unpack_display_binary_frame(&packed_cur).unwrap();
        assert_eq!(dec_cur, cur);
        assert_eq!(cur_bytes.len(), 16);
    }

    #[test]
    fn client_messages_roundtrip_config_ack_and_unified_inputs() {
        let msgs = vec![
            DisplayStreamClientMsg::Config {
                codec: StreamVideoCodec::H264,
                box_dims: [1280, 800],
                fps: 30,
                bitrate: 6_000_000,
                key: true,
            },
            DisplayStreamClientMsg::Ack {
                seq: 7,
                pts_us: 99_000,
            },
            DisplayStreamClientMsg::Input(DisplayInputEvent::MouseBtn {
                button: 0,
                down: true,
                x: 0.25,
                y: 0.75,
            }),
            DisplayStreamClientMsg::Input(DisplayInputEvent::Key {
                vk: 36,
                down: true,
                mods: 0,
            }),
            DisplayStreamClientMsg::Input(DisplayInputEvent::Touch {
                x: 0.5,
                y: 0.5,
                down: true,
            }),
            DisplayStreamClientMsg::Input(DisplayInputEvent::Button {
                name: "home".into(),
                down: true,
            }),
        ];
        for m in msgs {
            let s = serde_json::to_string(&m).unwrap();
            let back: DisplayStreamClientMsg = serde_json::from_str(&s).unwrap();
            assert_eq!(back, m);
        }
    }
}
