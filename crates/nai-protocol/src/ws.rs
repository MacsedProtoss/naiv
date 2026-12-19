//! Minimal, RFC 6455 compliant WebSocket framing & handshake utilities shared between
//! `nai-manager` (`~/.nai/nai.sock` `WS /v1/vms/{id}/{exec,console}`) and `nai-cli`.

use base64::Engine;
use rand::RngCore;
#[cfg(feature = "ws-tokio")]
use std::io;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum accepted single WebSocket message size (64 MiB) to guard against OOM.
pub const MAX_WS_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Compute the RFC 6455 `Sec-WebSocket-Accept` header value for a client's `Sec-WebSocket-Key`.
pub fn compute_ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Generate a random 16-byte base64-encoded `Sec-WebSocket-Key` for client Upgrade requests.
pub fn generate_ws_key() -> String {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    base64::engine::general_purpose::STANDARD.encode(nonce)
}

/// High-level WebSocket message exchanged over a `WsConn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, String)>),
}

/// Encode a single final RFC 6455 frame.
/// Clients MUST set `masked = true`; servers MUST set `masked = false`.
pub fn encode_ws_frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let len = payload.len();
    let header_extra = if len < 126 {
        0
    } else if len <= u16::MAX as usize {
        2
    } else {
        8
    };
    let mask_extra = if masked { 4 } else { 0 };
    let mut out = Vec::with_capacity(2 + header_extra + mask_extra + len);

    // FIN = 1, RSV = 0
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if masked { 0x80 } else { 0x00 };
    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if masked {
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        out.extend_from_slice(&mask);
        let start = out.len();
        out.extend_from_slice(payload);
        for (i, b) in out[start..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

pub fn encode_ws_message(msg: &WsMessage, masked: bool) -> Vec<u8> {
    match msg {
        WsMessage::Text(s) => encode_ws_frame(0x1, s.as_bytes(), masked),
        WsMessage::Binary(b) => encode_ws_frame(0x2, b, masked),
        WsMessage::Ping(b) => encode_ws_frame(0x9, b, masked),
        WsMessage::Pong(b) => encode_ws_frame(0xA, b, masked),
        WsMessage::Close(info) => {
            let mut payload = Vec::new();
            if let Some((code, reason)) = info {
                payload.extend_from_slice(&code.to_be_bytes());
                payload.extend_from_slice(reason.as_bytes());
            }
            encode_ws_frame(0x8, &payload, masked)
        }
    }
}

/// Pure RFC 3174 SHA-1 implementation used solely for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(feature = "ws-tokio")]
fn parse_close_payload(payload: &[u8]) -> Option<(u16, String)> {
    if payload.len() >= 2 {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
        Some((code, reason))
    } else {
        None
    }
}

#[cfg(feature = "ws-tokio")]
pub use async_io::{WsConn, WsReader, WsWriter};

#[cfg(feature = "ws-tokio")]
pub mod async_io {
    use super::*;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Reader half of a split RFC 6455 WebSocket connection.
    pub struct WsReader<R> {
        inner: R,
        expect_masked: bool,
    }

    /// Writer half of a split RFC 6455 WebSocket connection.
    pub struct WsWriter<W> {
        inner: W,
        mask_outgoing: bool,
    }

    /// Full-duplex RFC 6455 WebSocket connection over any `AsyncRead + AsyncWrite` transport.
    pub struct WsConn<S> {
        reader: WsReader<tokio::io::ReadHalf<S>>,
        writer: WsWriter<tokio::io::WriteHalf<S>>,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> WsConn<S> {
        pub fn server(stream: S) -> Self {
            let (r, w) = tokio::io::split(stream);
            Self {
                reader: WsReader {
                    inner: r,
                    expect_masked: true,
                },
                writer: WsWriter {
                    inner: w,
                    mask_outgoing: false,
                },
            }
        }

        pub fn client(stream: S) -> Self {
            let (r, w) = tokio::io::split(stream);
            Self {
                reader: WsReader {
                    inner: r,
                    expect_masked: false,
                },
                writer: WsWriter {
                    inner: w,
                    mask_outgoing: true,
                },
            }
        }

        pub fn into_split(self) -> (WsReader<tokio::io::ReadHalf<S>>, WsWriter<tokio::io::WriteHalf<S>>) {
            (self.reader, self.writer)
        }

        pub async fn read_message(&mut self) -> io::Result<Option<WsMessage>> {
            self.reader.read_message().await
        }

        pub async fn write_message(&mut self, msg: &WsMessage) -> io::Result<()> {
            self.writer.write_message(msg).await
        }

        pub async fn write_text(&mut self, s: &str) -> io::Result<()> {
            self.writer.write_text(s).await
        }

        pub async fn write_binary(&mut self, data: &[u8]) -> io::Result<()> {
            self.writer.write_binary(data).await
        }

        pub async fn write_close(&mut self, code: u16, reason: &str) -> io::Result<()> {
            self.writer.write_close(code, reason).await
        }
    }

    impl<R: AsyncRead + Unpin> WsReader<R> {
        pub fn new(inner: R, expect_masked: bool) -> Self {
            Self {
                inner,
                expect_masked,
            }
        }

        /// Read the next complete WebSocket message (reassembling fragmented Text/Binary frames).
        /// Returns `Ok(None)` on clean EOF before a frame starts.
        pub async fn read_message(&mut self) -> io::Result<Option<WsMessage>> {
            let mut frag_opcode: Option<u8> = None;
            let mut frag_buf: Vec<u8> = Vec::new();

            loop {
                let mut hdr = [0u8; 2];
                match self.inner.read_exact(&mut hdr).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && frag_opcode.is_none() => {
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                }

                let fin = (hdr[0] & 0x80) != 0;
                let opcode = hdr[0] & 0x0f;
                let masked = (hdr[1] & 0x80) != 0;
                let len7 = (hdr[1] & 0x7f) as u64;

                if self.expect_masked && !masked {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "client WebSocket frame must be masked (RFC 6455)",
                    ));
                }

                let payload_len = match len7 {
                    0..=125 => len7,
                    126 => {
                        let mut b = [0u8; 2];
                        self.inner.read_exact(&mut b).await?;
                        u16::from_be_bytes(b) as u64
                    }
                    127 => {
                        let mut b = [0u8; 8];
                        self.inner.read_exact(&mut b).await?;
                        u64::from_be_bytes(b)
                    }
                    _ => unreachable!(),
                } as usize;

                if payload_len > MAX_WS_MESSAGE_BYTES
                    || frag_buf.len().saturating_add(payload_len) > MAX_WS_MESSAGE_BYTES
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WebSocket message exceeds maximum allowed size",
                    ));
                }

                let mask = if masked {
                    let mut m = [0u8; 4];
                    self.inner.read_exact(&mut m).await?;
                    Some(m)
                } else {
                    None
                };

                let mut payload = vec![0u8; payload_len];
                if payload_len > 0 {
                    self.inner.read_exact(&mut payload).await?;
                    if let Some(m) = mask {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= m[i & 3];
                        }
                    }
                }

                // Control frames (0x8..=0xF) may be interleaved inside fragmented data frames.
                match opcode {
                    0x8 => return Ok(Some(WsMessage::Close(parse_close_payload(&payload)))),
                    0x9 => return Ok(Some(WsMessage::Ping(payload))),
                    0xA => return Ok(Some(WsMessage::Pong(payload))),
                    0x1 | 0x2 => {
                        if frag_opcode.is_some() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected new data frame during fragmented WebSocket message",
                            ));
                        }
                        if fin {
                            return Self::finish_data_message(opcode, payload).map(Some);
                        }
                        frag_opcode = Some(opcode);
                        frag_buf = payload;
                    }
                    0x0 => {
                        let Some(op) = frag_opcode else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected WebSocket continuation frame",
                            ));
                        };
                        frag_buf.extend_from_slice(&payload);
                        if fin {
                            let buf = std::mem::take(&mut frag_buf);
                            return Self::finish_data_message(op, buf).map(Some);
                        }
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported WebSocket opcode 0x{other:x}"),
                        ));
                    }
                }
            }
        }

        fn finish_data_message(opcode: u8, payload: Vec<u8>) -> io::Result<WsMessage> {
            match opcode {
                0x1 => String::from_utf8(payload)
                    .map(WsMessage::Text)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
                0x2 => Ok(WsMessage::Binary(payload)),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected data opcode",
                )),
            }
        }
    }

    impl<W: AsyncWrite + Unpin> WsWriter<W> {
        pub fn new(inner: W, mask_outgoing: bool) -> Self {
            Self {
                inner,
                mask_outgoing,
            }
        }

        pub async fn write_message(&mut self, msg: &WsMessage) -> io::Result<()> {
            let frame = encode_ws_message(msg, self.mask_outgoing);
            self.inner.write_all(&frame).await?;
            self.inner.flush().await
        }

        pub async fn write_text(&mut self, s: &str) -> io::Result<()> {
            let frame = encode_ws_frame(0x1, s.as_bytes(), self.mask_outgoing);
            self.inner.write_all(&frame).await?;
            self.inner.flush().await
        }

        pub async fn write_binary(&mut self, data: &[u8]) -> io::Result<()> {
            let frame = encode_ws_frame(0x2, data, self.mask_outgoing);
            self.inner.write_all(&frame).await?;
            self.inner.flush().await
        }

        pub async fn write_pong(&mut self, data: &[u8]) -> io::Result<()> {
            let frame = encode_ws_frame(0xA, data, self.mask_outgoing);
            self.inner.write_all(&frame).await?;
            self.inner.flush().await
        }

        pub async fn write_close(&mut self, code: u16, reason: &str) -> io::Result<()> {
            self.write_message(&WsMessage::Close(Some((code, reason.to_string()))))
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_test_vector() {
        // RFC 6455 Section 1.3 example
        assert_eq!(
            compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn generate_ws_key_produces_24_char_base64() {
        let k1 = generate_ws_key();
        let k2 = generate_ws_key();
        assert_eq!(k1.len(), 24);
        assert_ne!(k1, k2);
    }

    #[cfg(feature = "ws-tokio")]
    #[tokio::test]
    async fn client_server_roundtrip_small_medium_large_and_close() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut client = async_io::WsConn::client(a);
        let mut server = async_io::WsConn::server(b);

        let large_bin = vec![0xABu8; 70_000];
        let med_bin = vec![0x55u8; 512];
        let large_clone = large_bin.clone();
        let med_clone = med_bin.clone();

        let srv_task = tokio::spawn(async move {
            assert_eq!(
                server.read_message().await.unwrap(),
                Some(WsMessage::Text("hello".into()))
            );
            assert_eq!(
                server.read_message().await.unwrap(),
                Some(WsMessage::Binary(med_clone))
            );
            assert_eq!(
                server.read_message().await.unwrap(),
                Some(WsMessage::Binary(large_clone))
            );
            server.write_binary(&[0x11, b'o', b'k']).await.unwrap();
            assert_eq!(
                server.read_message().await.unwrap(),
                Some(WsMessage::Close(Some((1000, "bye".into()))))
            );
        });

        client.write_text("hello").await.unwrap();
        client.write_binary(&med_bin).await.unwrap();
        client.write_binary(&large_bin).await.unwrap();
        assert_eq!(
            client.read_message().await.unwrap(),
            Some(WsMessage::Binary(vec![0x11, b'o', b'k']))
        );
        client.write_close(1000, "bye").await.unwrap();
        srv_task.await.unwrap();
    }
}
