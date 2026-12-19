//! Pure-Tokio server-side implementation of HashiCorp `yamux` v0 stream multiplexing.
//!
//! Wire-compatible with `github.com/hashicorp/yamux v0.1.2` used by `nai-gateway`'s outbound
//! reverse-tunnel `Hub` (`services/pkg/tunnel/tunnel.go`).
//!
//! Every accepted [`YamuxStream`] implements `tokio::io::AsyncRead + AsyncWrite + Unpin + Send`,
//! allowing `nai-manager`'s unified HTTP/1.1 + SSE + RFC 6455 WebSocket + `CONNECT` server
//! (`http_api::serve_http_connection`) to run directly over each multiplexed tunnel stream with
//! zero extra proxy hops.

use anyhow::{bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const YAMUX_VERSION: u8 = 0;
const HEADER_LEN: usize = 12;

// Message types
const TYPE_DATA: u8 = 0x0;
const TYPE_WINDOW_UPDATE: u8 = 0x1;
const TYPE_PING: u8 = 0x2;
const TYPE_GO_AWAY: u8 = 0x3;

// Flags
const FLAG_SYN: u16 = 0x1;
const FLAG_ACK: u16 = 0x2;
const FLAG_FIN: u16 = 0x4;
const FLAG_RST: u16 = 0x8;

// GoAway codes
const GO_AWAY_NORMAL: u32 = 0x0;
const GO_AWAY_PROTO_ERR: u32 = 0x1;

/// Default HashiCorp yamux initial per-stream receive/send window (256 KiB).
pub(crate) const INITIAL_STREAM_WINDOW: u32 = 256 * 1024;
/// Send a `WindowUpdate` once at least half of the initial window has been drained by readers.
const WINDOW_UPDATE_THRESHOLD: u32 = INITIAL_STREAM_WINDOW / 2;
/// Maximum payload bytes emitted per single yamux `Data` frame (32 KiB keeps streams fair).
const MAX_DATA_CHUNK: usize = 32 * 1024;
/// Hard safety cap on a single incoming `Data` frame length (4 MiB).
const MAX_INCOMING_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct YamuxHeader {
    version: u8,
    msg_type: u8,
    flags: u16,
    stream_id: u32,
    length: u32,
}

impl YamuxHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0] = self.version;
        buf[1] = self.msg_type;
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.stream_id.to_be_bytes());
        buf[8..12].copy_from_slice(&self.length.to_be_bytes());
        buf
    }

    fn decode(buf: &[u8; HEADER_LEN]) -> Self {
        Self {
            version: buf[0],
            msg_type: buf[1],
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            stream_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            length: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        }
    }
}

enum OutboundFrame {
    Control(YamuxHeader),
    Data { header: YamuxHeader, payload: Bytes },
}

struct StreamInner {
    recv_queue: VecDeque<Bytes>,
    unacked_consumed: u32,
    send_window: u32,
    peer_eof: bool,
    local_fin: bool,
    reset: bool,
    session_closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl StreamInner {
    fn new() -> Self {
        Self {
            recv_queue: VecDeque::new(),
            unacked_consumed: 0,
            send_window: INITIAL_STREAM_WINDOW,
            peer_eof: false,
            local_fin: false,
            reset: false,
            session_closed: false,
            read_waker: None,
            write_waker: None,
        }
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
}

type StreamMap = Arc<Mutex<HashMap<u32, Arc<Mutex<StreamInner>>>>>;

/// Server-side yamux session accepting client-initiated streams (e.g. from Go `yamux.Client`).
pub(crate) struct YamuxServer {
    accept_rx: mpsc::Receiver<YamuxStream>,
    outbound_tx: Option<mpsc::UnboundedSender<OutboundFrame>>,
    reader_task: Option<tokio::task::JoinHandle<Result<()>>>,
    writer_task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl YamuxServer {
    /// Wrap an already-upgraded bidirectional transport (`TcpStream`, `BufReader<TcpStream>`, etc.)
    /// as a yamux server session.
    pub(crate) fn new<T>(transport: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(transport);
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<OutboundFrame>();
        let (accept_tx, accept_rx) = mpsc::channel::<YamuxStream>(128);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));

        let writer_streams = Arc::clone(&streams);
        let writer_task = tokio::spawn(async move {
            let mut hdr_buf = BytesMut::with_capacity(HEADER_LEN);
            while let Some(frame) = outbound_rx.recv().await {
                match frame {
                    OutboundFrame::Control(hdr) => {
                        if let Err(e) = wr.write_all(&hdr.encode()).await {
                            mark_all_closed(&writer_streams);
                            return Err(e.into());
                        }
                    }
                    OutboundFrame::Data { header, payload } => {
                        hdr_buf.clear();
                        hdr_buf.put_slice(&header.encode());
                        if let Err(e) = wr.write_all(&hdr_buf).await {
                            mark_all_closed(&writer_streams);
                            return Err(e.into());
                        }
                        if !payload.is_empty() {
                            if let Err(e) = wr.write_all(&payload).await {
                                mark_all_closed(&writer_streams);
                                return Err(e.into());
                            }
                        }
                    }
                }
                // Flush promptly when channel is momentarily empty for low-latency HTTP/WS/SSE.
                if outbound_rx.is_empty() {
                    if let Err(e) = wr.flush().await {
                        mark_all_closed(&writer_streams);
                        return Err(e.into());
                    }
                }
            }
            let _ = wr.shutdown().await;
            Ok(())
        });

        let reader_streams = Arc::clone(&streams);
        let reader_tx = outbound_tx.clone();
        let reader_task = tokio::spawn(async move {
            let res = run_reader_loop(&mut rd, &reader_streams, &reader_tx, &accept_tx).await;
            mark_all_closed(&reader_streams);
            res
        });

        Self {
            accept_rx,
            outbound_tx: Some(outbound_tx),
            reader_task: Some(reader_task),
            writer_task: Some(writer_task),
        }
    }

    /// Accept the next client-initiated multiplexed stream, returning `None` when the session closes.
    pub(crate) async fn accept(&mut self) -> Option<YamuxStream> {
        self.accept_rx.recv().await
    }

    /// Gracefully send `GoAway(Normal)` and abort background loops.
    #[allow(dead_code)]
    pub(crate) async fn close(mut self) {
        if let Some(tx) = self.outbound_tx.take() {
            let _ = tx.send(OutboundFrame::Control(YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_GO_AWAY,
                flags: 0,
                stream_id: 0,
                length: GO_AWAY_NORMAL,
            }));
        }
        if let Some(rt) = self.reader_task.take() {
            rt.abort();
        }
        if let Some(wt) = self.writer_task.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), wt).await;
        }
    }
}

impl Drop for YamuxServer {
    fn drop(&mut self) {
        if let Some(tx) = self.outbound_tx.take() {
            let _ = tx.send(OutboundFrame::Control(YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_GO_AWAY,
                flags: 0,
                stream_id: 0,
                length: GO_AWAY_NORMAL,
            }));
        }
        if let Some(rt) = self.reader_task.take() {
            rt.abort();
        }
        if let Some(wt) = self.writer_task.take() {
            wt.abort();
        }
    }
}

fn mark_all_closed(streams: &StreamMap) {
    let mut map = streams.lock();
    for entry in map.values() {
        let mut inner = entry.lock();
        inner.session_closed = true;
        inner.wake_all();
    }
    map.clear();
}

async fn run_reader_loop<R: AsyncRead + Unpin>(
    rd: &mut R,
    streams: &StreamMap,
    outbound_tx: &mpsc::UnboundedSender<OutboundFrame>,
    accept_tx: &mpsc::Sender<YamuxStream>,
) -> Result<()> {
    let mut raw_hdr = [0u8; HEADER_LEN];
    loop {
        match rd.read_exact(&mut raw_hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let hdr = YamuxHeader::decode(&raw_hdr);
        if hdr.version != YAMUX_VERSION {
            let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_GO_AWAY,
                flags: 0,
                stream_id: 0,
                length: GO_AWAY_PROTO_ERR,
            }));
            bail!("unsupported yamux protocol version {}", hdr.version);
        }

        match hdr.msg_type {
            TYPE_PING => {
                if hdr.flags & FLAG_SYN != 0 {
                    let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                        version: YAMUX_VERSION,
                        msg_type: TYPE_PING,
                        flags: FLAG_ACK,
                        stream_id: 0,
                        length: hdr.length,
                    }));
                }
            }
            TYPE_GO_AWAY => {
                return Ok(());
            }
            TYPE_WINDOW_UPDATE => {
                let entry = get_or_accept_stream(hdr, streams, outbound_tx, accept_tx).await?;
                if let Some(entry) = entry {
                    let mut remove = false;
                    {
                        let mut st = entry.lock();
                        if hdr.length > 0 {
                            st.send_window = st.send_window.saturating_add(hdr.length);
                            if let Some(w) = st.write_waker.take() {
                                w.wake();
                            }
                        }
                        if hdr.flags & FLAG_FIN != 0 {
                            st.peer_eof = true;
                            if let Some(w) = st.read_waker.take() {
                                w.wake();
                            }
                        }
                        if hdr.flags & FLAG_RST != 0 {
                            st.reset = true;
                            st.wake_all();
                            remove = true;
                        } else if st.peer_eof && st.local_fin {
                            remove = true;
                        }
                    }
                    if remove {
                        streams.lock().remove(&hdr.stream_id);
                    }
                }
            }
            TYPE_DATA => {
                let payload_len = hdr.length as usize;
                if payload_len > MAX_INCOMING_FRAME {
                    let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                        version: YAMUX_VERSION,
                        msg_type: TYPE_GO_AWAY,
                        flags: 0,
                        stream_id: 0,
                        length: GO_AWAY_PROTO_ERR,
                    }));
                    bail!("yamux frame payload {} exceeds limit", payload_len);
                }
                let payload = if payload_len > 0 {
                    let mut buf = vec![0u8; payload_len];
                    rd.read_exact(&mut buf).await?;
                    Bytes::from(buf)
                } else {
                    Bytes::new()
                };

                let entry = get_or_accept_stream(hdr, streams, outbound_tx, accept_tx).await?;
                if let Some(entry) = entry {
                    let mut remove = false;
                    {
                        let mut st = entry.lock();
                        if !payload.is_empty() {
                            st.recv_queue.push_back(payload);
                        }
                        if hdr.flags & FLAG_FIN != 0 {
                            st.peer_eof = true;
                        }
                        if hdr.flags & FLAG_RST != 0 {
                            st.reset = true;
                            st.wake_all();
                            remove = true;
                        } else {
                            if let Some(w) = st.read_waker.take() {
                                w.wake();
                            }
                            if st.peer_eof && st.local_fin {
                                remove = true;
                            }
                        }
                    }
                    if remove {
                        streams.lock().remove(&hdr.stream_id);
                    }
                }
            }
            other => {
                let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_GO_AWAY,
                    flags: 0,
                    stream_id: 0,
                    length: GO_AWAY_PROTO_ERR,
                }));
                bail!("unknown yamux frame type {other}");
            }
        }
    }
}

async fn get_or_accept_stream(
    hdr: YamuxHeader,
    streams: &StreamMap,
    outbound_tx: &mpsc::UnboundedSender<OutboundFrame>,
    accept_tx: &mpsc::Sender<YamuxStream>,
) -> Result<Option<Arc<Mutex<StreamInner>>>> {
    if hdr.flags & FLAG_SYN != 0 {
        let inner = Arc::new(Mutex::new(StreamInner::new()));
        {
            let mut map = streams.lock();
            if map.contains_key(&hdr.stream_id) {
                // Duplicate SYN for active stream: reset politely.
                let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_WINDOW_UPDATE,
                    flags: FLAG_RST,
                    stream_id: hdr.stream_id,
                    length: 0,
                }));
                return Ok(None);
            }
            map.insert(hdr.stream_id, Arc::clone(&inner));
        }

        // Send ACK immediately so Go yamux's stream transitions from SynSent -> Established.
        let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
            version: YAMUX_VERSION,
            msg_type: TYPE_WINDOW_UPDATE,
            flags: FLAG_ACK,
            stream_id: hdr.stream_id,
            length: 0,
        }));

        let stream = YamuxStream {
            stream_id: hdr.stream_id,
            inner: Arc::clone(&inner),
            streams: Arc::clone(streams),
            outbound_tx: outbound_tx.clone(),
        };
        if accept_tx.send(stream).await.is_err() {
            streams.lock().remove(&hdr.stream_id);
            let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_WINDOW_UPDATE,
                flags: FLAG_RST,
                stream_id: hdr.stream_id,
                length: 0,
            }));
            return Ok(None);
        }
        return Ok(Some(inner));
    }

    let existing = streams.lock().get(&hdr.stream_id).cloned();
    if existing.is_none() && hdr.flags & (FLAG_FIN | FLAG_RST) == 0 && hdr.stream_id != 0 {
        // Unknown stream receiving unexpected data: notify peer with RST.
        let _ = outbound_tx.send(OutboundFrame::Control(YamuxHeader {
            version: YAMUX_VERSION,
            msg_type: TYPE_WINDOW_UPDATE,
            flags: FLAG_RST,
            stream_id: hdr.stream_id,
            length: 0,
        }));
    }
    Ok(existing)
}

/// One multiplexed bidirectional stream inside a [`YamuxServer`] session.
pub(crate) struct YamuxStream {
    stream_id: u32,
    inner: Arc<Mutex<StreamInner>>,
    streams: StreamMap,
    outbound_tx: mpsc::UnboundedSender<OutboundFrame>,
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut st = self.inner.lock();
        if let Some(front) = st.recv_queue.front_mut() {
            let take = front.len().min(buf.remaining());
            let chunk = front.split_to(take);
            buf.put_slice(&chunk);
            if front.is_empty() {
                st.recv_queue.pop_front();
            }
            st.unacked_consumed = st.unacked_consumed.saturating_add(take as u32);
            if st.unacked_consumed >= WINDOW_UPDATE_THRESHOLD
                && !st.peer_eof
                && !st.reset
                && !st.session_closed
            {
                let delta = st.unacked_consumed;
                st.unacked_consumed = 0;
                let _ = self.outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_WINDOW_UPDATE,
                    flags: 0,
                    stream_id: self.stream_id,
                    length: delta,
                }));
            }
            return Poll::Ready(Ok(()));
        }

        if st.peer_eof {
            return Poll::Ready(Ok(()));
        }
        if st.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "yamux stream reset by peer",
            )));
        }
        if st.session_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "yamux session closed",
            )));
        }

        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut st = self.inner.lock();
        if st.reset || st.session_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux stream closed",
            )));
        }
        if st.local_fin {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux stream already shut down for writing",
            )));
        }

        if st.send_window == 0 {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }

        let n = buf
            .len()
            .min(st.send_window as usize)
            .min(MAX_DATA_CHUNK);
        st.send_window -= n as u32;
        let payload = Bytes::copy_from_slice(&buf[..n]);
        let send_res = self.outbound_tx.send(OutboundFrame::Data {
            header: YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_DATA,
                flags: 0,
                stream_id: self.stream_id,
                length: n as u32,
            },
            payload,
        });
        if send_res.is_err() {
            st.session_closed = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux writer closed",
            )));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut remove = false;
        {
            let mut st = self.inner.lock();
            if !st.local_fin && !st.reset && !st.session_closed {
                st.local_fin = true;
                let _ = self.outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_WINDOW_UPDATE,
                    flags: FLAG_FIN,
                    stream_id: self.stream_id,
                    length: 0,
                }));
            }
            if st.peer_eof && st.local_fin {
                remove = true;
            }
        }
        if remove {
            self.streams.lock().remove(&self.stream_id);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for YamuxStream {
    fn drop(&mut self) {
        let (send_flag, remove) = {
            let mut st = self.inner.lock();
            if st.reset || st.session_closed {
                (None, true)
            } else if !st.local_fin {
                st.local_fin = true;
                let flag = if st.peer_eof { FLAG_FIN } else { FLAG_RST };
                if flag == FLAG_RST {
                    st.reset = true;
                }
                (Some(flag), true)
            } else {
                (None, st.peer_eof)
            }
        };
        if let Some(flags) = send_flag {
            let _ = self.outbound_tx.send(OutboundFrame::Control(YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_WINDOW_UPDATE,
                flags,
                stream_id: self.stream_id,
                length: 0,
            }));
        }
        if remove {
            self.streams.lock().remove(&self.stream_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_hdr<R: AsyncRead + Unpin>(r: &mut R) -> YamuxHeader {
        let mut b = [0u8; HEADER_LEN];
        r.read_exact(&mut b).await.unwrap();
        YamuxHeader::decode(&b)
    }

    #[tokio::test]
    async fn yamux_ping_and_stream_echo_roundtrip() {
        let (mut client, server_io) = tokio::io::duplex(512 * 1024);
        let mut server = YamuxServer::new(server_io);

        // 1. Ping(SYN) -> Ping(ACK) with same opaque length.
        let ping = YamuxHeader {
            version: YAMUX_VERSION,
            msg_type: TYPE_PING,
            flags: FLAG_SYN,
            stream_id: 0,
            length: 42,
        };
        client.write_all(&ping.encode()).await.unwrap();
        let pong = read_hdr(&mut client).await;
        assert_eq!(pong.msg_type, TYPE_PING);
        assert_eq!(pong.flags, FLAG_ACK);
        assert_eq!(pong.length, 42);

        // 2. Open stream 1 with SYN, send Data + FIN, verify echo + ACK + FIN.
        let syn = YamuxHeader {
            version: YAMUX_VERSION,
            msg_type: TYPE_WINDOW_UPDATE,
            flags: FLAG_SYN,
            stream_id: 1,
            length: 0,
        };
        client.write_all(&syn.encode()).await.unwrap();

        let mut stream = server.accept().await.expect("accept stream 1");
        let echo_task = tokio::spawn(async move {
            let mut msg = Vec::new();
            stream.read_to_end(&mut msg).await.unwrap();
            stream.write_all(&msg).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let payload = b"hello across yamux!";
        let data_hdr = YamuxHeader {
            version: YAMUX_VERSION,
            msg_type: TYPE_DATA,
            flags: FLAG_FIN,
            stream_id: 1,
            length: payload.len() as u32,
        };
        client.write_all(&data_hdr.encode()).await.unwrap();
        client.write_all(payload).await.unwrap();

        // Expect ACK then Data then FIN
        let ack = read_hdr(&mut client).await;
        assert_eq!(ack.msg_type, TYPE_WINDOW_UPDATE);
        assert_eq!(ack.flags, FLAG_ACK);
        assert_eq!(ack.stream_id, 1);

        let mut received = Vec::new();
        loop {
            let h = read_hdr(&mut client).await;
            assert_eq!(h.stream_id, 1);
            if h.msg_type == TYPE_DATA && h.length > 0 {
                let mut chunk = vec![0u8; h.length as usize];
                client.read_exact(&mut chunk).await.unwrap();
                received.extend_from_slice(&chunk);
            }
            if h.flags & FLAG_FIN != 0 {
                break;
            }
        }
        assert_eq!(received, payload);
        echo_task.await.unwrap();
        server.close().await;
    }

    #[tokio::test]
    async fn yamux_large_transfer_triggers_window_updates() {
        let (mut client, server_io) = tokio::io::duplex(64 * 1024);
        let mut server = YamuxServer::new(server_io);

        // Open stream 3
        let syn = YamuxHeader {
            version: YAMUX_VERSION,
            msg_type: TYPE_WINDOW_UPDATE,
            flags: FLAG_SYN,
            stream_id: 3,
            length: 0,
        };
        client.write_all(&syn.encode()).await.unwrap();

        let mut stream = server.accept().await.unwrap();
        let total = 600 * 1024; // > 2x INITIAL_STREAM_WINDOW (256 KiB)
        let reader_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(total);
            stream.read_to_end(&mut got).await.unwrap();
            got.len()
        });

        // Drive client write + read WindowUpdates concurrently
        let (mut cr, mut cw) = tokio::io::split(client);
        let read_ctrl = tokio::spawn(async move {
            let mut updates = 0usize;
            let mut window_total = 0u64;
            loop {
                let mut raw = [0u8; HEADER_LEN];
                if cr.read_exact(&mut raw).await.is_err() {
                    break;
                }
                let h = YamuxHeader::decode(&raw);
                if h.msg_type == TYPE_WINDOW_UPDATE && h.flags == 0 && h.stream_id == 3 {
                    updates += 1;
                    window_total += h.length as u64;
                }
                if h.flags & (FLAG_FIN | FLAG_RST) != 0 {
                    break;
                }
            }
            (updates, window_total)
        });

        let chunk = vec![0x5Au8; 64 * 1024];
        let mut remaining = total;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            let flags = if remaining == n { FLAG_FIN } else { 0 };
            let h = YamuxHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_DATA,
                flags,
                stream_id: 3,
                length: n as u32,
            };
            cw.write_all(&h.encode()).await.unwrap();
            cw.write_all(&chunk[..n]).await.unwrap();
            remaining -= n;
        }
        cw.flush().await.unwrap();

        let got_len = reader_task.await.unwrap();
        assert_eq!(got_len, total);
        let (updates, window_total) = read_ctrl.await.unwrap();
        assert!(updates >= 2, "expected multiple WindowUpdates, got {updates}");
        assert!(window_total >= INITIAL_STREAM_WINDOW as u64);
        server.close().await;
    }
}
