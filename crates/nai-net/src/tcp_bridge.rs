//! Unified non-blocking TCP bridge between the `smoltcp` reactor and asynchronous Tokio tasks.
//!
//! `BridgeIo` implements `tokio::io::AsyncRead + tokio::io::AsyncWrite` over bounded channels,
//! allowing ONE unified bridge mechanism to drive:
//! - Inbound `dial.sock` (`UnixStream`) connections
//! - Direct outbound host `TcpStream` connections
//! - Port-80 `hyper 1` per-request HTTP domain-allowlist reverse proxy
//! - Port-443 `tls-parser` SNI transparent forwarding
//! - Embedded TCP-53 DNS server (`10.0.2.3:53`)
//!
//! Guarantees:
//! - ZERO `.await` inside the `smoltcp` reactor loop (slow host sockets never stall other flows).
//! - Preserves TCP half-close (`52f3d2c`): host EOF sends FIN (`sock.close()`) while keeping
//!   guest -> host RX open; guest FIN drops `to_host_tx` so host side calls `shutdown().await`.
//! - Respects `smoltcp` `send_capacity - send_queue` window & backpressures guest RX cleanly.

use bytes::{BufMut, Bytes, BytesMut};
use smoltcp::iface::SocketHandle;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::PollSender;

pub const BRIDGE_CHANNEL_CAPACITY: usize = 128;
pub const HOST_READ_CHUNK_BYTES: usize = 256 * 1024;

/// Control & payload messages from a host Tokio task back into the `smoltcp` reactor.
pub enum HostToGuestMsg {
    Data(Bytes),
    /// Clean half-close from host (`sock.close()` toward guest while keeping RX open).
    Eof,
    /// Hard abort (policy denied or fatal upstream error -> `sock.abort()` sends RST).
    Abort,
}

/// Full 4-tuple dual-stack TCP flow identifier (distinguishes simultaneous connections from
/// different guest IPv6 source addresses such as fixed ULA vs SLAAC using the same source port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    pub guest_ip: IpAddr,
    pub guest_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

/// Reactor-side state for one active `smoltcp` TCP socket bridge (IPv4 or IPv6).
pub struct TcpBridgeState {
    pub handle: SocketHandle,
    pub outbound_flow: Option<TcpFlowKey>,
    pub to_host_tx: Option<mpsc::Sender<Bytes>>,
    pub from_host_rx: mpsc::Receiver<HostToGuestMsg>,
    pub pending_to_guest: Option<(Bytes, usize)>,
    pub host_eof_received: bool,
}

/// Host-side `AsyncRead + AsyncWrite` endpoint paired with a [`TcpBridgeState`].
pub struct BridgeIo {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Option<(Bytes, usize)>,
    tx: PollSender<HostToGuestMsg>,
    raw_tx: mpsc::Sender<HostToGuestMsg>,
    notify: Arc<Notify>,
    shutdown_sent: bool,
}

impl BridgeIo {
    /// Immediately send a hard `Abort` (`RST`) to the guest socket.
    pub async fn abort(self) {
        let _ = self.raw_tx.send(HostToGuestMsg::Abort).await;
        self.notify.notify_one();
    }
}

/// Create a paired `(TcpBridgeState, BridgeIo)` for one `smoltcp` socket handle.
pub fn new_tcp_bridge(
    handle: SocketHandle,
    outbound_flow: Option<TcpFlowKey>,
    notify: Arc<Notify>,
) -> (TcpBridgeState, BridgeIo) {
    let (to_host_tx, to_host_rx) = mpsc::channel::<Bytes>(BRIDGE_CHANNEL_CAPACITY);
    let (from_host_tx, from_host_rx) = mpsc::channel::<HostToGuestMsg>(BRIDGE_CHANNEL_CAPACITY);
    let state = TcpBridgeState {
        handle,
        outbound_flow,
        to_host_tx: Some(to_host_tx),
        from_host_rx,
        pending_to_guest: None,
        host_eof_received: false,
    };
    let io = BridgeIo {
        rx: to_host_rx,
        read_buf: None,
        tx: PollSender::new(from_host_tx.clone()),
        raw_tx: from_host_tx,
        notify,
        shutdown_sent: false,
    };
    (state, io)
}

impl AsyncRead for BridgeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some((chunk, off)) = &mut self.read_buf {
                let avail = chunk.len() - *off;
                let n = avail.min(buf.remaining());
                buf.put_slice(&chunk[*off..*off + n]);
                *off += n;
                if *off >= chunk.len() {
                    self.read_buf = None;
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    self.notify.notify_one();
                    if !chunk.is_empty() {
                        self.read_buf = Some((chunk, 0));
                    }
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())), // clean EOF from guest
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for BridgeIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(HOST_READ_CHUNK_BYTES);
                match self
                    .tx
                    .send_item(HostToGuestMsg::Data(Bytes::copy_from_slice(&buf[..n])))
                {
                    Ok(()) => {
                        self.notify.notify_one();
                        Poll::Ready(Ok(n))
                    }
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "guest TCP bridge closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guest TCP bridge closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        match self.tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let _ = self.tx.send_item(HostToGuestMsg::Eof);
                self.notify.notify_one();
                self.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Bidirectionally relay between `BridgeIo` and any host async stream (`TcpStream` or `UnixStream`),
/// strictly preserving TCP half-close in BOTH directions.
pub async fn relay_bridge_to_stream<S>(bridge: BridgeIo, host_stream: S)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let BridgeIo {
        mut rx,
        read_buf,
        tx,
        raw_tx,
        notify,
        shutdown_sent,
    } = bridge;
    // Return any permit held by poll_write before switching to direct channel writes.
    drop(tx);
    let (mut host_rd, mut host_wr) = tokio::io::split(host_stream);

    let g2h = async {
        // The reactor already owns a Bytes for each delivery. Avoid a second
        // fixed-size buffer on every idle connection, including half-closed ones.
        let mut pending = read_buf.map(|(buf, off)| buf.slice(off..));
        loop {
            let chunk = if let Some(rest) = pending.take() {
                rest
            } else if let Some(next) = rx.recv().await {
                notify.notify_one();
                next
            } else {
                break;
            };
            if host_wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        drop(rx);
        let _ = host_wr.shutdown().await;
    };

    let h2g = async {
        if shutdown_sent {
            return;
        }
        // Keep idle sockets small. Grow only for sustained full reads and
        // transfer ownership to the bounded queue without copying the payload.
        const INITIAL: usize = 16 * 1024;
        let mut next = INITIAL;
        let mut buf = BytesMut::new();
        loop {
            if buf.capacity() < INITIAL / 4 {
                buf.reserve(next);
            }
            let mut window = (&mut buf).limit(HOST_READ_CHUNK_BYTES);
            let result = tokio::select! {
                _ = raw_tx.closed() => return,
                read = host_rd.read_buf(&mut window) => read,
            };
            let Ok(n @ 1..) = result else { break };
            next = if n >= next {
                (2 * next).min(HOST_READ_CHUNK_BYTES)
            } else {
                INITIAL
            };
            let data = HostToGuestMsg::Data(buf.split().freeze());
            if raw_tx.send(data).await.is_err() {
                return;
            }
            notify.notify_one();
        }
        let _ = raw_tx.send(HostToGuestMsg::Eof).await;
        notify.notify_one();
    };

    tokio::join!(g2h, h2g);
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use smoltcp::iface::SocketSet;
    use smoltcp::socket::tcp::{Socket, SocketBuffer};
    use tokio::time::{timeout, Duration};

    fn pair() -> (TcpBridgeState, BridgeIo) {
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(Socket::new(
            SocketBuffer::new(vec![0; 512]),
            SocketBuffer::new(vec![0; 512]),
        ));
        new_tcp_bridge(handle, None, Arc::new(Notify::new()))
    }

    #[tokio::test]
    async fn relay_drains_partial_reads_and_preserves_host_half_close() {
        timeout(Duration::from_secs(10), async {
            let (mut state, mut bridge) = pair();
            let tx = state.to_host_tx.take().unwrap();
            tx.send(Bytes::from_static(b"abcde")).await.unwrap();
            let mut first = [0; 2];
            bridge.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"ab");
            let (mut client, host) = tokio::io::duplex(8192);
            let task = tokio::spawn(relay_bridge_to_stream(bridge, host));
            let data: Vec<u8> = (0..2_000_000).map(|i| (i % 251) as u8).collect();
            let ((), reply) = tokio::join!(
                async {
                    client.write_all(&data).await.unwrap();
                    client.shutdown().await.unwrap();
                },
                async {
                    let mut received = Vec::new();
                    loop {
                        match state.from_host_rx.recv().await.unwrap() {
                            HostToGuestMsg::Eof => break,
                            HostToGuestMsg::Data(chunk) => received.extend_from_slice(&chunk),
                            HostToGuestMsg::Abort => panic!("unexpected abort"),
                        }
                    }
                    received
                }
            );
            assert_eq!(data, reply);
            tx.send(Bytes::copy_from_slice(&data)).await.unwrap();
            drop(tx);
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(&received[..3], b"cde");
            assert_eq!(received[3..], data);
            task.await.unwrap();
            assert!(state.from_host_rx.recv().await.is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reactor_drop_releases_an_idle_stream_even_if_host_keeps_writing_open() {
        let (state, bridge) = pair();
        let (mut client, host) = tokio::io::duplex(1024);
        let task = tokio::spawn(relay_bridge_to_stream(bridge, host));
        tokio::task::yield_now().await;
        drop(state);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
