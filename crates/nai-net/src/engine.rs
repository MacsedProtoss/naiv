//! Pluggable `TcpNatEngine` abstraction + `SmoltcpEngine` (`smoltcp 0.14.0` with `FramePool`
//! buffer reuse and `segmentation-offload` -> VirtIO 1.4 `GUEST_TSO4` header emission).

use crate::l3_nat::prepare_virtio_tso4_hdr;
use crate::tcp_bridge::{new_tcp_bridge, BridgeIo, HostToGuestMsg, TcpBridgeState};
use bytes::Bytes;
use nai_devices::NetOffloadCaps;
use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, PacketMeta, RxToken,
    SegmentationCapabilities, TxToken,
};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

const FRAME_POOL_MAX_BUFFERS: usize = 256;
/// Conservative TSO4 super-frame cap compatible with macOS `AppleVirtIONetwork` (no `MRG_RXBUF`).
const GUEST_TSO4_MAX_SEG_BYTES: usize = 16384;

/// Bounded reusable Ethernet frame buffer pool avoiding per-packet heap allocations on hot paths.
#[derive(Clone, Default)]
pub struct FramePool {
    free: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl FramePool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn acquire(&self, len: usize) -> Vec<u8> {
        let mut pool = self.free.lock();
        if let Some(pos) = pool.iter().position(|b| b.capacity() >= len) {
            let mut buf = pool.swap_remove(pos);
            buf.resize(len, 0);
            return buf;
        }
        vec![0u8; len]
    }

    pub fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > 65536 {
            return;
        }
        let mut pool = self.free.lock();
        if pool.len() < FRAME_POOL_MAX_BUFFERS {
            buf.clear();
            pool.push(buf);
        }
    }
}

/// Callback delivering `(virtio_net_hdr_v1, ethernet_frame)` from the TCP engine toward the guest.
pub type GuestOffloadSink = Arc<dyn Fn([u8; 12], Vec<u8>) + Send + Sync>;

/// Pluggable TCP termination engine boundary (allows future A/B testing or drop-in replacement
/// with `ArcBox splicetcp` or `kirklin/tcpip` without modifying `nat.rs` policy/routing loops).
pub trait TcpNatEngine {
    fn set_offload_caps(&mut self, caps: NetOffloadCaps);
    fn push_guest_frame(&mut self, frame: Vec<u8>);
    fn accept_outbound_syn(
        &mut self,
        flow: (Ipv4Addr, u16, u16),
        syn_frame: Vec<u8>,
        notify: Arc<Notify>,
    ) -> Option<BridgeIo>;
    fn connect_inbound(&mut self, guest_port: u16, notify: Arc<Notify>) -> Option<BridgeIo>;
    fn has_active_outbound(&self, flow: &(Ipv4Addr, u16, u16)) -> bool;
    fn abort_all_outbound(&mut self);
    fn poll_and_pump(&mut self, tmp_buf: &mut [u8]);
    fn poll_delay(&mut self) -> Duration;
    fn active_counts(&self) -> (u64, u64);
}

struct SmolNic {
    rx_for_smol: VecDeque<Vec<u8>>,
    sink: GuestOffloadSink,
    pool: FramePool,
    mtu: usize,
    guest_tso4: bool,
    guest_csum: bool,
}

struct NicRxToken(Vec<u8>);
impl RxToken for NicRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct NicTxToken {
    sink: GuestOffloadSink,
    pool: FramePool,
    gso_size: Option<u16>,
}

impl TxToken for NicTxToken {
    fn set_meta(&mut self, meta: PacketMeta) {
        self.gso_size = meta.segmentation_offload_size.map(|n| n.get());
    }

    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.pool.acquire(len);
        let r = f(&mut buf);
        let hdr = match self.gso_size {
            Some(gso_sz) if gso_sz > 0 => prepare_virtio_tso4_hdr(&mut buf, gso_sz),
            _ => [0u8; 12],
        };
        (self.sink)(hdr, buf);
        r
    }
}

impl Device for SmolNic {
    type RxToken<'a> = NicRxToken where Self: 'a;
    type TxToken<'a> = NicTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_for_smol.pop_front()?;
        Some((
            NicRxToken(frame),
            NicTxToken {
                sink: Arc::clone(&self.sink),
                pool: self.pool.clone(),
                gso_size: None,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(NicTxToken {
            sink: Arc::clone(&self.sink),
            pool: self.pool.clone(),
            gso_size: None,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu;
        if self.guest_tso4 && self.guest_csum {
            let mut seg = SegmentationCapabilities::default();
            seg.tcpv4 = NonZeroUsize::new(GUEST_TSO4_MAX_SEG_BYTES);
            caps.segmentation = seg;
            // For TSO4 super-frames, `NicTxToken::consume` populates the VirtIO partial checksum
            // header & pseudo-header seed; keep RX checksum ignored (verified in pre-filter).
            caps.checksum = ChecksumCapabilities::ignored();
        }
        caps
    }
}

/// Default `TcpNatEngine` implementation backed by `smoltcp 0.14.0`.
pub struct SmoltcpEngine {
    nic: SmolNic,
    iface: Interface,
    sockets: SocketSet<'static>,
    bridges: Vec<TcpBridgeState>,
    active_outbound: HashSet<(Ipv4Addr, u16, u16)>,
    tcp_buf_bytes: usize,
    next_ephemeral_port: u16,
}

impl SmoltcpEngine {
    pub fn new(
        gw_mac: EthernetAddress,
        sink: GuestOffloadSink,
        pool: FramePool,
        initial_mtu: usize,
        tcp_buf_bytes: usize,
    ) -> Self {
        let mut nic = SmolNic {
            rx_for_smol: VecDeque::with_capacity(256),
            sink,
            pool,
            mtu: initial_mtu.max(1500),
            guest_tso4: false,
            guest_csum: false,
        };
        let cfg = Config::new(HardwareAddress::Ethernet(gw_mac));
        let mut iface = Interface::new(cfg, &mut nic, Instant::now());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24));
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 2, 3), 24));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2));
        // Strictly serves policy-authorized external TCP flows; ARP/ICMP/UDP/DNS are 100%
        // intercepted in the pre-filter and never reach `smoltcp`.
        iface.set_any_ip(true);

        Self {
            nic,
            iface,
            sockets: SocketSet::new(vec![]),
            bridges: Vec::new(),
            active_outbound: HashSet::new(),
            tcp_buf_bytes,
            next_ephemeral_port: 40000,
        }
    }

    fn make_socket(&self) -> smol_tcp::Socket<'static> {
        let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; self.tcp_buf_bytes]);
        let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; self.tcp_buf_bytes]);
        let mut sock = smol_tcp::Socket::new(rx_buf, tx_buf);
        sock.set_ack_delay(None);
        sock.set_nagle_enabled(false);
        sock
    }

    fn accept_single_syn(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        syn_frame: Vec<u8>,
    ) -> Option<SocketHandle> {
        let mut sock = self.make_socket();
        let oct = dst_ip.octets();
        let listen_ep = IpListenEndpoint {
            addr: Some(IpAddress::v4(oct[0], oct[1], oct[2], oct[3])),
            port: dst_port,
        };
        sock.listen(listen_ep).ok()?;
        let h = self.sockets.add(sock);
        self.nic.rx_for_smol.push_front(syn_frame);
        let _ = self
            .iface
            .poll(Instant::now(), &mut self.nic, &mut self.sockets);
        Some(h)
    }
}

impl TcpNatEngine for SmoltcpEngine {
    fn set_offload_caps(&mut self, caps: NetOffloadCaps) {
        self.nic.mtu = caps.mtu.max(1500) as usize;
        self.nic.guest_csum = caps.guest_csum;
        self.nic.guest_tso4 = caps.guest_tso4;
    }

    fn push_guest_frame(&mut self, frame: Vec<u8>) {
        self.nic.rx_for_smol.push_back(frame);
    }

    fn accept_outbound_syn(
        &mut self,
        flow: (Ipv4Addr, u16, u16),
        syn_frame: Vec<u8>,
        notify: Arc<Notify>,
    ) -> Option<BridgeIo> {
        let (dst_ip, dst_port, _) = flow;
        let h = self.accept_single_syn(dst_ip, dst_port, syn_frame)?;
        self.active_outbound.insert(flow);
        let (state, io) = new_tcp_bridge(h, Some(flow), notify);
        self.bridges.push(state);
        Some(io)
    }

    fn connect_inbound(&mut self, guest_port: u16, notify: Arc<Notify>) -> Option<BridgeIo> {
        let mut sock = self.make_socket();
        let local_port = self.next_ephemeral_port;
        self.next_ephemeral_port = if self.next_ephemeral_port >= 60000 {
            40000
        } else {
            self.next_ephemeral_port + 1
        };
        sock.connect(
            self.iface.context(),
            (Ipv4Address::new(10, 0, 2, 15), guest_port),
            local_port,
        )
        .ok()?;
        let h = self.sockets.add(sock);
        let (state, io) = new_tcp_bridge(h, None, notify);
        self.bridges.push(state);
        Some(io)
    }

    fn has_active_outbound(&self, flow: &(Ipv4Addr, u16, u16)) -> bool {
        self.active_outbound.contains(flow)
    }

    fn abort_all_outbound(&mut self) {
        for b in &mut self.bridges {
            if b.outbound_flow.is_some() {
                self.sockets.get_mut::<smol_tcp::Socket>(b.handle).abort();
                b.to_host_tx = None;
            }
        }
    }

    fn poll_and_pump(&mut self, tmp_buf: &mut [u8]) {
        loop {
            let poll_res = self
                .iface
                .poll(Instant::now(), &mut self.nic, &mut self.sockets);
            let did_poll = poll_res != PollResult::None;
            let mut did_io = false;

            let old_bridges = std::mem::take(&mut self.bridges);
            let mut keep = Vec::with_capacity(old_bridges.len());
            for mut b in old_bridges {
                let sock = self.sockets.get_mut::<smol_tcp::Socket>(b.handle);
                let mut abort_now = false;

                // Drain Guest -> Host respecting channel backpressure (shrinks guest TCP rwnd cleanly).
                if let Some(ref tx) = b.to_host_tx {
                    let mut host_rx_closed = false;
                    while sock.can_recv() {
                        match tx.try_reserve() {
                            Ok(permit) => match sock.recv_slice(tmp_buf) {
                                Ok(n) if n > 0 => {
                                    permit.send(Bytes::copy_from_slice(&tmp_buf[..n]));
                                    did_io = true;
                                }
                                _ => {
                                    drop(permit);
                                    break;
                                }
                            },
                            Err(tokio::sync::mpsc::error::TrySendError::Full(())) => break,
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                                host_rx_closed = true;
                                break;
                            }
                        }
                    }
                    // Only drop `to_host_tx` (propagate guest FIN) AFTER the remote peer has
                    // actually closed its TX half AND every buffered byte has been drained —
                    // NEVER while still in `Listen`, `SynSent`, or `SynReceived`!
                    let remote_fin = matches!(
                        sock.state(),
                        smol_tcp::State::CloseWait
                            | smol_tcp::State::LastAck
                            | smol_tcp::State::Closing
                            | smol_tcp::State::TimeWait
                            | smol_tcp::State::Closed
                    );
                    if host_rx_closed || (remote_fin && sock.recv_queue() == 0) {
                        b.to_host_tx = None;
                    }
                }

                // Drain Host -> Guest respecting `smoltcp` send window & TCP half-close (`52f3d2c`).
                if !b.host_eof_received {
                    while sock.can_send() {
                        let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                        if avail == 0 {
                            break;
                        }
                        if let Some((ref bytes, ref mut off)) = b.pending_to_guest {
                            let rem = bytes.len() - *off;
                            let n = rem.min(avail);
                            if let Ok(sent) = sock.send_slice(&bytes[*off..*off + n]) {
                                *off += sent;
                                did_io = true;
                            }
                            if *off >= bytes.len() {
                                b.pending_to_guest = None;
                            } else {
                                break;
                            }
                        }
                        match b.from_host_rx.try_recv() {
                            Ok(HostToGuestMsg::Data(bytes)) => {
                                if !bytes.is_empty() {
                                    b.pending_to_guest = Some((bytes, 0));
                                }
                            }
                            Ok(HostToGuestMsg::Eof)
                            | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                                b.host_eof_received = true;
                                sock.close();
                                did_io = true;
                                break;
                            }
                            Ok(HostToGuestMsg::Abort) => {
                                abort_now = true;
                                sock.abort();
                                did_io = true;
                                break;
                            }
                            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                        }
                    }
                }

                // Keep the bridge alive while the socket is open OR still has unread buffered
                // bytes waiting to drain to a backpressured host channel (e.g. `State::TimeWait`
                // after guest finishes a large `nai cp` download + FIN while host is still draining).
                let has_unread_rx = b.to_host_tx.is_some() && sock.can_recv();
                let keep_bridge = !abort_now
                    && (has_unread_rx
                        || (sock.is_open() && sock.state() != smol_tcp::State::Closed));
                if keep_bridge {
                    keep.push(b);
                } else {
                    if let Some(flow) = b.outbound_flow {
                        self.active_outbound.remove(&flow);
                    }
                    self.sockets.remove(b.handle);
                }
            }
            self.bridges = keep;

            if !did_poll && !did_io && self.nic.rx_for_smol.is_empty() {
                break;
            }
        }
    }

    fn poll_delay(&mut self) -> Duration {
        self.iface
            .poll_delay(Instant::now(), &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(50)))
            .unwrap_or(Duration::from_millis(50))
    }

    fn active_counts(&self) -> (u64, u64) {
        let out = self.active_outbound.len() as u64;
        let inb = (self.bridges.len() as u64).saturating_sub(out);
        (inb, out)
    }
}
