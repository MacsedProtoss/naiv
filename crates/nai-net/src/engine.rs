//! Pluggable `TcpNatEngine` abstraction + `SmoltcpEngine` (`smoltcp 0.14.0` with `FramePool`
//! full-cycle buffer reuse, live `Interface` caps rebuild on VirtIO-Net offload negotiation,
//! `segmentation-offload` -> VirtIO 1.4 `GUEST_TSO4` header emission, and live offload telemetry).

use crate::l3_nat::{
    build_ndp_neighbor_advertisement, prepare_virtio_csum_hdr, prepare_virtio_tso4_hdr,
};
use crate::policy::GUEST_GATEWAY_IPV6;
use crate::tcp_bridge::{new_tcp_bridge, BridgeIo, HostToGuestMsg, TcpBridgeState, TcpFlowKey};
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
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

const FRAME_POOL_MAX_BUFFERS: usize = 256;
const ETHERNET_HEADER_LEN: usize = 14;
/// Maximum TSO4 super-frame buffer size advertised to `smoltcp 0.14` when `GUEST_TSO4` is negotiated.
/// Capped to stay within macOS `AppleVirtIONetwork` single-chain RX descriptor capacity when `MRG_RXBUF=0`.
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

/// Live offload & data-path telemetry exported by `TcpNatEngine`.
#[derive(Clone, Default)]
pub struct EngineTelemetry {
    pub engine_mtu: Arc<AtomicU64>,
    pub tso4_super_frames: Arc<AtomicU64>,
    pub tso4_tx_bytes: Arc<AtomicU64>,
    pub engine_tx_frames: Arc<AtomicU64>,
    pub engine_tx_bytes: Arc<AtomicU64>,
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
        flow: TcpFlowKey,
        syn_frame: Vec<u8>,
        notify: Arc<Notify>,
    ) -> Option<BridgeIo>;
    fn connect_inbound(&mut self, guest_port: u16, notify: Arc<Notify>) -> Option<BridgeIo>;
    fn has_active_outbound(&self, flow: &TcpFlowKey) -> bool;
    fn abort_all_outbound(&mut self);
    fn poll_and_pump(&mut self, tmp_buf: &mut [u8]);
    fn poll_delay(&mut self) -> Duration;
    fn active_counts(&self) -> (u64, u64);
    fn telemetry(&self) -> EngineTelemetry;
}

struct SmolNic {
    rx_for_smol: VecDeque<Vec<u8>>,
    sink: GuestOffloadSink,
    pool: FramePool,
    telemetry: EngineTelemetry,
    /// IP MTU (e.g. 1500 or 16384); `DeviceCapabilities::max_transmission_unit` adds Ethernet 14B.
    ip_mtu: usize,
    guest_tso4: bool,
    guest_csum: bool,
}

struct NicRxToken {
    frame: Vec<u8>,
    pool: FramePool,
}

impl RxToken for NicRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let r = f(&self.frame);
        self.pool.release(self.frame);
        r
    }
}

struct NicTxToken {
    sink: GuestOffloadSink,
    pool: FramePool,
    telemetry: EngineTelemetry,
    gso_size: Option<u16>,
    offload_csum: bool,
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
            Some(gso_sz) if gso_sz > 0 => {
                self.telemetry
                    .tso4_super_frames
                    .fetch_add(1, Ordering::Relaxed);
                self.telemetry
                    .tso4_tx_bytes
                    .fetch_add(buf.len() as u64, Ordering::Relaxed);
                prepare_virtio_tso4_hdr(&mut buf, gso_sz)
            }
            _ if self.offload_csum => prepare_virtio_csum_hdr(&mut buf),
            _ => [0u8; 12],
        };
        self.telemetry
            .engine_tx_frames
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .engine_tx_bytes
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        (self.sink)(hdr, buf);
        r
    }
}

impl Device for SmolNic {
    type RxToken<'a>
        = NicRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = NicTxToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_for_smol.pop_front()?;
        let offload_csum = self.guest_tso4 && self.guest_csum;
        Some((
            NicRxToken {
                frame,
                pool: self.pool.clone(),
            },
            NicTxToken {
                sink: Arc::clone(&self.sink),
                pool: self.pool.clone(),
                telemetry: self.telemetry.clone(),
                gso_size: None,
                offload_csum,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        let offload_csum = self.guest_tso4 && self.guest_csum;
        Some(NicTxToken {
            sink: Arc::clone(&self.sink),
            pool: self.pool.clone(),
            telemetry: self.telemetry.clone(),
            gso_size: None,
            offload_csum,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        // `smoltcp` defines `max_transmission_unit` for `Medium::Ethernet` as IP MTU + 14B Ethernet hdr.
        caps.max_transmission_unit = self.ip_mtu + ETHERNET_HEADER_LEN;
        if self.guest_tso4 && self.guest_csum {
            let mut seg = SegmentationCapabilities::default();
            // Ensure TSO4 buffer ceiling is at least > `max_transmission_unit` so `smoltcp` can
            // actually emit multi-MSS super-frames (and bounded for AppleVirtIONetwork RX chains).
            let tso_cap = GUEST_TSO4_MAX_SEG_BYTES.max(caps.max_transmission_unit);
            seg.tcpv4 = NonZeroUsize::new(tso_cap);
            caps.segmentation = seg;
            // Required by `smoltcp 0.14` assertion when `segmentation.tcpv4` is enabled;
            // `NicTxToken::consume` populates VirtIO partial checksum metadata on every TX frame.
            caps.checksum = ChecksumCapabilities::ignored();
        }
        caps
    }
}

pub(crate) const EPHEMERAL_PORT_MIN: u16 = 40000;
pub(crate) const EPHEMERAL_PORT_MAX: u16 = 60000;
const RESTORE_PORT_GAP: u16 = 64;

pub(crate) fn normalize_ephemeral_port(port: u16) -> u16 {
    if (EPHEMERAL_PORT_MIN..=EPHEMERAL_PORT_MAX).contains(&port) {
        port
    } else {
        EPHEMERAL_PORT_MIN
    }
}

fn next_ephemeral_port(port: u16) -> u16 {
    if port >= EPHEMERAL_PORT_MAX {
        EPHEMERAL_PORT_MIN
    } else {
        port + 1
    }
}

/// Leave a gap after the saved cursor to reduce reuse of TCP tuples still in
/// TIME_WAIT in the guest. Use exactly the same wraparound as an inbound dial.
pub(crate) fn restored_ephemeral_port(saved: u16) -> u16 {
    let mut port = normalize_ephemeral_port(saved);
    for _ in 0..RESTORE_PORT_GAP {
        port = next_ephemeral_port(port);
    }
    port
}

/// Default `TcpNatEngine` implementation backed by `smoltcp 0.14.0`.
pub struct SmoltcpEngine {
    gw_mac: EthernetAddress,
    nic: SmolNic,
    iface: Interface,
    sockets: SocketSet<'static>,
    bridges: Vec<TcpBridgeState>,
    active_outbound: HashSet<TcpFlowKey>,
    tcp_buf_bytes: usize,
    next_ephemeral_port: Arc<AtomicU16>,
    applied_caps: Option<NetOffloadCaps>,
}

impl SmoltcpEngine {
    pub fn new(
        gw_mac: EthernetAddress,
        sink: GuestOffloadSink,
        pool: FramePool,
        initial_mtu: usize,
        tcp_buf_bytes: usize,
    ) -> Self {
        Self::with_ephemeral_port_cursor(
            gw_mac,
            sink,
            pool,
            initial_mtu,
            tcp_buf_bytes,
            Arc::new(AtomicU16::new(EPHEMERAL_PORT_MIN)),
        )
    }

    pub fn with_ephemeral_port_cursor(
        gw_mac: EthernetAddress,
        sink: GuestOffloadSink,
        pool: FramePool,
        initial_mtu: usize,
        tcp_buf_bytes: usize,
        next_ephemeral_port: Arc<AtomicU16>,
    ) -> Self {
        let telemetry = EngineTelemetry::default();
        let ip_mtu = initial_mtu.max(1500);
        let mut nic = SmolNic {
            rx_for_smol: VecDeque::with_capacity(256),
            sink,
            pool,
            telemetry,
            ip_mtu,
            guest_tso4: false,
            guest_csum: false,
        };
        let iface = Self::build_interface(gw_mac, &mut nic);
        nic.telemetry
            .engine_mtu
            .store(nic.capabilities().ip_mtu() as u64, Ordering::Relaxed);

        Self {
            gw_mac,
            nic,
            iface,
            sockets: SocketSet::new(vec![]),
            bridges: Vec::new(),
            active_outbound: HashSet::new(),
            tcp_buf_bytes,
            next_ephemeral_port,
            applied_caps: None,
        }
    }

    fn build_interface(gw_mac: EthernetAddress, nic: &mut SmolNic) -> Interface {
        let cfg = Config::new(HardwareAddress::Ethernet(gw_mac));
        let mut iface = Interface::new(cfg, nic, Instant::now());
        iface.update_ip_addrs(|addrs| {
            // IPv4 virtual gateway & embedded DNS
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24))
                .expect("iface ipv4 gw slot");
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 0, 2, 3), 24))
                .expect("iface ipv4 dns slot");
            // IPv6 link-local gateway + ULA gateway/DNS (`fd00:10:0:2::/64`)
            addrs
                .push(IpCidr::new(
                    IpAddress::Ipv6(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
                    64,
                ))
                .expect("iface ipv6 ll gw slot");
            addrs
                .push(IpCidr::new(
                    IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 2)),
                    64,
                ))
                .expect("iface ipv6 ula gw slot");
            addrs
                .push(IpCidr::new(
                    IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 3)),
                    64,
                ))
                .expect("iface ipv6 ula dns slot");
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
        // Strictly serves policy-authorized external TCP flows (V4 & V6); ARP/NDP/ICMP/UDP/DNS are
        // intercepted in the pre-filter and never reach `smoltcp` unverified.
        iface.set_any_ip(true);
        iface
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
        dst_ip: IpAddr,
        dst_port: u16,
        syn_frame: Vec<u8>,
    ) -> Option<SocketHandle> {
        let mut sock = self.make_socket();
        let smol_ip = match dst_ip {
            IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_octets(v4.octets())),
            IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_octets(v6.octets())),
        };
        let listen_ep = IpListenEndpoint {
            addr: Some(smol_ip),
            port: dst_port,
        };
        sock.listen(listen_ep).ok()?;
        let h = self.sockets.add(sock);
        // For IPv6 SYNs, pre-seed `smoltcp`'s Neighbor Cache with guest `(src_v6 -> guest_mac)`
        // before processing the SYN so SYN-ACK emits immediately with zero NS/NA stall!
        if dst_ip.is_ipv6() {
            if let Ok(eth) = smoltcp::wire::EthernetFrame::new_checked(&syn_frame) {
                if let Ok(ip6) = smoltcp::wire::Ipv6Packet::new_checked(eth.payload()) {
                    let guest_v6 = std::net::Ipv6Addr::from(ip6.src_addr().octets());
                    let na = build_ndp_neighbor_advertisement(
                        eth.src_addr(),
                        self.gw_mac,
                        guest_v6,
                        GUEST_GATEWAY_IPV6,
                        true,
                        false,
                    );
                    self.nic.rx_for_smol.push_front(syn_frame);
                    self.nic.rx_for_smol.push_front(na);
                    let _ = self
                        .iface
                        .poll(Instant::now(), &mut self.nic, &mut self.sockets);
                    return Some(h);
                }
            }
        }
        self.nic.rx_for_smol.push_front(syn_frame);
        let _ = self
            .iface
            .poll(Instant::now(), &mut self.nic, &mut self.sockets);
        Some(h)
    }
}

impl TcpNatEngine for SmoltcpEngine {
    fn set_offload_caps(&mut self, caps: NetOffloadCaps) {
        if self.applied_caps == Some(caps) {
            return;
        }
        let target_ip_mtu = (caps.mtu.max(1500)) as usize;
        let changed = self.nic.ip_mtu != target_ip_mtu
            || self.nic.guest_csum != caps.guest_csum
            || self.nic.guest_tso4 != caps.guest_tso4;
        self.applied_caps = Some(caps);
        if !changed {
            return;
        }
        self.nic.ip_mtu = target_ip_mtu;
        self.nic.guest_csum = caps.guest_csum;
        self.nic.guest_tso4 = caps.guest_tso4;
        // `smoltcp::iface::Interface::new` snapshots `DeviceCapabilities` into `inner.caps`, so we
        // MUST rebuild `self.iface` whenever negotiated VirtIO-Net MTU/CSUM/TSO4 caps change!
        self.iface = Self::build_interface(self.gw_mac, &mut self.nic);
        let actual_ip_mtu = self.nic.capabilities().ip_mtu();
        self.nic
            .telemetry
            .engine_mtu
            .store(actual_ip_mtu as u64, Ordering::Relaxed);
        tracing::info!(
            engine_ip_mtu = actual_ip_mtu,
            guest_csum = caps.guest_csum,
            guest_tso4 = caps.guest_tso4,
            "rebuilt smoltcp Interface with negotiated VirtIO-Net offload capabilities"
        );
    }

    fn push_guest_frame(&mut self, frame: Vec<u8>) {
        self.nic.rx_for_smol.push_back(frame);
    }

    fn accept_outbound_syn(
        &mut self,
        flow: TcpFlowKey,
        syn_frame: Vec<u8>,
        notify: Arc<Notify>,
    ) -> Option<BridgeIo> {
        let h = self.accept_single_syn(flow.remote_ip, flow.remote_port, syn_frame)?;
        self.active_outbound.insert(flow);
        let (state, io) = new_tcp_bridge(h, Some(flow), notify);
        self.bridges.push(state);
        Some(io)
    }

    fn connect_inbound(&mut self, guest_port: u16, notify: Arc<Notify>) -> Option<BridgeIo> {
        let mut sock = self.make_socket();
        let local_port = normalize_ephemeral_port(self.next_ephemeral_port.load(Ordering::Relaxed));
        self.next_ephemeral_port
            .store(next_ephemeral_port(local_port), Ordering::Relaxed);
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

    fn has_active_outbound(&self, flow: &TcpFlowKey) -> bool {
        self.active_outbound.contains(flow)
    }

    fn abort_all_outbound(&mut self) {
        let old = std::mem::take(&mut self.bridges);
        let mut keep = Vec::with_capacity(old.len());
        for b in old {
            if let Some(flow) = b.outbound_flow {
                self.sockets.get_mut::<smol_tcp::Socket>(b.handle).abort();
                self.active_outbound.remove(&flow);
                // Keep in `keep` briefly so the next `poll_and_pump` transmits the RST frame to
                // the guest before reaping the socket cleanly.
                keep.push(TcpBridgeState {
                    to_host_tx: None,
                    host_eof_received: true,
                    pending_to_guest: None,
                    ..b
                });
            } else {
                keep.push(b);
            }
        }
        self.bridges = keep;
    }

    fn poll_and_pump(&mut self, tmp_buf: &mut [u8]) {
        loop {
            let poll_res = self
                .iface
                .poll(Instant::now(), &mut self.nic, &mut self.sockets);
            let did_poll = poll_res != PollResult::None;
            let mut did_io = false;

            // Keep the allocation across polls, even when the reactor is idle.
            self.bridges.retain_mut(|b| {
                let sock = self.sockets.get_mut::<smol_tcp::Socket>(b.handle);
                let mut abort_now = false;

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
                    let remote_fin = matches!(
                        sock.state(),
                        smol_tcp::State::CloseWait
                            | smol_tcp::State::LastAck
                            | smol_tcp::State::Closing
                            | smol_tcp::State::TimeWait
                            | smol_tcp::State::Closed
                    );
                    // An inbound host may half-close its write side and still read a reply.
                    // Only reset when guest bytes have no reader. Keep the socket for one
                    // more poll so smoltcp can transmit the RST before we remove it.
                    if host_rx_closed && b.outbound_flow.is_none() {
                        b.to_host_tx = None;
                        sock.abort();
                        did_io = true;
                        return true;
                    }
                    if host_rx_closed || (remote_fin && sock.recv_queue() == 0) {
                        b.to_host_tx = None;
                    }
                }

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

                let has_unread_rx = b.to_host_tx.is_some() && sock.can_recv();
                let keep_bridge = !abort_now
                    && (has_unread_rx
                        || (sock.is_open() && sock.state() != smol_tcp::State::Closed));
                if !keep_bridge {
                    if let Some(flow) = b.outbound_flow {
                        self.active_outbound.remove(&flow);
                    }
                    self.sockets.remove(b.handle);
                }
                keep_bridge
            });

            if !did_poll && !did_io && self.nic.rx_for_smol.is_empty() {
                break;
            }
        }
    }

    fn poll_delay(&mut self) -> Duration {
        // Even a completely idle VM used to wake 20 times per second.
        // New packets, policy changes, dials and connection completions
        // notify the reactor. Preserve smoltcp deadlines and the shorter
        // fallback while any TCP bridge exists.
        let limit = if self.bridges.is_empty() {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(50)
        };
        self.iface
            .poll_delay(Instant::now(), &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(limit))
            .unwrap_or(limit)
    }

    fn active_counts(&self) -> (u64, u64) {
        let out = self.active_outbound.len() as u64;
        let inb = (self.bridges.len() as u64).saturating_sub(out);
        (inb, out)
    }

    fn telemetry(&self) -> EngineTelemetry {
        self.nic.telemetry.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3_nat::complete_virtio_tx_checksum;
    use nai_devices::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn restored_cursor_advances_64_ports_in_the_inclusive_nat_range() {
        let span = u32::from(EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN) + 1;
        for port in EPHEMERAL_PORT_MIN..=EPHEMERAL_PORT_MAX {
            let offset = (u32::from(port - EPHEMERAL_PORT_MIN) + 64) % span;
            assert_eq!(
                restored_ephemeral_port(port),
                EPHEMERAL_PORT_MIN + offset as u16,
                "saved port {port}"
            );
        }
        for invalid in [0, EPHEMERAL_PORT_MIN - 1, EPHEMERAL_PORT_MAX + 1, u16::MAX] {
            assert_eq!(restored_ephemeral_port(invalid), EPHEMERAL_PORT_MIN + 64);
        }
    }

    #[tokio::test]
    async fn first_inbound_dials_after_restore_wrap_and_advance() {
        let saved = EPHEMERAL_PORT_MAX - 64;
        let cursor = Arc::new(AtomicU16::new(restored_ephemeral_port(saved)));
        let mut engine = SmoltcpEngine::with_ephemeral_port_cursor(
            EthernetAddress([0x52, 0x54, 0, 0, 2, 2]),
            Arc::new(|_, _| {}),
            FramePool::new(),
            1500,
            256 * 1024,
            Arc::clone(&cursor),
        );
        let _first = engine
            .connect_inbound(8080, Arc::new(Notify::new()))
            .unwrap();
        let _second = engine
            .connect_inbound(8080, Arc::new(Notify::new()))
            .unwrap();
        for (bridge, expected) in engine
            .bridges
            .iter()
            .zip([EPHEMERAL_PORT_MAX, EPHEMERAL_PORT_MIN])
        {
            let socket = engine.sockets.get::<smol_tcp::Socket>(bridge.handle);
            assert_eq!(socket.local_endpoint().unwrap().port, expected);
        }
        assert_eq!(cursor.load(Ordering::Relaxed), EPHEMERAL_PORT_MIN + 1);
    }

    struct LoopbackGuestNic {
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
        ip_mtu: usize,
    }
    struct LRx(Vec<u8>);
    impl RxToken for LRx {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }
    struct LTx<'a>(&'a mut VecDeque<Vec<u8>>);
    impl<'a> TxToken for LTx<'a> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut b = vec![0u8; len];
            let r = f(&mut b);
            self.0.push_back(b);
            r
        }
    }
    impl Device for LoopbackGuestNic {
        type RxToken<'a>
            = LRx
        where
            Self: 'a;
        type TxToken<'a>
            = LTx<'a>
        where
            Self: 'a;
        fn receive(&mut self, _: Instant) -> Option<(LRx, LTx<'_>)> {
            let f = self.rx.pop_front()?;
            Some((LRx(f), LTx(&mut self.tx)))
        }
        fn transmit(&mut self, _: Instant) -> Option<LTx<'_>> {
            Some(LTx(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut c = DeviceCapabilities::default();
            c.medium = Medium::Ethernet;
            c.max_transmission_unit = self.ip_mtu + ETHERNET_HEADER_LEN;
            c
        }
    }

    type FrameQueue = Arc<Mutex<VecDeque<([u8; 12], Vec<u8>)>>>;

    fn loopback_pair() -> (
        SmoltcpEngine,
        FrameQueue,
        LoopbackGuestNic,
        Interface,
        SocketSet<'static>,
        SocketHandle,
    ) {
        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress(nai_protocol::GUEST_FIXED_MAC);
        let to_guest: FrameQueue = Arc::new(Mutex::new(VecDeque::new()));
        let tg = Arc::clone(&to_guest);
        let sink: GuestOffloadSink = Arc::new(move |hdr, frame| {
            tg.lock().push_back((hdr, frame));
        });

        let engine = SmoltcpEngine::new(gw_mac, sink, FramePool::new(), 1500, 256 * 1024);
        // Build a guest smoltcp stack listening on 10.0.2.15:8080 (MTU 1500 -> advertises MSS 1460).
        let mut gnic = LoopbackGuestNic {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            ip_mtu: 1500,
        };
        let mut giface = Interface::new(
            Config::new(HardwareAddress::Ethernet(guest_mac)),
            &mut gnic,
            Instant::now(),
        );
        giface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 15), 24));
        });
        let _ = giface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2));
        let mut gsockets = SocketSet::new(vec![]);
        let mut gsock = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
            smol_tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
        );
        gsock.listen(8080).unwrap();
        let gh = gsockets.add(gsock);

        (engine, to_guest, gnic, giface, gsockets, gh)
    }

    #[tokio::test]
    async fn inbound_download_resets_only_after_reader_drops() {
        use tokio::io::AsyncReadExt;
        let (mut engine, to_guest, mut nic, mut iface, mut sockets, handle) = loopback_pair();
        let mut host = engine
            .connect_inbound(8080, Arc::new(Notify::new()))
            .unwrap();
        host.shutdown().await.unwrap();
        let mut tmp = vec![0u8; 65536];
        let mut pump = |sockets: &mut SocketSet<'_>| {
            for _ in 0..12 {
                engine.poll_and_pump(&mut tmp);
                while let Some((_, frame)) = to_guest.lock().pop_front() {
                    nic.rx.push_back(frame);
                }
                iface.poll(Instant::now(), &mut nic, sockets);
                while let Some(frame) = nic.tx.pop_front() {
                    engine.push_guest_frame(frame);
                }
            }
        };
        pump(&mut sockets);
        let guest = sockets.get_mut::<smol_tcp::Socket>(handle);
        assert_eq!(guest.state(), smol_tcp::State::CloseWait);
        guest.set_nagle_enabled(false);
        guest.send_slice(b"a").unwrap();
        pump(&mut sockets);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), host.read_u8())
                .await
                .unwrap()
                .unwrap(),
            b'a'
        );
        drop(host);
        sockets
            .get_mut::<smol_tcp::Socket>(handle)
            .send_slice(b"b")
            .unwrap();
        pump(&mut sockets);
        assert_eq!(
            sockets.get::<smol_tcp::Socket>(handle).state(),
            smol_tcp::State::Closed
        );
    }

    #[test]
    fn idle_poll_backoff_ends_with_the_first_tcp_bridge() {
        let mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let sink: GuestOffloadSink = Arc::new(|_, _| {});
        let mut engine = SmoltcpEngine::new(mac, sink, FramePool::new(), 1500, 256 * 1024);
        assert_eq!(engine.poll_delay(), Duration::from_millis(500));
        let _io = engine
            .connect_inbound(8080, Arc::new(Notify::new()))
            .unwrap();
        assert!(engine.poll_delay() <= Duration::from_millis(50));
    }

    #[tokio::test]
    async fn set_offload_caps_rebuilds_smoltcp_interface_and_emits_real_tso4_super_frames() {
        let (mut engine, to_guest, mut gnic, mut giface, mut gsockets, gh) = loopback_pair();
        assert_eq!(engine.telemetry().engine_mtu.load(Ordering::Relaxed), 1500);

        engine.set_offload_caps(NetOffloadCaps {
            csum: true,
            guest_csum: true,
            mtu: 1500,
            guest_tso4: true,
            host_tso4: true,
        });

        // Initiate host->guest connection and push 64 KiB through BridgeIo.
        let notify = Arc::new(Notify::new());
        let mut io = engine.connect_inbound(8080, notify).unwrap();
        let writer = tokio::spawn(async move {
            let payload = vec![0x5au8; 64 * 1024];
            io.write_all(&payload).await.unwrap();
            io.shutdown().await.unwrap();
        });

        let mut tmp = vec![0u8; 65536];
        let mut saw_tso_hdr = false;
        let mut saw_non_tso_csum_hdr = false;

        for _ in 0..80 {
            tokio::task::yield_now().await;
            engine.poll_and_pump(&mut tmp);
            while let Some((hdr, mut frame)) = to_guest.lock().pop_front() {
                if hdr[1] == VIRTIO_NET_HDR_GSO_TCPV4 {
                    assert_eq!(
                        hdr[0] & VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        VIRTIO_NET_HDR_F_NEEDS_CSUM
                    );
                    assert!(
                        frame.len() > 1514,
                        "TSO4 super-frame should exceed 1514B, got {}",
                        frame.len()
                    );
                    saw_tso_hdr = true;
                    // For loopback guest smoltcp (which expects normal frames), verify header is
                    // valid then stop once we proved TSO4 emission!
                    continue;
                }
                if (hdr[0] & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
                    saw_non_tso_csum_hdr = true;
                    complete_virtio_tx_checksum(hdr, &mut frame);
                }
                gnic.rx.push_back(frame);
            }
            let _ = giface.poll(Instant::now(), &mut gnic, &mut gsockets);
            while let Some(f) = gnic.tx.pop_front() {
                engine.push_guest_frame(f);
            }
            let _ = gsockets.get_mut::<smol_tcp::Socket>(gh);
            if saw_tso_hdr {
                break;
            }
        }
        writer.abort();

        assert!(
            saw_non_tso_csum_hdr,
            "SYN/control frames must carry VirtIO CSUM hdr"
        );
        assert!(
            saw_tso_hdr,
            "smoltcp 0.14 MUST emit real TSO4 super-frames after set_offload_caps rebuilds Interface"
        );
        assert!(engine.telemetry().tso4_super_frames.load(Ordering::Relaxed) > 0);

        // Also verify upgrading to 16384 MTU actually updates smoltcp's internal `ip_mtu()`.
        engine.set_offload_caps(NetOffloadCaps {
            csum: true,
            guest_csum: true,
            mtu: 16384,
            guest_tso4: true,
            host_tso4: true,
        });
        assert_eq!(engine.telemetry().engine_mtu.load(Ordering::Relaxed), 16384);
    }
}
