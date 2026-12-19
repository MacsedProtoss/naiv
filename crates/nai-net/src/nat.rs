//! Per-VM `smoltcp` userspace NAT (`10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`)
//! plus internal `vm-<id>.dial.sock` (`DIAL tcp <port>\n` -> `OK\n`).

use anyhow::{bail, ensure, Context, Result};
use nai_devices::NetFrameChannel;
use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr,
    IpListenEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket, UdpPacket,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket, UnixListener, UnixStream};

/// Virtual Ethernet device bridging `VirtioNet` (`NetFrameChannel`) into `smoltcp`.
#[derive(Default)]
struct SharedQueues {
    from_guest: VecDeque<Vec<u8>>,
    to_guest: VecDeque<Vec<u8>>,
}

struct VirtualNic {
    queues: Arc<Mutex<SharedQueues>>,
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

struct NicTxToken(Arc<Mutex<SharedQueues>>);
impl TxToken for NicTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.lock().to_guest.push_back(buf);
        r
    }
}

impl Device for VirtualNic {
    type RxToken<'a> = NicRxToken where Self: 'a;
    type TxToken<'a> = NicTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.queues.lock().from_guest.pop_front()?;
        Some((NicRxToken(frame), NicTxToken(Arc::clone(&self.queues))))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(NicTxToken(Arc::clone(&self.queues)))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1500;
        caps
    }
}

/// Inbound dial command sent from `vm-<id>.dial.sock` handler into the `smoltcp` NAT loop.
struct InboundDialReq {
    guest_port: u16,
    client_stream: UnixStream,
}

/// Per-VM userspace NAT engine exposing `NetFrameChannel` to `VirtioNet` and
/// hosting the internal `vm-<id>.dial.sock` for `nai-manager` proxy / `nai tunnel`.
pub struct VmUserspaceNat {
    queues: Arc<Mutex<SharedQueues>>,
    dial_sock_path: PathBuf,
    /// Optional local TCP loopback target used in mock/test mode when no guest kernel is running.
    loopback_override: Arc<Mutex<HashMap<u16, SocketAddr>>>,
    /// Optional callback invoked on external `DIAL` connections (`exec`, `cp`, `proxy`, port-forwards)
    /// so `nai-vmm`'s memory reclaim controller can trigger proactive balloon deflate.
    on_dial_activity: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

impl VmUserspaceNat {
    pub fn new(dial_sock_path: impl AsRef<Path>) -> Arc<Self> {
        Arc::new(Self {
            queues: Arc::new(Mutex::new(SharedQueues::default())),
            dial_sock_path: dial_sock_path.as_ref().to_path_buf(),
            loopback_override: Arc::new(Mutex::new(HashMap::new())),
            on_dial_activity: Arc::new(Mutex::new(None)),
        })
    }

    pub fn set_on_dial_activity(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.on_dial_activity.lock() = Some(cb);
    }

    pub fn dial_sock_path(&self) -> &Path {
        &self.dial_sock_path
    }

    /// Register a host loopback override for a guest port (useful for automated proxy/tunnel tests).
    pub fn register_loopback_override(&self, guest_port: u16, target: SocketAddr) {
        self.loopback_override.lock().insert(guest_port, target);
    }

    /// Spawn the background `smoltcp` polling + `DIAL tcp <port>` listener task on Tokio.
    pub fn spawn(self: &Arc<Self>) -> Result<tokio::task::JoinHandle<()>> {
        if self.dial_sock_path.exists() {
            let _ = std::fs::remove_file(&self.dial_sock_path);
        }
        if let Some(parent) = self.dial_sock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(&self.dial_sock_path).with_context(|| {
            format!("bind internal dial socket {}", self.dial_sock_path.display())
        })?;
        let nat = Arc::clone(self);
        let (dial_tx, mut dial_rx) = tokio::sync::mpsc::channel::<InboundDialReq>(128);

        // Task 1: accept `DIAL tcp <port>\n` on `vm-<id>.dial.sock`
        let overrides = Arc::clone(&nat.loopback_override);
        let on_activity = Arc::clone(&nat.on_dial_activity);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = dial_tx.clone();
                let ov = Arc::clone(&overrides);
                let act = Arc::clone(&on_activity);
                tokio::spawn(async move {
                    if let Err(e) = handle_dial_client(stream, tx, ov, act).await {
                        tracing::debug!(error = %e, "dial socket client ended");
                    }
                });
            }
        });

        // Task 2: smoltcp interface polling + DHCP + outbound UDP/DNS + outbound TCP NAT + inbound DIAL
        let queues = Arc::clone(&nat.queues);
        let handle = tokio::spawn(async move {
            let mut nic = VirtualNic {
                queues: Arc::clone(&queues),
            };
            let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
            let cfg = Config::new(HardwareAddress::Ethernet(gw_mac));
            let mut iface = Interface::new(cfg, &mut nic, Instant::now());
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24));
                let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 2, 3), 24));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2));
            iface.set_any_ip(true);

            let mut sockets = SocketSet::new(vec![]);
            let mut active_bridges: Vec<(smoltcp::iface::SocketHandle, UnixStream)> = Vec::new();
            let mut outbound_pending: HashMap<smoltcp::iface::SocketHandle, (Ipv4Addr, u16, u16)> =
                HashMap::new();
            let mut outbound_seen_flows: HashSet<(Ipv4Addr, u16, u16)> = HashSet::new();
            let mut outbound_bridges: Vec<(
                smoltcp::iface::SocketHandle,
                (Ipv4Addr, u16, u16),
                TcpStream,
            )> = Vec::new();
            let (out_tx, mut out_rx) =
                tokio::sync::mpsc::channel::<(smoltcp::iface::SocketHandle, Option<TcpStream>)>(256);

            let mut next_ephemeral_port: u16 = 40000;
            let mut tmp_buf = vec![0u8; 16384];

            let mut tick = tokio::time::interval(std::time::Duration::from_millis(2));
            loop {
                tick.tick().await;

                // Intercept DHCP, outbound UDP/DNS, and outbound TCP SYN frames from guest
                {
                    let mut q = queues.lock();
                    let mut remaining = VecDeque::with_capacity(q.from_guest.len());
                    while let Some(frame) = q.from_guest.pop_front() {
                        if let Some(reply) = maybe_build_dhcp_reply(&frame, gw_mac) {
                            q.to_guest.push_back(reply);
                            continue;
                        }
                        // Never let `any_ip` answer guest ARP DAD probes for its own IP (10.0.2.15)
                        if is_guest_self_arp(&frame) {
                            continue;
                        }
                        if maybe_forward_outbound_udp(&frame, gw_mac, &queues) {
                            continue;
                        }
                        if let Some((dst_ip, dst_port, src_port)) = parse_outbound_tcp_syn(&frame) {
                            let flow = (dst_ip, dst_port, src_port);
                            if !outbound_seen_flows.contains(&flow) {
                                let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65536]);
                                let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65536]);
                                let mut sock = smol_tcp::Socket::new(rx_buf, tx_buf);
                                let oct = dst_ip.octets();
                                let listen_ep = IpListenEndpoint {
                                    addr: Some(IpAddress::v4(oct[0], oct[1], oct[2], oct[3])),
                                    port: dst_port,
                                };
                                if sock.listen(listen_ep).is_ok() {
                                    tracing::debug!(%dst_ip, dst_port, src_port, "outbound TCP SYN intercepted");
                                    let h = sockets.add(sock);
                                    outbound_seen_flows.insert(flow);
                                    outbound_pending.insert(h, flow);
                                    let target_ip = if dst_ip == Ipv4Addr::new(10, 0, 2, 2) {
                                        Ipv4Addr::LOCALHOST
                                    } else {
                                        dst_ip
                                    };
                                    let tx_done = out_tx.clone();
                                    tokio::spawn(async move {
                                        let target = SocketAddr::V4(SocketAddrV4::new(
                                            target_ip, dst_port,
                                        ));
                                        let res = tokio::time::timeout(
                                            std::time::Duration::from_secs(10),
                                            TcpStream::connect(target),
                                        )
                                        .await;
                                        let stream = match res {
                                            Ok(Ok(s)) => {
                                                tracing::debug!(%target, "outbound TCP connected");
                                                Some(s)
                                            }
                                            Ok(Err(e)) => {
                                                tracing::debug!(%target, error = %e, "outbound TCP connect error");
                                                None
                                            }
                                            Err(_) => {
                                                tracing::debug!(%target, "outbound TCP connect timeout");
                                                None
                                            }
                                        };
                                        let _ = tx_done.send((h, stream)).await;
                                    });
                                }
                            }
                        }
                        remaining.push_back(frame);
                    }
                    q.from_guest = remaining;
                }

                // Collect completed outbound host TCP connections
                while let Ok((h, maybe_stream)) = out_rx.try_recv() {
                    if let Some(flow) = outbound_pending.remove(&h) {
                        match maybe_stream {
                            Some(stream) => outbound_bridges.push((h, flow, stream)),
                            None => {
                                outbound_seen_flows.remove(&flow);
                                sockets.remove(h);
                            }
                        }
                    }
                }

                // Accept new inbound DIAL requests into smoltcp TCP sockets connecting to 10.0.2.15:<port>
                while let Ok(req) = dial_rx.try_recv() {
                    let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65536]);
                    let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65536]);
                    let mut sock = smol_tcp::Socket::new(rx_buf, tx_buf);
                    let local_port = next_ephemeral_port;
                    next_ephemeral_port = if next_ephemeral_port >= 60000 {
                        40000
                    } else {
                        next_ephemeral_port + 1
                    };
                    if sock
                        .connect(
                            iface.context(),
                            (Ipv4Address::new(10, 0, 2, 15), req.guest_port),
                            local_port,
                        )
                        .is_ok()
                    {
                        let h = sockets.add(sock);
                        active_bridges.push((h, req.client_stream));
                    }
                }

                iface.poll(Instant::now(), &mut nic, &mut sockets);

                // Pump bytes between inbound UnixStream <-> smoltcp TCP sockets
                let mut keep = Vec::with_capacity(active_bridges.len());
                for (h, mut unix) in active_bridges {
                    let sock = sockets.get_mut::<smol_tcp::Socket>(h);
                    let mut alive = sock.is_open();
                    if sock.can_recv() {
                        if let Ok(n) = sock.recv_slice(&mut tmp_buf) {
                            if n > 0 && unix.write_all(&tmp_buf[..n]).await.is_err() {
                                alive = false;
                            }
                        }
                    }
                    if sock.can_send() {
                        let avail = sock
                            .send_capacity()
                            .saturating_sub(sock.send_queue())
                            .min(tmp_buf.len());
                        if avail > 0 {
                            match unix.try_read(&mut tmp_buf[..avail]) {
                                Ok(0) => {
                                    // Half-close TX toward guest (sends FIN) while keeping RX open
                                    // so protocols like `cp_upload` can read the completion reply.
                                    sock.close();
                                }
                                Ok(n) => {
                                    let _ = sock.send_slice(&tmp_buf[..n]);
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(_) => alive = false,
                            }
                        }
                    }
                    if alive && sock.state() != smol_tcp::State::Closed {
                        keep.push((h, unix));
                    } else {
                        sockets.remove(h);
                    }
                }
                active_bridges = keep;

                // Pump bytes between outbound host TcpStream <-> smoltcp TCP sockets
                let mut keep_out = Vec::with_capacity(outbound_bridges.len());
                for (h, flow, mut tcp) in outbound_bridges {
                    let sock = sockets.get_mut::<smol_tcp::Socket>(h);
                    let mut alive = sock.is_open();
                    if sock.can_recv() {
                        if let Ok(n) = sock.recv_slice(&mut tmp_buf) {
                            if n > 0 && tcp.write_all(&tmp_buf[..n]).await.is_err() {
                                alive = false;
                            }
                        }
                    }
                    if sock.can_send() {
                        let avail = sock
                            .send_capacity()
                            .saturating_sub(sock.send_queue())
                            .min(tmp_buf.len());
                        if avail > 0 {
                            match tcp.try_read(&mut tmp_buf[..avail]) {
                                Ok(0) => {
                                    sock.close();
                                }
                                Ok(n) => {
                                    let _ = sock.send_slice(&tmp_buf[..n]);
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(_) => alive = false,
                            }
                        }
                    }
                    if alive && sock.state() != smol_tcp::State::Closed {
                        keep_out.push((h, flow, tcp));
                    } else {
                        outbound_seen_flows.remove(&flow);
                        sockets.remove(h);
                    }
                }
                outbound_bridges = keep_out;
            }
        });

        Ok(handle)
    }
}

impl NetFrameChannel for VmUserspaceNat {
    fn send_from_guest(&self, frame: &[u8]) {
        self.queues.lock().from_guest.push_back(frame.to_vec());
    }

    fn recv_for_guest(&self) -> Option<Vec<u8>> {
        self.queues.lock().to_guest.pop_front()
    }
}

async fn handle_dial_client(
    stream: UnixStream,
    dial_tx: tokio::sync::mpsc::Sender<InboundDialReq>,
    overrides: Arc<Mutex<HashMap<u16, SocketAddr>>>,
    on_activity: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    let is_quiet = parts.len() == 3 && parts[0] == "DIAL_QUIET" && parts[1] == "tcp";
    if parts.len() != 3 || (!is_quiet && parts[0] != "DIAL") || parts[1] != "tcp" {
        let mut s = reader.into_inner();
        let _ = s.write_all(b"ERR invalid command\n").await;
        bail!("invalid dial command: {line:?}");
    }
    if !is_quiet {
        let cb = on_activity.lock().clone();
        if let Some(cb) = cb {
            cb();
        }
    }
    let port: u16 = parts[2].parse().context("invalid port")?;
    let mut s = reader.into_inner();

    // Check loopback override (for test/mock backends)
    let override_addr = overrides.lock().get(&port).copied();
    if let Some(addr) = override_addr {
        match TcpStream::connect(addr).await {
            Ok(mut upstream) => {
                s.write_all(b"OK\n").await?;
                let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                return Ok(());
            }
            Err(e) => {
                let _ = s.write_all(format!("ERR {e}\n").as_bytes()).await;
                return Err(e.into());
            }
        }
    }

    s.write_all(b"OK\n").await?;
    dial_tx
        .send(InboundDialReq {
            guest_port: port,
            client_stream: s,
        })
        .await
        .map_err(|_| anyhow::anyhow!("NAT loop closed"))?;
    Ok(())
}

/// Dial a guest TCP port via internal `vm-<id>.dial.sock` (`DIAL tcp <port>\n` -> `OK\n`).
pub async fn dial_guest_tcp(dial_sock_path: &Path, guest_port: u16) -> Result<UnixStream> {
    dial_guest_tcp_with_cmd(dial_sock_path, guest_port, "DIAL").await
}

/// Dial a guest TCP port quietly without triggering VM activity hints (used by internal VMM
/// telemetry pollers such as `ActiveBalloonController` querying `nai-agent` `mem_stats`).
pub async fn dial_guest_tcp_quiet(dial_sock_path: &Path, guest_port: u16) -> Result<UnixStream> {
    dial_guest_tcp_with_cmd(dial_sock_path, guest_port, "DIAL_QUIET").await
}

async fn dial_guest_tcp_with_cmd(
    dial_sock_path: &Path,
    guest_port: u16,
    cmd: &str,
) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(dial_sock_path)
        .await
        .with_context(|| format!("connect dial socket {}", dial_sock_path.display()))?;
    stream
        .write_all(format!("{cmd} tcp {guest_port}\n").as_bytes())
        .await?;
    let mut resp = Vec::new();
    let mut byte = [0u8; 1];
    while resp.len() < 128 {
        let n = stream.read(&mut byte).await?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        resp.push(byte[0]);
    }
    let line = String::from_utf8_lossy(&resp);
    ensure!(line == "OK", "dial guest port {guest_port} failed: {line}");
    Ok(stream)
}

/// Minimal DHCPv4 responder assigning fixed `10.0.2.15/24`, gateway `10.0.2.2`, DNS `10.0.2.3`.
fn maybe_build_dhcp_reply(frame: &[u8], gw_mac: EthernetAddress) -> Option<Vec<u8>> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Udp {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.src_port() != 68 || udp.dst_port() != 67 {
        return None;
    }
    let dhcp = udp.payload();
    if dhcp.len() < 244 || dhcp[0] != 1 {
        return None;
    }
    let xid = &dhcp[4..8];
    let client_mac = &dhcp[28..34];
    // Find DHCP message type option (53)
    let mut msg_type = 1u8;
    let mut i = 240;
    while i + 2 <= dhcp.len() {
        let opt = dhcp[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        let len = dhcp[i + 1] as usize;
        if opt == 53 && len == 1 && i + 2 < dhcp.len() {
            msg_type = dhcp[i + 2];
        }
        i += 2 + len;
    }
    let reply_type = match msg_type {
        1 => 2u8, // DISCOVER -> OFFER
        3 => 5u8, // REQUEST  -> ACK
        _ => return None,
    };

    let mut bootp = vec![0u8; 300];
    bootp[0] = 2; // BOOTREPLY
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // MAC len
    bootp[4..8].copy_from_slice(xid);
    bootp[16..20].copy_from_slice(&[10, 0, 2, 15]); // yiaddr
    bootp[20..24].copy_from_slice(&[10, 0, 2, 2]);  // siaddr
    bootp[28..34].copy_from_slice(client_mac);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie
    let opts: &[u8] = &[
        53, 1, reply_type,
        54, 4, 10, 0, 2, 2,       // Server ID
        51, 4, 0, 1, 0x51, 0x80,  // Lease time 86400s
        1, 4, 255, 255, 255, 0,   // Subnet mask
        3, 4, 10, 0, 2, 2,        // Router
        6, 4, 10, 0, 2, 3,        // DNS
        255,
    ];
    bootp[240..240 + opts.len()].copy_from_slice(opts);

    let udp_len = 8 + bootp.len();
    let ip_len = 20 + udp_len;
    let mut out = vec![0u8; 14 + ip_len];
    // Ethernet header
    out[0..6].copy_from_slice(&[0xff; 6]);
    out[6..12].copy_from_slice(gw_mac.as_bytes());
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    let ip_hdr = &mut out[14..34];
    ip_hdr[0] = 0x45;
    ip_hdr[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip_hdr[8] = 64;
    ip_hdr[9] = 17; // UDP
    ip_hdr[12..16].copy_from_slice(&[10, 0, 2, 2]);
    ip_hdr[16..20].copy_from_slice(&[255, 255, 255, 255]);
    let csum = ipv4_checksum(ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    // UDP header
    let udp_hdr = &mut out[34..42];
    udp_hdr[0..2].copy_from_slice(&67u16.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&68u16.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[42..].copy_from_slice(&bootp);
    Some(out)
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn is_guest_self_arp(frame: &[u8]) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    if eth.ethertype() != EthernetProtocol::Arp {
        return false;
    }
    let payload = eth.payload();
    // Standard IPv4-over-Ethernet ARP packet is 28 bytes; target IPv4 is bytes 24..28.
    payload.len() >= 28 && payload[24..28] == [10, 0, 2, 15]
}

fn host_dns_server() -> Ipv4Addr {
    if let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                    if !ip.is_unspecified() {
                        return ip;
                    }
                }
            }
        }
    }
    Ipv4Addr::new(8, 8, 8, 8)
}

fn parse_outbound_tcp_syn(frame: &[u8]) -> Option<(Ipv4Addr, u16, u16)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let dst = Ipv4Addr::from(ip.dst_addr().octets());
    if dst == Ipv4Addr::new(10, 0, 2, 15) || dst.is_broadcast() || dst.is_multicast() {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if tcp.syn() && !tcp.ack() {
        Some((dst, tcp.dst_port(), tcp.src_port()))
    } else {
        None
    }
}

fn maybe_forward_outbound_udp(
    frame: &[u8],
    gw_mac: EthernetAddress,
    queues: &Arc<Mutex<SharedQueues>>,
) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
        return false;
    };
    if ip.next_header() != IpProtocol::Udp {
        return false;
    }
    let dst_ip = Ipv4Addr::from(ip.dst_addr().octets());
    let src_ip = Ipv4Addr::from(ip.src_addr().octets());
    if dst_ip.is_broadcast() || dst_ip.is_multicast() || dst_ip == Ipv4Addr::new(10, 0, 2, 15) {
        return false;
    }
    let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
        return false;
    };
    let src_port = udp.src_port();
    let dst_port = udp.dst_port();
    if src_port == 68 && dst_port == 67 {
        return false;
    }
    let guest_mac = eth.src_addr();
    let payload = udp.payload().to_vec();
    let upstream_ip = if dst_ip == Ipv4Addr::new(10, 0, 2, 3) && dst_port == 53 {
        host_dns_server()
    } else if dst_ip == Ipv4Addr::new(10, 0, 2, 2) {
        Ipv4Addr::LOCALHOST
    } else {
        dst_ip
    };
    let queues = Arc::clone(queues);
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            return;
        };
        let target = SocketAddr::V4(SocketAddrV4::new(upstream_ip, dst_port));
        if sock.send_to(&payload, target).await.is_err() {
            return;
        }
        let mut resp = vec![0u8; 4096];
        let Ok(Ok((n, _))) =
            tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut resp)).await
        else {
            return;
        };
        let frame = build_udp_reply_frame(
            gw_mac,
            guest_mac,
            dst_ip,
            src_ip,
            dst_port,
            src_port,
            &resp[..n],
        );
        queues.lock().to_guest.push_back(frame);
    });
    true
}

fn build_udp_reply_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut out = vec![0u8; 14 + ip_len];
    out[0..6].copy_from_slice(dst_mac.as_bytes());
    out[6..12].copy_from_slice(src_mac.as_bytes());
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip_hdr = &mut out[14..34];
    ip_hdr[0] = 0x45;
    ip_hdr[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip_hdr[8] = 64;
    ip_hdr[9] = 17; // UDP
    ip_hdr[12..16].copy_from_slice(&src_ip.octets());
    ip_hdr[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let udp_hdr = &mut out[34..42];
    udp_hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[42..].copy_from_slice(payload);
    out
}
