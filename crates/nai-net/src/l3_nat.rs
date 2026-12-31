//! Thin packet synthesis & VirtIO-Net offload helpers built directly on `smoltcp::wire`.
//!
//! All standard Ethernet / IPv4 / TCP / UDP / ICMP header serialization and RFC 1071 / pseudo-header
//! checksums delegate to `smoltcp::wire`; only project-specific logic (RFC 1624 L3 NAT incremental
//! updates, VirtIO 1.4 partial TX checksum & TSO4 header population, and guest-MTU UDP reply
//! fragmentation) lives here.

use nai_devices::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::time::Duration as SmolDuration;
use smoltcp::wire::{
    checksum, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv4DstUnreachable,
    Icmpv4Packet, Icmpv4Repr, Icmpv6DstUnreachable, Icmpv6Packet, Icmpv6Repr, IpAddress,
    IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr,
    NdiscNeighborFlags, NdiscPrefixInfoFlags, NdiscPrefixInformation, NdiscRepr, NdiscRouterFlags,
    RawHardwareAddress, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU16, Ordering};

static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

pub fn next_ipv4_id() -> u16 {
    NEXT_IP_ID.fetch_add(1, Ordering::Relaxed)
}

#[inline]
fn to_smol_v4(ip: Ipv4Addr) -> Ipv4Address {
    Ipv4Address::from_octets(ip.octets())
}

#[inline]
fn to_smol_v6(ip: Ipv6Addr) -> Ipv6Address {
    Ipv6Address::from_octets(ip.octets())
}

/// RFC 1624 incremental checksum update when replacing a 4-byte IPv4 address (`old_ip` -> `new_ip`).
pub fn rfc1624_update_ipv4(old_csum: u16, old_ip: Ipv4Addr, new_ip: Ipv4Addr) -> u16 {
    let o = old_ip.octets();
    let n = new_ip.octets();
    let mut sum = (!old_csum) as u32;
    sum += (!u16::from_be_bytes([o[0], o[1]])) as u32;
    sum += (!u16::from_be_bytes([o[2], o[3]])) as u32;
    sum += u16::from_be_bytes([n[0], n[1]]) as u32;
    sum += u16::from_be_bytes([n[2], n[3]]) as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Complete a partial VirtIO-Net TX checksum in-place when `VIRTIO_NET_HDR_F_NEEDS_CSUM` is set.
///
/// Returns `true` when a partial checksum was completed.
pub fn complete_virtio_tx_checksum(hdr: [u8; 12], frame: &mut [u8]) -> bool {
    if (hdr[0] & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0 {
        return false;
    }
    let csum_start = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    let csum_offset = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
    let csum_pos = csum_start.saturating_add(csum_offset);
    if csum_start >= frame.len() || csum_pos + 2 > frame.len() {
        return false;
    }
    let csum = !checksum::data(&frame[csum_start..]);
    let is_udp = EthernetFrame::new_checked(&*frame)
        .ok()
        .is_some_and(|e| match e.ethertype() {
            EthernetProtocol::Ipv4 => Ipv4Packet::new_checked(e.payload())
                .ok()
                .is_some_and(|ip| ip.next_header() == IpProtocol::Udp),
            EthernetProtocol::Ipv6 => parse_ipv6_transport(e.payload())
                .is_some_and(|(proto, _, _)| proto == IpProtocol::Udp),
            _ => false,
        });
    let final_csum = if is_udp && csum == 0 { 0xffff } else { csum };
    frame[csum_pos..csum_pos + 2].copy_from_slice(&final_csum.to_be_bytes());
    true
}

/// Walk an IPv6 header and up to 8 standard extension headers (Hop-by-Hop, Routing, Destination
/// Options) to locate the L4 transport header. Returns `(next_header, payload_offset, is_fragmented)`.
pub fn parse_ipv6_transport(ipv6_bytes: &[u8]) -> Option<(IpProtocol, usize, bool)> {
    let ip = Ipv6Packet::new_checked(ipv6_bytes).ok()?;
    let payload_end = 40usize.saturating_add(ip.payload_len() as usize);
    if payload_end > ipv6_bytes.len() {
        return None;
    }
    let mut next = ip.next_header();
    let mut offset = 40usize;
    let mut fragmented = false;
    for _ in 0..8 {
        match u8::from(next) {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 8 > payload_end {
                    return None;
                }
                let ext_next = IpProtocol::from(ipv6_bytes[offset]);
                let ext_len = (ipv6_bytes[offset + 1] as usize + 1) * 8;
                if offset + ext_len > payload_end {
                    return None;
                }
                offset += ext_len;
                next = ext_next;
            }
            // Fragment Header (44): mark fragmented so callers fail-closed on policy bypasses.
            44 => {
                if offset + 8 > payload_end {
                    return None;
                }
                fragmented = true;
                let ext_next = IpProtocol::from(ipv6_bytes[offset]);
                offset += 8;
                next = ext_next;
                break;
            }
            _ => break,
        }
    }
    Some((next, offset, fragmented))
}

/// Populate IPv4/IPv6 + VirtIO 1.4 partial checksum offload metadata (`VIRTIO_NET_HDR_F_NEEDS_CSUM`)
/// for a non-TSO packet emitted by `smoltcp` while `ChecksumCapabilities::ignored()` is active
/// (required by `smoltcp 0.14` whenever `segmentation-offload` is enabled).
pub fn prepare_virtio_csum_hdr(frame: &mut [u8]) -> [u8; 12] {
    let mut hdr = [0u8; 12];
    let Ok(mut eth) = EthernetFrame::new_checked(frame) else {
        return hdr;
    };
    match eth.ethertype() {
        EthernetProtocol::Ipv4 => {
            let Ok(mut ip) = Ipv4Packet::new_checked(eth.payload_mut()) else {
                return hdr;
            };
            let ihl = ip.header_len() as usize;
            let src = ip.src_addr();
            let dst = ip.dst_addr();
            let proto = ip.next_header();
            let total_len = ip.total_len() as usize;
            let l4_len = total_len.saturating_sub(ihl);
            ip.fill_checksum();

            match proto {
                IpProtocol::Tcp => {
                    if let Ok(mut tcp) = TcpPacket::new_checked(ip.payload_mut()) {
                        let pseudo =
                            checksum::pseudo_header_v4(&src, &dst, IpProtocol::Tcp, l4_len as u32);
                        tcp.set_checksum(pseudo);
                        let csum_start = (14 + ihl) as u16;
                        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                        hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
                        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
                    }
                }
                IpProtocol::Udp => {
                    if let Ok(mut udp) = UdpPacket::new_checked(ip.payload_mut()) {
                        let pseudo =
                            checksum::pseudo_header_v4(&src, &dst, IpProtocol::Udp, l4_len as u32);
                        udp.set_checksum(pseudo);
                        let csum_start = (14 + ihl) as u16;
                        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                        hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
                        hdr[8..10].copy_from_slice(&6u16.to_le_bytes());
                    }
                }
                IpProtocol::Icmp => {
                    if let Ok(mut icmp) = Icmpv4Packet::new_checked(ip.payload_mut()) {
                        icmp.fill_checksum();
                    }
                }
                _ => {}
            }
        }
        EthernetProtocol::Ipv6 => {
            let Ok(mut ip6) = Ipv6Packet::new_checked(eth.payload_mut()) else {
                return hdr;
            };
            let src = ip6.src_addr();
            let dst = ip6.dst_addr();
            let proto = ip6.next_header();
            let l4_len = ip6.payload_len() as usize;
            let csum_start = (14 + 40) as u16;
            match proto {
                IpProtocol::Tcp => {
                    if let Ok(mut tcp) = TcpPacket::new_checked(ip6.payload_mut()) {
                        let pseudo =
                            checksum::pseudo_header_v6(&src, &dst, IpProtocol::Tcp, l4_len as u32);
                        tcp.set_checksum(pseudo);
                        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                        hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
                        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
                    }
                }
                IpProtocol::Udp => {
                    if let Ok(mut udp) = UdpPacket::new_checked(ip6.payload_mut()) {
                        let pseudo =
                            checksum::pseudo_header_v6(&src, &dst, IpProtocol::Udp, l4_len as u32);
                        udp.set_checksum(pseudo);
                        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                        hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
                        hdr[8..10].copy_from_slice(&6u16.to_le_bytes());
                    }
                }
                IpProtocol::Icmpv6 => {
                    if let Ok(mut icmp6) = Icmpv6Packet::new_checked(ip6.payload_mut()) {
                        icmp6.fill_checksum(&src, &dst);
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
    hdr
}

/// Populate a VirtIO 1.4 `virtio_net_hdr_v1` for an outbound IPv4 TCP TSO4 super-frame emitted by
/// `smoltcp 0.14` (`PacketMeta::segmentation_offload_size = Some(gso_size)`).
///
/// Also writes the VirtIO-required TCP pseudo-header seed (with length = 0 per VirtIO 1.4 §5.1.6.2)
/// into the TCP checksum field and fills the IPv4 header checksum.
pub fn prepare_virtio_tso4_hdr(frame: &mut [u8], gso_size: u16) -> [u8; 12] {
    let mut hdr = [0u8; 12];
    let Ok(mut eth) = EthernetFrame::new_checked(frame) else {
        return hdr;
    };
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return hdr;
    }
    let Ok(mut ip) = Ipv4Packet::new_checked(eth.payload_mut()) else {
        return hdr;
    };
    if ip.next_header() != IpProtocol::Tcp {
        return hdr;
    }
    let ihl = ip.header_len() as usize;
    let src = ip.src_addr();
    let dst = ip.dst_addr();
    ip.fill_checksum();
    let Ok(mut tcp) = TcpPacket::new_checked(ip.payload_mut()) else {
        return hdr;
    };
    let tcp_hdr_len = tcp.header_len() as usize;
    // VirtIO TSO4 requires TCP checksum field to hold un-complemented pseudo-header sum (len = 0).
    let pseudo_seed = checksum::pseudo_header_v4(&src, &dst, IpProtocol::Tcp, 0);
    tcp.set_checksum(pseudo_seed);

    let csum_start = (14 + ihl) as u16;
    let hdr_len = (14 + ihl + tcp_hdr_len) as u16;
    hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
    hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
    hdr[2..4].copy_from_slice(&hdr_len.to_le_bytes());
    hdr[4..6].copy_from_slice(&gso_size.to_le_bytes());
    hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
    hdr[8..10].copy_from_slice(&16u16.to_le_bytes()); // TCP checksum field offset
    hdr
}

/// Synthesize a standard TCP `RST+ACK` Ethernet frame using `smoltcp::wire` so denied or refused
/// outbound SYNs fail fast with `ECONNREFUSED`.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_rst_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    guest_syn_seq: u32,
) -> Vec<u8> {
    let src_v4 = to_smol_v4(src_ip);
    let dst_v4 = to_smol_v4(dst_ip);
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Rst,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(guest_syn_seq.wrapping_add(1) as i32)),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let ip_repr = Ipv4Repr {
        src_addr: src_v4,
        dst_addr: dst_v4,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };

    let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + tcp_repr.buffer_len()];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    ip_pkt.set_ident(next_ipv4_id());
    ip_pkt.set_dont_frag(true);
    ip_pkt.fill_checksum();
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp_repr.emit(
        &mut tcp_pkt,
        &IpAddress::Ipv4(src_v4),
        &IpAddress::Ipv4(dst_v4),
        &ChecksumCapabilities::default(),
    );
    out
}

/// Synthesize an ICMPv4 Destination Unreachable Ethernet frame using `smoltcp::wire`:
/// - `code = 4`: `Fragmentation Needed and DF Set` with RFC 1191 `next_hop_mtu` (e.g. 1500 for PMTUD)
/// - `code = 13`: `Communication Administratively Prohibited` (policy denial)
pub fn build_icmp_dest_unreachable(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    router_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    code: u8,
    next_hop_mtu: u16,
    orig_ipv4_packet: &[u8],
) -> Vec<u8> {
    let orig_ihl = Ipv4Packet::new_checked(orig_ipv4_packet)
        .map(|p| p.header_len() as usize)
        .unwrap_or(20)
        .max(20);
    let quote_len = orig_ipv4_packet.len().min(orig_ihl + 8);
    let quote = &orig_ipv4_packet[..quote_len];

    let icmp_len = 8 + quote_len;
    let ip_repr = Ipv4Repr {
        src_addr: to_smol_v4(router_ip),
        dst_addr: to_smol_v4(dst_ip),
        next_header: IpProtocol::Icmp,
        payload_len: icmp_len,
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };

    let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + icmp_len];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    ip_pkt.set_ident(next_ipv4_id());
    ip_pkt.fill_checksum();

    let mut icmp_pkt = Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
    if code == 13 && next_hop_mtu == 0 {
        let repr = Icmpv4Repr::DstUnreachable {
            reason: Icmpv4DstUnreachable::HostProhibited,
            header: Ipv4Packet::new_checked(orig_ipv4_packet)
                .and_then(|p| Ipv4Repr::parse(&p, &ChecksumCapabilities::ignored()))
                .unwrap_or(Ipv4Repr {
                    src_addr: to_smol_v4(dst_ip),
                    dst_addr: to_smol_v4(router_ip),
                    next_header: IpProtocol::Icmp,
                    payload_len: 8,
                    hop_limit: 64,
                }),
            data: quote.get(orig_ihl..).unwrap_or(&[]),
        };
        if repr.buffer_len() == icmp_len {
            repr.emit(&mut icmp_pkt, &ChecksumCapabilities::default());
            icmp_pkt.set_msg_code(13);
            icmp_pkt.fill_checksum();
            return out;
        }
    }

    icmp_pkt.set_msg_type(smoltcp::wire::Icmpv4Message::DstUnreachable);
    icmp_pkt.set_msg_code(code);
    icmp_pkt.data_mut()[..quote_len].copy_from_slice(quote);
    // RFC 1191: bytes 6..8 of ICMP Destination Unreachable carry Next-Hop MTU for Code 4.
    let raw_icmp = icmp_pkt.into_inner();
    raw_icmp[4..6].copy_from_slice(&0u16.to_be_bytes());
    raw_icmp[6..8].copy_from_slice(&next_hop_mtu.to_be_bytes());
    let mut icmp_pkt = Icmpv4Packet::new_unchecked(raw_icmp);
    icmp_pkt.fill_checksum();
    out
}

/// Synthesize an ICMPv4 Echo Reply Ethernet frame using `smoltcp::wire::Icmpv4Repr::EchoReply`.
#[allow(clippy::too_many_arguments)]
pub fn build_icmp_echo_reply(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    icmp_id: u16,
    icmp_seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_repr = Icmpv4Repr::EchoReply {
        ident: icmp_id,
        seq_no: icmp_seq,
        data: payload,
    };
    let ip_repr = Ipv4Repr {
        src_addr: to_smol_v4(src_ip),
        dst_addr: to_smol_v4(dst_ip),
        next_header: IpProtocol::Icmp,
        payload_len: icmp_repr.buffer_len(),
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };

    let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + icmp_repr.buffer_len()];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    ip_pkt.set_ident(next_ipv4_id());
    ip_pkt.fill_checksum();
    let mut icmp_pkt = Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
    icmp_repr.emit(&mut icmp_pkt, &ChecksumCapabilities::default());
    out
}

/// Build one or more Ethernet/IPv4/UDP frames via `smoltcp::wire`, automatically IPv4-fragmenting
/// large replies that exceed `mtu` using `Ipv4Packet::set_frag_offset` / `set_more_frags`.
#[allow(clippy::too_many_arguments)]
pub fn build_udp_reply_frames(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    mtu: usize,
) -> Vec<Vec<u8>> {
    let src_v4 = to_smol_v4(src_ip);
    let dst_v4 = to_smol_v4(dst_ip);
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    let mut udp_seg = vec![0u8; udp_len];
    let mut udp_pkt = UdpPacket::new_unchecked(&mut udp_seg);
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(src_v4),
        &IpAddress::Ipv4(dst_v4),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );

    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };
    let max_ip_payload = mtu.saturating_sub(20).max(8);
    let ip_id = next_ipv4_id();

    if udp_seg.len() <= max_ip_payload {
        let ip_repr = Ipv4Repr {
            src_addr: src_v4,
            dst_addr: dst_v4,
            next_header: IpProtocol::Udp,
            payload_len: udp_seg.len(),
            hop_limit: 64,
        };
        let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + udp_seg.len()];
        let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
        eth_repr.emit(&mut eth_frame);
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
        ip_pkt.set_ident(ip_id);
        ip_pkt.fill_checksum();
        ip_pkt.payload_mut().copy_from_slice(&udp_seg);
        return vec![out];
    }

    // Fragment into 8-byte aligned IPv4 fragments using `smoltcp::wire::Ipv4Packet`.
    let frag_payload_cap = (max_ip_payload / 8) * 8;
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < udp_seg.len() {
        let chunk_len = (udp_seg.len() - offset).min(frag_payload_cap);
        let more_frags = offset + chunk_len < udp_seg.len();
        let ip_repr = Ipv4Repr {
            src_addr: src_v4,
            dst_addr: dst_v4,
            next_header: IpProtocol::Udp,
            payload_len: chunk_len,
            hop_limit: 64,
        };
        let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + chunk_len];
        let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
        eth_repr.emit(&mut eth_frame);
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
        ip_pkt.set_ident(ip_id);
        ip_pkt.set_dont_frag(false);
        ip_pkt.set_more_frags(more_frags);
        ip_pkt.set_frag_offset(offset as u16);
        ip_pkt.fill_checksum();
        ip_pkt
            .payload_mut()
            .copy_from_slice(&udp_seg[offset..offset + chunk_len]);
        frames.push(out);
        offset += chunk_len;
    }
    frames
}

/// Synthesize a standard IPv6 TCP `RST+ACK` Ethernet frame using `smoltcp::wire`.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_rst_v6_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    guest_syn_seq: u32,
) -> Vec<u8> {
    let src_v6 = to_smol_v6(src_ip);
    let dst_v6 = to_smol_v6(dst_ip);
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Rst,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(guest_syn_seq.wrapping_add(1) as i32)),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let ip_repr = Ipv6Repr {
        src_addr: src_v6,
        dst_addr: dst_v6,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv6,
    };

    let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + tcp_repr.buffer_len()];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv6Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt);
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp_repr.emit(
        &mut tcp_pkt,
        &IpAddress::Ipv6(src_v6),
        &IpAddress::Ipv6(dst_v6),
        &ChecksumCapabilities::default(),
    );
    out
}

fn emit_icmpv6_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    hop_limit: u8,
    repr: Icmpv6Repr<'_>,
) -> Vec<u8> {
    let src_v6 = to_smol_v6(src_ip);
    let dst_v6 = to_smol_v6(dst_ip);
    let ip_repr = Ipv6Repr {
        src_addr: src_v6,
        dst_addr: dst_v6,
        next_header: IpProtocol::Icmpv6,
        payload_len: repr.buffer_len(),
        hop_limit,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv6,
    };
    let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + repr.buffer_len()];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv6Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt);
    let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
    repr.emit(
        &src_v6,
        &dst_v6,
        &mut icmp_pkt,
        &ChecksumCapabilities::default(),
    );
    out
}

/// Synthesize an ICMPv6 Echo Reply Ethernet frame using `smoltcp::wire::Icmpv6Repr::EchoReply`.
#[allow(clippy::too_many_arguments)]
pub fn build_icmpv6_echo_reply(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    icmp_id: u16,
    icmp_seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    emit_icmpv6_frame(
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        64,
        Icmpv6Repr::EchoReply {
            ident: icmp_id,
            seq_no: icmp_seq,
            data: payload,
        },
    )
}

/// Parse the fixed 40-byte IPv6 header from a potentially truncated packet quote (such as the
/// 104-byte prefix retained by `UdpConntrack` for ICMPv6 `Packet Too Big` / `Dst Unreachable`).
fn parse_ipv6_header_from_prefix(raw: &[u8]) -> Option<Ipv6Repr> {
    if raw.len() < 40 || (raw[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let next_header = IpProtocol::from(raw[6]);
    let hop_limit = raw[7];
    let src_octets: [u8; 16] = raw[8..24].try_into().ok()?;
    let dst_octets: [u8; 16] = raw[24..40].try_into().ok()?;
    Some(Ipv6Repr {
        src_addr: Ipv6Address::from_octets(src_octets),
        dst_addr: Ipv6Address::from_octets(dst_octets),
        next_header,
        payload_len,
        hop_limit,
    })
}

/// Synthesize an ICMPv6 Destination Unreachable Ethernet frame (`AdminProhibit`, `NoRoute`, etc.).
/// Returns `None` if `dst_ip` is unspecified or multicast (RFC 4443 §2.4(c)).
pub fn build_icmpv6_dest_unreachable(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    router_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    reason: Icmpv6DstUnreachable,
    orig_ipv6_packet: &[u8],
) -> Option<Vec<u8>> {
    if dst_ip.is_unspecified() || dst_ip.is_multicast() {
        return None;
    }
    let header = parse_ipv6_header_from_prefix(orig_ipv6_packet)?;
    let quote_data = orig_ipv6_packet
        .get(40..)
        .map(|d| &d[..d.len().min(64)])
        .unwrap_or(&[]);
    Some(emit_icmpv6_frame(
        src_mac,
        dst_mac,
        router_ip,
        dst_ip,
        64,
        Icmpv6Repr::DstUnreachable {
            reason,
            header,
            data: quote_data,
        },
    ))
}

/// Synthesize an ICMPv6 Packet Too Big (Type 2, `mtu = next_hop_mtu`) frame for IPv6 PMTUD.
/// Preserves the real original 40-byte IPv6 header even when `orig_ipv6_packet` is truncated!
/// Returns `None` if `dst_ip` is unspecified or multicast (RFC 4443 §2.4(c)).
pub fn build_icmpv6_packet_too_big(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    router_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    next_hop_mtu: u32,
    orig_ipv6_packet: &[u8],
) -> Option<Vec<u8>> {
    if dst_ip.is_unspecified() || dst_ip.is_multicast() {
        return None;
    }
    let header = parse_ipv6_header_from_prefix(orig_ipv6_packet)?;
    let quote_data = orig_ipv6_packet
        .get(40..)
        .map(|d| &d[..d.len().min(64)])
        .unwrap_or(&[]);
    Some(emit_icmpv6_frame(
        src_mac,
        dst_mac,
        router_ip,
        dst_ip,
        64,
        Icmpv6Repr::PktTooBig {
            mtu: next_hop_mtu,
            header,
            data: quote_data,
        },
    ))
}

/// Synthesize an NDP Router Advertisement (RFC 4861) advertising prefix `fd00:10:0:2::/64`
/// (on-link + SLAAC autonomous) and gateway link-layer address `gw_mac`.
pub fn build_ndp_router_advertisement(
    gw_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    router_ll_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    mtu: u32,
) -> Vec<u8> {
    let prefix_info = NdiscPrefixInformation {
        prefix_len: 64,
        flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
        valid_lifetime: SmolDuration::from_secs(86_400),
        preferred_lifetime: SmolDuration::from_secs(14_400),
        prefix: Ipv6Address::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 0),
    };
    let nd = NdiscRepr::RouterAdvert {
        hop_limit: 64,
        flags: NdiscRouterFlags::empty(),
        router_lifetime: SmolDuration::from_secs(1800),
        reachable_time: SmolDuration::from_millis(0),
        retrans_time: SmolDuration::from_millis(0),
        lladdr: Some(RawHardwareAddress::from(gw_mac)),
        mtu: Some(mtu),
        prefix_info: Some(prefix_info),
    };
    // RFC 4861 §4.2: NDP packets MUST have IPv6 hop_limit = 255.
    emit_icmpv6_frame(
        gw_mac,
        dst_mac,
        router_ll_ip,
        dst_ip,
        255,
        Icmpv6Repr::Ndisc(nd),
    )
}

/// Synthesize an NDP Neighbor Advertisement (RFC 4861).
pub fn build_ndp_neighbor_advertisement(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    target_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    solicited: bool,
    is_router: bool,
) -> Vec<u8> {
    let mut flags = NdiscNeighborFlags::OVERRIDE;
    if is_router {
        flags |= NdiscNeighborFlags::ROUTER;
    }
    if solicited {
        flags |= NdiscNeighborFlags::SOLICITED;
    }
    let nd = NdiscRepr::NeighborAdvert {
        flags,
        target_addr: to_smol_v6(target_ip),
        lladdr: Some(RawHardwareAddress::from(src_mac)),
    };
    emit_icmpv6_frame(
        src_mac,
        dst_mac,
        target_ip,
        dst_ip,
        255,
        Icmpv6Repr::Ndisc(nd),
    )
}

/// Build an Ethernet/IPv6/UDP reply frame via `smoltcp::wire`.
#[allow(clippy::too_many_arguments)]
pub fn build_udp_v6_reply_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let src_v6 = to_smol_v6(src_ip);
    let dst_v6 = to_smol_v6(dst_ip);
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    let ip_repr = Ipv6Repr {
        src_addr: src_v6,
        dst_addr: dst_v6,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv6,
    };
    let mut out = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + udp_len];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv6Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt);
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv6(src_v6),
        &IpAddress::Ipv6(dst_v6),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1624_incremental_matches_smoltcp_recomputation() {
        let old_ip = Ipv4Addr::new(10, 0, 2, 15);
        let new_ip = Ipv4Addr::new(10, 89, 1, 42);
        let dst_ip = Ipv4Addr::new(10, 89, 1, 3);
        let mut buf = [0u8; 20];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
        Ipv4Repr {
            src_addr: to_smol_v4(old_ip),
            dst_addr: to_smol_v4(dst_ip),
            next_header: IpProtocol::Tcp,
            payload_len: 40,
            hop_limit: 64,
        }
        .emit(&mut pkt, &ChecksumCapabilities::default());
        let old_csum = pkt.checksum();

        pkt.set_src_addr(to_smol_v4(new_ip));
        pkt.fill_checksum();
        let full_new = pkt.checksum();
        let inc_new = rfc1624_update_ipv4(old_csum, old_ip, new_ip);
        assert_eq!(inc_new, full_new);
    }

    #[test]
    fn synthesizes_valid_tcp_rst_icmp_ptb_echo_and_udp_fragments() {
        let gw = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

        let rst = build_tcp_rst_frame(
            gw,
            guest,
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 0, 2, 15),
            443,
            51234,
            1000,
        );
        let eth = EthernetFrame::new_checked(&rst).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert!(ip.verify_checksum());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        assert!(tcp.rst() && tcp.ack());
        assert_eq!(tcp.ack_number(), TcpSeqNumber(1001));

        let ptb = build_icmp_dest_unreachable(
            gw,
            guest,
            Ipv4Addr::new(10, 0, 2, 2),
            Ipv4Addr::new(10, 0, 2, 15),
            4,
            1500,
            eth.payload(),
        );
        let ptb_eth = EthernetFrame::new_checked(&ptb).unwrap();
        let ptb_ip = Ipv4Packet::new_checked(ptb_eth.payload()).unwrap();
        assert!(ptb_ip.verify_checksum());
        let ptb_icmp = Icmpv4Packet::new_checked(ptb_ip.payload()).unwrap();
        assert!(ptb_icmp.verify_checksum());
        assert_eq!(ptb_icmp.msg_code(), 4);
        assert_eq!(u16::from_be_bytes([ptb[40], ptb[41]]), 1500);

        let echo = build_icmp_echo_reply(
            gw,
            guest,
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(10, 0, 2, 15),
            77,
            3,
            b"pingdata",
        );
        let echo_eth = EthernetFrame::new_checked(&echo).unwrap();
        let echo_ip = Ipv4Packet::new_checked(echo_eth.payload()).unwrap();
        assert!(echo_ip.verify_checksum());
        let echo_icmp = Icmpv4Packet::new_checked(echo_ip.payload()).unwrap();
        assert!(echo_icmp.verify_checksum());
        assert_eq!(echo_icmp.echo_ident(), 77);
        assert_eq!(echo_icmp.echo_seq_no(), 3);

        let payload = vec![0xab; 4096];
        let frags = build_udp_reply_frames(
            gw,
            guest,
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(10, 0, 2, 15),
            5353,
            40000,
            &payload,
            1500,
        );
        assert_eq!(frags.len(), 3);
        for (idx, f) in frags.iter().enumerate() {
            assert!(f.len() <= 1514);
            let f_eth = EthernetFrame::new_checked(f).unwrap();
            let f_ip = Ipv4Packet::new_checked(f_eth.payload()).unwrap();
            assert!(f_ip.verify_checksum());
            assert_eq!(f_ip.more_frags(), idx < 2);
        }
    }

    #[test]
    fn truncated_ipv6_ptb_preserves_original_dst_and_rfc4443_guards_multicast() {
        let gw = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let guest_v6: Ipv6Addr = "fd00:10:0:2::15".parse().unwrap();
        let router_v6: Ipv6Addr = "fd00:10:0:2::2".parse().unwrap();
        let orig_dst: Ipv6Addr = "2001:db8::2".parse().unwrap();

        // Build a 1,148-byte IPv6 UDP packet, then truncate to 104 bytes like UdpConntrack does.
        let full =
            build_udp_v6_reply_frame(guest, gw, guest_v6, orig_dst, 54000, 443, &vec![0x77; 1100]);
        let truncated_quote = &full[14..14 + 104];

        let ptb =
            build_icmpv6_packet_too_big(gw, guest, router_v6, guest_v6, 1500, truncated_quote)
                .expect("PTB frame");
        let eth = EthernetFrame::new_checked(&ptb).unwrap();
        let ip6 = Ipv6Packet::new_checked(eth.payload()).unwrap();
        let icmp6 = Icmpv6Packet::new_checked(ip6.payload()).unwrap();
        let parsed = Icmpv6Repr::parse(
            &ip6.src_addr(),
            &ip6.dst_addr(),
            &icmp6,
            &ChecksumCapabilities::default(),
        )
        .unwrap();
        match parsed {
            Icmpv6Repr::PktTooBig { mtu, header, .. } => {
                assert_eq!(mtu, 1500);
                assert_eq!(Ipv6Addr::from(header.dst_addr.octets()), orig_dst);
                assert_eq!(header.payload_len, 1108);
            }
            other => panic!("expected PktTooBig, got {other:?}"),
        }

        // RFC 4443 §2.4(c): never emit ICMPv6 error to multicast or unspecified dst
        assert!(build_icmpv6_packet_too_big(
            gw,
            guest,
            router_v6,
            Ipv6Addr::UNSPECIFIED,
            1500,
            truncated_quote
        )
        .is_none());
        assert!(build_icmpv6_dest_unreachable(
            gw,
            guest,
            router_v6,
            "ff02::1".parse().unwrap(),
            Icmpv6DstUnreachable::AdminProhibit,
            truncated_quote
        )
        .is_none());
    }

    #[test]
    fn ipv6_virtio_csum_roundtrip_and_extension_header_edge_cases() {
        let gw = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let src_v6: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let dst_v6: Ipv6Addr = "fd00:10:0:2::15".parse().unwrap();

        let mut frame = build_tcp_rst_v6_frame(gw, guest, src_v6, dst_v6, 443, 50000, 42);
        // Zero out TCP checksum (simulating smoltcp ChecksumCapabilities::ignored()), then roundtrip
        frame[54 + 16] = 0;
        frame[54 + 17] = 0;
        let hdr = prepare_virtio_csum_hdr(&mut frame);
        assert_eq!(hdr[0], VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert!(complete_virtio_tx_checksum(hdr, &mut frame));
        let ip6 = Ipv6Packet::new_checked(&frame[14..]).unwrap();
        let tcp = TcpPacket::new_checked(ip6.payload()).unwrap();
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv6(ip6.src_addr()),
            &IpAddress::Ipv6(ip6.dst_addr())
        ));

        // Extension header walking: HopByHop(0) + DestOpts(60) -> TCP(6)
        let mut ext_pkt = vec![0u8; 40 + 8 + 8 + 20];
        ext_pkt[0] = 0x60;
        ext_pkt[4..6].copy_from_slice(&(36u16).to_be_bytes());
        ext_pkt[6] = 0; // Hop-by-Hop
        ext_pkt[40] = 60; // Next: DestOpts
        ext_pkt[41] = 0; // 8 bytes
        ext_pkt[48] = 6; // Next: TCP
        ext_pkt[49] = 0; // 8 bytes
        assert_eq!(
            parse_ipv6_transport(&ext_pkt),
            Some((IpProtocol::Tcp, 56, false))
        );

        // Fragment header (44) sets fragmented = true
        ext_pkt[40] = 44; // Fragment
        ext_pkt[48] = 17; // Next: UDP inside fragment header
        assert_eq!(
            parse_ipv6_transport(&ext_pkt),
            Some((IpProtocol::Udp, 56, true))
        );

        // Truncated extension header returns None
        let mut bad_ext = vec![0u8; 44];
        bad_ext[0] = 0x60;
        bad_ext[4..6].copy_from_slice(&4u16.to_be_bytes());
        bad_ext[6] = 0; // HopByHop needs >= 8 bytes
        assert_eq!(parse_ipv6_transport(&bad_ext), None);
    }
}
