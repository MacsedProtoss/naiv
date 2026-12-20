//! Thin packet synthesis & VirtIO-Net offload helpers built directly on `smoltcp::wire`.
//!
//! All standard Ethernet / IPv4 / TCP / UDP / ICMP header serialization and RFC 1071 / pseudo-header
//! checksums delegate to `smoltcp::wire`; only project-specific logic (RFC 1624 L3 NAT incremental
//! updates, VirtIO 1.4 partial TX checksum & TSO4 header population, and guest-MTU UDP reply
//! fragmentation) lives here.

use nai_devices::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    checksum, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv4DstUnreachable,
    Icmpv4Packet, Icmpv4Repr, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr,
    TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};

static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

pub fn next_ipv4_id() -> u16 {
    NEXT_IP_ID.fetch_add(1, Ordering::Relaxed)
}

#[inline]
fn to_smol_v4(ip: Ipv4Addr) -> Ipv4Address {
    Ipv4Address::from_octets(ip.octets())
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
        .filter(|e| e.ethertype() == EthernetProtocol::Ipv4)
        .and_then(|e| Ipv4Packet::new_checked(e.payload()).ok())
        .is_some_and(|ip| ip.next_header() == IpProtocol::Udp);
    let final_csum = if is_udp && csum == 0 { 0xffff } else { csum };
    frame[csum_pos..csum_pos + 2].copy_from_slice(&final_csum.to_be_bytes());
    true
}

/// Populate IPv4 + VirtIO 1.4 partial checksum offload metadata (`VIRTIO_NET_HDR_F_NEEDS_CSUM`)
/// for a non-TSO packet emitted by `smoltcp` while `ChecksumCapabilities::ignored()` is active
/// (required by `smoltcp 0.14` whenever `segmentation-offload` is enabled).
pub fn prepare_virtio_csum_hdr(frame: &mut [u8]) -> [u8; 12] {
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
                let pseudo = checksum::pseudo_header_v4(&src, &dst, IpProtocol::Tcp, l4_len as u32);
                tcp.set_checksum(pseudo);
                let csum_start = (14 + ihl) as u16;
                hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
                hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
            }
        }
        IpProtocol::Udp => {
            if let Ok(mut udp) = UdpPacket::new_checked(ip.payload_mut()) {
                let pseudo = checksum::pseudo_header_v4(&src, &dst, IpProtocol::Udp, l4_len as u32);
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
        assert!(tcp.verify_checksum(&IpAddress::Ipv4(ip.src_addr()), &IpAddress::Ipv4(ip.dst_addr())));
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
}
