//! Unprivileged external ICMPv4 & ICMPv6 Echo proxy built on `socket2` + `tokio::sync::Semaphore`
//! + `smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr}`.
//!
//! Handles the macOS/BSD `rip_input` quirk where `recv()` on `SOCK_DGRAM` / `IPPROTO_ICMP` prepends
//! the outer IPv4 header with host-endian `ip_len - ihl` and overwrites `icmp_id`.

use crate::l3_nat::{build_icmp_echo_reply, build_icmpv6_echo_reply};
use crate::policy::GUEST_IP;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    EthernetAddress, Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Icmpv6Message, Icmpv6Packet,
    Icmpv6Repr, Ipv6Address,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const MAX_IN_FLIGHT_ICMP: usize = 64;

static ICMP_LIMIT: Semaphore = Semaphore::const_new(MAX_IN_FLIGHT_ICMP);

pub type IcmpFrameSink = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Spawn an unprivileged IPv4 `SOCK_DGRAM` / `IPPROTO_ICMP` probe bounded by `ICMP_LIMIT`.
pub fn spawn_external_icmp_echo(
    gw_mac: EthernetAddress,
    guest_mac: EthernetAddress,
    dst_ip: Ipv4Addr,
    guest_icmp_id: u16,
    guest_icmp_seq: u16,
    payload: Vec<u8>,
    sink: IcmpFrameSink,
) {
    let Ok(permit) = ICMP_LIMIT.try_acquire() else {
        return;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Some(reply_data) =
            send_recv_unprivileged_icmp(dst_ip, guest_icmp_id, guest_icmp_seq, &payload)
        {
            let frame = build_icmp_echo_reply(
                gw_mac,
                guest_mac,
                dst_ip,
                GUEST_IP,
                guest_icmp_id,
                guest_icmp_seq,
                &reply_data,
            );
            (sink)(frame);
        }
    });
}

/// Spawn an unprivileged IPv6 `SOCK_DGRAM` / `IPPROTO_ICMPV6` probe bounded by `ICMP_LIMIT`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_external_icmpv6_echo(
    gw_mac: EthernetAddress,
    guest_mac: EthernetAddress,
    guest_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    guest_icmp_id: u16,
    guest_icmp_seq: u16,
    payload: Vec<u8>,
    sink: IcmpFrameSink,
) {
    let Ok(permit) = ICMP_LIMIT.try_acquire() else {
        return;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Some(reply_data) =
            send_recv_unprivileged_icmpv6(dst_ip, guest_icmp_id, guest_icmp_seq, &payload)
        {
            let frame = build_icmpv6_echo_reply(
                gw_mac,
                guest_mac,
                dst_ip,
                guest_ip,
                guest_icmp_id,
                guest_icmp_seq,
                &reply_data,
            );
            (sink)(frame);
        }
    });
}

fn send_recv_unprivileged_icmp(
    dst_ip: Ipv4Addr,
    icmp_id: u16,
    icmp_seq: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;

    let repr = Icmpv4Repr::EchoRequest {
        ident: icmp_id,
        seq_no: icmp_seq,
        data: payload,
    };
    let mut req = vec![0u8; repr.buffer_len()];
    let mut pkt = Icmpv4Packet::new_unchecked(&mut req);
    repr.emit(&mut pkt, &ChecksumCapabilities::default());

    let target = SockAddr::from(SocketAddrV4::new(dst_ip, 0));
    sock.send_to(&req, &target).ok()?;

    let mut raw_buf = [MaybeUninit::<u8>::uninit(); 2048];
    let n = sock.recv(&mut raw_buf).ok()?;
    if n < 8 {
        return None;
    }
    // SAFETY: `socket2::Socket::recv` initialized the first `n` bytes of `raw_buf`.
    let raw: &[u8] = unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), n) };
    extract_icmp_echo_reply_payload(raw)
}

fn send_recv_unprivileged_icmpv6(
    dst_ip: Ipv6Addr,
    icmp_id: u16,
    icmp_seq: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6)).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;

    let repr = Icmpv6Repr::EchoRequest {
        ident: icmp_id,
        seq_no: icmp_seq,
        data: payload,
    };
    let mut req = vec![0u8; repr.buffer_len()];
    let mut pkt = Icmpv6Packet::new_unchecked(&mut req);
    // Kernel fills ICMPv6 checksum on SOCK_DGRAM/IPPROTO_ICMPV6; emit with ignored checksum.
    repr.emit(
        &Ipv6Address::UNSPECIFIED,
        &Ipv6Address::from_octets(dst_ip.octets()),
        &mut pkt,
        &ChecksumCapabilities::ignored(),
    );

    let target = SockAddr::from(SocketAddrV6::new(dst_ip, 0, 0, 0));
    sock.send_to(&req, &target).ok()?;

    let mut raw_buf = [MaybeUninit::<u8>::uninit(); 2048];
    let n = sock.recv(&mut raw_buf).ok()?;
    if n < 8 {
        return None;
    }
    // SAFETY: `socket2::Socket::recv` initialized the first `n` bytes of `raw_buf`.
    let raw: &[u8] = unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), n) };
    extract_icmpv6_echo_reply_payload(raw)
}

/// Extract the ICMPv6 Echo Reply payload from a `SOCK_DGRAM` / `IPPROTO_ICMPV6` `recv()` buffer.
/// Note: `smoltcp::wire::Icmpv6Packet::payload()` already skips the full 8-byte EchoReply header.
fn extract_icmpv6_echo_reply_payload(raw: &[u8]) -> Option<Vec<u8>> {
    let reply_pkt = Icmpv6Packet::new_checked(raw).ok()?;
    if reply_pkt.msg_type() != Icmpv6Message::EchoReply {
        return None;
    }
    Some(reply_pkt.payload().to_vec())
}

/// Extract the ICMPv4 Echo Reply payload from a `SOCK_DGRAM` / `IPPROTO_ICMP` `recv()` buffer.
fn extract_icmp_echo_reply_payload(raw: &[u8]) -> Option<Vec<u8>> {
    let icmp_slice = if raw.len() >= 28 && (raw[0] >> 4) == 4 && raw[9] == 1 {
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        if ihl >= 20 && raw.len() >= ihl + 8 {
            &raw[ihl..]
        } else {
            raw
        }
    } else {
        raw
    };

    let reply_pkt = Icmpv4Packet::new_checked(icmp_slice).ok()?;
    if reply_pkt.msg_type() != Icmpv4Message::EchoReply {
        return None;
    }
    Some(reply_pkt.data().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_dgram_icmp_reply_with_bsd_host_endian_ip_len() {
        let raw = hex::decode("45000c004af500003601750c01010101c0a802320000366604d2000161626364")
            .unwrap();
        assert_eq!(
            extract_icmp_echo_reply_payload(&raw),
            Some(b"abcd".to_vec())
        );
    }

    #[test]
    fn parses_icmpv6_echo_reply_zero_len_and_non_empty_payloads() {
        for payload in [&b""[..], &b"v6"[..], &b"hello-icmpv6"[..]] {
            let repr = Icmpv6Repr::EchoReply {
                ident: 0x1234,
                seq_no: 7,
                data: payload,
            };
            let mut wire = vec![0u8; repr.buffer_len()];
            repr.emit(
                &Ipv6Address::LOCALHOST,
                &Ipv6Address::LOCALHOST,
                &mut Icmpv6Packet::new_unchecked(&mut wire),
                &ChecksumCapabilities::default(),
            );
            assert_eq!(
                extract_icmpv6_echo_reply_payload(&wire),
                Some(payload.to_vec()),
                "payload len {} must survive intact without panic or truncation",
                payload.len()
            );
        }
    }
}
