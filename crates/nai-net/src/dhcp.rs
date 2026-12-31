//! Minimal DHCPv4 responder built directly on `smoltcp::wire::{DhcpPacket, DhcpRepr}`.
//!
//! Assigns the fixed COW-fork-safe guest topology (`10.0.2.15/24`, gateway `10.0.2.2`,
//! DNS `10.0.2.3`, lease 86400s).

use crate::l3_nat::build_udp_reply_frames;
use crate::policy::{GUEST_DNS_IP, GUEST_GATEWAY_IP, GUEST_IP};
use smoltcp::wire::{
    DhcpMessageType, DhcpOption, DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame,
    EthernetProtocol, IpProtocol, Ipv4Address, Ipv4Packet, UdpPacket,
};
use std::net::Ipv4Addr;

const BROADCAST_MAC: EthernetAddress = EthernetAddress([0xff; 6]);
const LEASE_DURATION_SECS: u32 = 86_400;

/// Inspect a guest TX Ethernet frame; if it is a DHCPv4 DISCOVER or REQUEST, emit the
/// corresponding OFFER or ACK Ethernet frame using `smoltcp::wire::DhcpRepr`.
pub fn maybe_build_dhcp_reply(frame: &[u8], gw_mac: EthernetAddress) -> Option<Vec<u8>> {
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
    let req_pkt = DhcpPacket::new_checked(udp.payload()).ok()?;
    let req = DhcpRepr::parse(&req_pkt).ok()?;

    let reply_type = match req.message_type {
        DhcpMessageType::Discover => DhcpMessageType::Offer,
        DhcpMessageType::Request => DhcpMessageType::Ack,
        _ => return None,
    };

    let dns_octets = GUEST_DNS_IP.octets();
    let extra_opts = [DhcpOption {
        kind: 6, // Domain Name Server
        data: &dns_octets,
    }];
    let gw_v4 = Ipv4Address::from_octets(GUEST_GATEWAY_IP.octets());

    let reply = DhcpRepr {
        message_type: reply_type,
        transaction_id: req.transaction_id,
        secs: 0,
        client_hardware_address: req.client_hardware_address,
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: Ipv4Address::from_octets(GUEST_IP.octets()),
        server_ip: gw_v4,
        router: Some(gw_v4),
        subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: req.broadcast,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(gw_v4),
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        renew_duration: Some(LEASE_DURATION_SECS / 2),
        rebind_duration: Some(LEASE_DURATION_SECS * 7 / 8),
        lease_duration: Some(LEASE_DURATION_SECS),
        additional_options: &extra_opts,
    };

    let mut dhcp_buf = vec![0u8; reply.buffer_len()];
    let mut dhcp_pkt = DhcpPacket::new_unchecked(&mut dhcp_buf);
    reply.emit(&mut dhcp_pkt).ok()?;

    build_udp_reply_frames(
        gw_mac,
        BROADCAST_MAC,
        GUEST_GATEWAY_IP,
        Ipv4Addr::BROADCAST,
        67,
        68,
        &dhcp_buf,
        1500,
    )
    .into_iter()
    .next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3_nat::build_udp_reply_frames;

    #[test]
    fn dhcp_discover_and_request_emit_valid_smoltcp_offer_and_ack() {
        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

        for (req_type, exp_type) in [
            (DhcpMessageType::Discover, DhcpMessageType::Offer),
            (DhcpMessageType::Request, DhcpMessageType::Ack),
        ] {
            let req = DhcpRepr {
                message_type: req_type,
                transaction_id: 0xdead_beef,
                secs: 0,
                client_hardware_address: guest_mac,
                client_ip: Ipv4Address::UNSPECIFIED,
                your_ip: Ipv4Address::UNSPECIFIED,
                server_ip: Ipv4Address::UNSPECIFIED,
                router: None,
                subnet_mask: None,
                relay_agent_ip: Ipv4Address::UNSPECIFIED,
                broadcast: true,
                requested_ip: None,
                client_identifier: None,
                server_identifier: None,
                parameter_request_list: None,
                dns_servers: None,
                max_size: None,
                renew_duration: None,
                rebind_duration: None,
                lease_duration: None,
                additional_options: &[],
            };
            let mut req_buf = vec![0u8; req.buffer_len()];
            req.emit(&mut DhcpPacket::new_unchecked(&mut req_buf))
                .unwrap();
            let frame = build_udp_reply_frames(
                guest_mac,
                BROADCAST_MAC,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::BROADCAST,
                68,
                67,
                &req_buf,
                1500,
            )
            .remove(0);

            let reply = maybe_build_dhcp_reply(&frame, gw_mac).expect("DHCP reply");
            let eth = EthernetFrame::new_checked(&reply).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            let dhcp_pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
            let parsed = DhcpRepr::parse(&dhcp_pkt).unwrap();
            assert_eq!(parsed.message_type, exp_type);
            assert_eq!(parsed.transaction_id, 0xdead_beef);
            assert_eq!(parsed.your_ip, Ipv4Address::new(10, 0, 2, 15));
            assert_eq!(parsed.router, Some(Ipv4Address::new(10, 0, 2, 2)));
            assert_eq!(
                parsed.dns_servers.unwrap().as_slice(),
                &[Ipv4Address::new(10, 0, 2, 3)]
            );
        }
    }
}
