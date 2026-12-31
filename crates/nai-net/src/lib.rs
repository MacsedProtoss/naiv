//! `nai-net`: High-throughput event-driven `smoltcp 0.14` userspace network engine (`10.0.2.15/24`)
//! + AgentENV-compatible 8-level egress policy, `hyper 1` per-request HTTP port-80 & `tls-parser`
//!   SNI/ECH port-443 mediation
//! + unified Hickory UDP+TCP embedded DNS (`10.0.2.3:53`) + `lru` 5-tuple `UdpConntrack` &
//!   `socket2` ICMP Echo proxy
//! + `hyper 1` Mode A dynamic reverse proxy with `allowPublicTraffic` HMAC token auth + `naiv tunnel`.

pub mod access;
pub mod conntrack;
pub mod dhcp;
pub mod dns;
pub mod egress_proxy;
pub mod engine;
pub mod fragment;
pub mod icmp;
pub mod l3_nat;
pub mod nat;
mod network_rpc;
pub mod policy;
pub mod proxy;
pub mod tcp_bridge;
pub mod tunnel;

pub use access::AccessTokenManager;
pub use engine::{FramePool, SmoltcpEngine, TcpNatEngine};
pub use nat::{dial_guest_tcp, dial_guest_tcp_quiet, VmUserspaceNat};
pub use network_rpc::network_rpc;
pub use policy::{CompiledNetworkPolicy, DenyReason, EgressDecision};
pub use proxy::{
    default_proxy_domains, normalize_proxy_domains, parse_proxy_route,
    parse_proxy_route_with_domains, parse_subdomain_host, parse_subdomain_host_with_domains,
    resolve_http_proxy_route, DynamicProxyServer, ProxyRoute, VmDialEntry, VmDialRegistry,
};
pub use tunnel::{
    default_dial_sock_path, dial_guest_via_agent, run_local_tunnel, spawn_port_forwards,
    ActivePortForward,
};

#[cfg(test)]
mod tests {
    use super::*;
    use nai_devices::{
        NetFrameChannel, NetOffloadCaps, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4,
    };
    use nai_protocol::{VmNetworkPolicy, VmNetworkRoutingSnapshot};
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv4Packet, Icmpv4Repr,
        IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn parses_subdomain_header_e2b_aliases_and_connect_routes() {
        assert_eq!(
            parse_subdomain_host("3000-vm-alpha.localhost:8000"),
            Some(("vm-alpha".to_string(), 3000))
        );
        assert_eq!(
            parse_subdomain_host("8080-vm-beta.127.0.0.1.nip.io:8000"),
            Some(("vm-beta".to_string(), 8080))
        );

        let r1 = parse_proxy_route(
            b"GET /hello?a=1 HTTP/1.1\r\nHost: 8080-fork-1.localhost:8000\r\ne2b-traffic-access-token: secret123\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            r1,
            ProxyRoute::Http {
                vm_id: "fork-1".to_string(),
                port: 8080,
                traffic_token: Some("secret123".to_string()),
                upstream_path_and_query: "/hello?a=1".to_string(),
            }
        );

        let r2 = parse_proxy_route(
            b"GET /proxy/api/v1 HTTP/1.1\r\nHost: localhost:8000\r\ne2b-sandbox-id: fork-2\r\ne2b-sandbox-port: 9000\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            r2,
            ProxyRoute::Http {
                vm_id: "fork-2".to_string(),
                port: 9000,
                traffic_token: None,
                upstream_path_and_query: "/api/v1".to_string(),
            }
        );

        let r3 = parse_proxy_route(
            b"CONNECT fork-3:22 HTTP/1.1\r\nHost: fork-3:22\r\nx-nai-traffic-token: tok99\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            r3,
            ProxyRoute::Connect {
                vm_id: "fork-3".to_string(),
                port: 22,
                traffic_token: Some("tok99".to_string()),
            }
        );
    }

    #[tokio::test]
    async fn end_to_end_hyper_dynamic_proxy_subdomain_connect_tunnel_and_private_ingress_auth() {
        let dir = tempfile::tempdir().unwrap();

        let guest_svc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_svc_addr = guest_svc.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = guest_svc.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.starts_with("GET ") {
                        // Verify private traffic token header was stripped before reaching guest!
                        assert!(
                            !text
                                .to_ascii_lowercase()
                                .contains("e2b-traffic-access-token"),
                            "traffic token leaked to guest: {text}"
                        );
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                            .await;
                    } else {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let dial_sock = dir.path().join("vm-fork42.dial.sock");
        let nat = VmUserspaceNat::new(&dial_sock);
        nat.register_loopback_override(3000, guest_svc_addr);
        let activity_hits = Arc::new(AtomicUsize::new(0));
        let act_clone = Arc::clone(&activity_hits);
        nat.set_on_dial_activity(Arc::new(move || {
            act_clone.fetch_add(1, Ordering::Relaxed);
        }));
        let _nat_task = nat.spawn().unwrap();

        let _quiet = dial_guest_tcp_quiet(&dial_sock, 3000).await.unwrap();
        assert_eq!(activity_hits.load(Ordering::Relaxed), 0);
        let _loud = dial_guest_tcp(&dial_sock, 3000).await.unwrap();
        assert_eq!(activity_hits.load(Ordering::Relaxed), 1);

        let tokens = AccessTokenManager::from_seed("unit-test-seed").unwrap();
        let valid_tok = tokens.generate_traffic_token("fork42");

        let reg = VmDialRegistry::new();
        reg.register_with_access("fork42", dial_sock.clone(), true);
        let (proxy_addr, _proxy_task) =
            DynamicProxyServer::new("127.0.0.1:0".parse().unwrap(), reg.clone())
                .with_access_tokens(Arc::clone(&tokens))
                .start()
                .await
                .unwrap();

        // 1. Public subdomain HTTP request (`Host: 3000-fork42.localhost`)
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(
            b"GET / HTTP/1.1\r\nHost: 3000-fork42.localhost:8000\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        c1.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("hello"));

        // 2. Private ingress (`allowPublicTraffic: false`) -> 403 without token, 200 with token (stripped)
        reg.set_allow_public_traffic("fork42", false);
        let mut c_unauth = TcpStream::connect(proxy_addr).await.unwrap();
        c_unauth
            .write_all(
                b"GET / HTTP/1.1\r\nHost: 3000-fork42.localhost:8000\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_unauth = Vec::new();
        c_unauth.read_to_end(&mut resp_unauth).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_unauth).starts_with("HTTP/1.1 403 Forbidden"));

        let mut c_auth = TcpStream::connect(proxy_addr).await.unwrap();
        c_auth
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 3000-fork42.localhost:8000\r\ne2b-traffic-access-token: {valid_tok}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp_auth = Vec::new();
        c_auth.read_to_end(&mut resp_auth).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_auth).ends_with("hello"));

        // 3. Private HTTP CONNECT requires token too
        let mut c_conn_deny = TcpStream::connect(proxy_addr).await.unwrap();
        c_conn_deny
            .write_all(b"CONNECT fork42:3000 HTTP/1.1\r\nHost: fork42:3000\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 512];
        let n = c_conn_deny.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 403 Forbidden"));

        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(
            format!(
                "CONNECT fork42:3000 HTTP/1.1\r\nHost: fork42:3000\r\ne2b-traffic-access-token: {valid_tok}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK"));
        c2.write_all(b"ping-raw-tcp").await.unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping-raw-tcp");

        // 4. `naiv tunnel` local TCP forwarder
        let (tun_addr, _tun_task) =
            run_local_tunnel("127.0.0.1:0".parse().unwrap(), dial_sock, 3000)
                .await
                .unwrap();
        let mut c3 = TcpStream::connect(tun_addr).await.unwrap();
        c3.write_all(b"tunnel-ok").await.unwrap();
        let n = c3.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"tunnel-ok");
    }

    #[tokio::test]
    async fn airgapped_mode_synthesizes_tcp_rst_and_icmp_prohibited() {
        let dir = tempfile::tempdir().unwrap();
        let dial_sock = dir.path().join("vm-airgap.dial.sock");
        let snap = VmNetworkRoutingSnapshot {
            airgapped: true,
            policy: VmNetworkPolicy::default(),
            ..Default::default()
        };
        let nat = VmUserspaceNat::with_snapshot(&dial_sock, snap).unwrap();
        let _task = nat.spawn().unwrap();

        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress(nai_protocol::GUEST_FIXED_MAC);

        // Build guest TCP SYN via `smoltcp::wire`
        let tcp_repr = TcpRepr {
            src_port: 50000,
            dst_port: 443,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(12345),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Address::new(10, 0, 2, 15),
            dst_addr: Ipv4Address::new(1, 1, 1, 1),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let eth_repr = EthernetRepr {
            src_addr: guest_mac,
            dst_addr: gw_mac,
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut syn =
            vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut e = EthernetFrame::new_unchecked(&mut syn);
        eth_repr.emit(&mut e);
        let mut ip = Ipv4Packet::new_unchecked(e.payload_mut());
        ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
        tcp_repr.emit(
            &mut TcpPacket::new_unchecked(ip.payload_mut()),
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::default(),
        );

        nat.send_from_guest(&syn);
        let rst = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(f) = nat.recv_for_guest() {
                    break f;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("must synthesize immediate TCP RST");
        let rst_eth = EthernetFrame::new_checked(&rst).unwrap();
        let rst_ip = Ipv4Packet::new_checked(rst_eth.payload()).unwrap();
        let rst_tcp = TcpPacket::new_checked(rst_ip.payload()).unwrap();
        assert!(rst_tcp.rst() && rst_tcp.ack());
        assert_eq!(nat.stats().egress_denied_tcp, 1);

        // Build guest ICMP Echo Request via `smoltcp::wire` -> expect ICMP Type 3 Code 13!
        let icmp_repr = Icmpv4Repr::EchoRequest {
            ident: 9,
            seq_no: 1,
            data: b"test",
        };
        let ip_ping = Ipv4Repr {
            src_addr: Ipv4Address::new(10, 0, 2, 15),
            dst_addr: Ipv4Address::new(8, 8, 8, 8),
            next_header: IpProtocol::Icmp,
            payload_len: icmp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut ping =
            vec![0u8; eth_repr.buffer_len() + ip_ping.buffer_len() + icmp_repr.buffer_len()];
        let mut pe = EthernetFrame::new_unchecked(&mut ping);
        eth_repr.emit(&mut pe);
        let mut pip = Ipv4Packet::new_unchecked(pe.payload_mut());
        ip_ping.emit(&mut pip, &ChecksumCapabilities::default());
        icmp_repr.emit(
            &mut Icmpv4Packet::new_unchecked(pip.payload_mut()),
            &ChecksumCapabilities::default(),
        );

        nat.send_from_guest(&ping);
        let unreach = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(f) = nat.recv_for_guest() {
                    break f;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("must synthesize ICMP Admin Prohibited");
        let u_eth = EthernetFrame::new_checked(&unreach).unwrap();
        let u_ip = Ipv4Packet::new_checked(u_eth.payload()).unwrap();
        let u_icmp = Icmpv4Packet::new_checked(u_ip.payload()).unwrap();
        assert_eq!(u_icmp.msg_code(), 13);
        assert_eq!(nat.stats().egress_denied_icmp, 1);

        nat.notify_shutdown();
    }

    #[tokio::test]
    async fn tcp_bridge_preserves_half_close_backpressure_and_tso4_header_emission() {
        // 1. Verify `BridgeIo` + `relay_bridge_to_stream` preserves TCP half-close in BOTH directions:
        //    host server reads until guest FIN (EOF), THEN writes `"DONE\n"` back and shuts down.
        let (mut host_client, host_server) = tokio::io::duplex(4096);
        let notify = Arc::new(tokio::sync::Notify::new());
        let mut guest_engine = SmoltcpEngine::new(
            EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]),
            Arc::new(|_, _| {}),
            FramePool::new(),
            1500,
            256 * 1024,
        );
        guest_engine.set_offload_caps(NetOffloadCaps {
            csum: true,
            guest_csum: true,
            mtu: 1500,
            guest_tso4: true,
            host_tso4: true,
        });
        let io = guest_engine
            .connect_inbound(9900, Arc::clone(&notify))
            .unwrap();
        // Polling while socket is still in `SynSent` MUST NOT close `to_host_tx` prematurely!
        let mut tmp = vec![0u8; 4096];
        guest_engine.poll_and_pump(&mut tmp);
        assert_eq!(guest_engine.active_counts(), (1, 0));
        // Ensure `io` does not yield spurious 0-byte EOF while still in `SynSent`.
        let mut io = io;
        let mut probe = [0u8; 8];
        assert!(
            tokio::time::timeout(Duration::from_millis(20), io.read(&mut probe))
                .await
                .is_err(),
            "SynSent socket must wait for handshake instead of emitting immediate EOF"
        );
        drop(io);

        // Directly verify `new_tcp_bridge` half-close & backpressure channel semantics:
        let (mut state, bridge_io) = tcp_bridge::new_tcp_bridge(
            // Dummy handle only used for testing the channel half-close & backpressure path
            {
                let mut s = smoltcp::iface::SocketSet::new(vec![]);
                let rx = smoltcp::socket::tcp::SocketBuffer::new(vec![0u8; 1024]);
                let tx = smoltcp::socket::tcp::SocketBuffer::new(vec![0u8; 1024]);
                s.add(smoltcp::socket::tcp::Socket::new(rx, tx))
            },
            None,
            Arc::clone(&notify),
        );
        let relay_task = tokio::spawn(tcp_bridge::relay_bridge_to_stream(bridge_io, host_server));

        // Host server reads until EOF (half-close from guest), then sends `"DONE\n"` + EOF!
        let server_task = tokio::spawn(async move {
            let mut uploaded = Vec::new();
            host_client.read_to_end(&mut uploaded).await.unwrap();
            assert_eq!(uploaded, b"tar-upload-payload");
            host_client.write_all(b"DONE\n").await.unwrap();
            host_client.shutdown().await.unwrap();
        });

        // Simulate guest sending payload then half-closing its write side (`to_host_tx = None`).
        state
            .to_host_tx
            .as_ref()
            .unwrap()
            .send(bytes::Bytes::from_static(b"tar-upload-payload"))
            .await
            .unwrap();
        state.to_host_tx = None; // Guest FIN!

        // Host must STILL be able to send `"DONE\n"` followed by clean `HostToGuestMsg::Eof`!
        let mut reply_bytes = Vec::new();
        let mut saw_eof = false;
        while let Some(msg) = state.from_host_rx.recv().await {
            match msg {
                tcp_bridge::HostToGuestMsg::Data(b) => reply_bytes.extend_from_slice(&b),
                tcp_bridge::HostToGuestMsg::Eof => {
                    saw_eof = true;
                    break;
                }
                tcp_bridge::HostToGuestMsg::Abort => panic!("unexpected abort on half-close"),
            }
        }
        assert_eq!(reply_bytes, b"DONE\n");
        assert!(saw_eof, "host clean EOF must arrive as HostToGuestMsg::Eof");
        server_task.await.unwrap();
        relay_task.await.unwrap();

        // 2. Verify `prepare_virtio_tso4_hdr` emits compliant VirtIO 1.4 TSO4 header metadata.
        let mut frame = l3_nat::build_tcp_rst_frame(
            EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]),
            EthernetAddress(nai_protocol::GUEST_FIXED_MAC),
            std::net::Ipv4Addr::new(10, 0, 2, 2),
            std::net::Ipv4Addr::new(10, 0, 2, 15),
            80,
            50000,
            1,
        );
        let hdr = l3_nat::prepare_virtio_tso4_hdr(&mut frame, 1460);
        assert_eq!(hdr[0], VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(hdr[1], VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(u16::from_le_bytes([hdr[2], hdr[3]]), 54);
        assert_eq!(u16::from_le_bytes([hdr[4], hdr[5]]), 1460);
        assert_eq!(u16::from_le_bytes([hdr[6], hdr[7]]), 34);
        assert_eq!(u16::from_le_bytes([hdr[8], hdr[9]]), 16);
    }

    #[tokio::test]
    async fn policy_switch_barrier_applies_generation_synchronously_and_blocks_next_syn() {
        let dir = tempfile::tempdir().unwrap();
        let dial_sock = dir.path().join("vm-barrier.dial.sock");
        let nat = VmUserspaceNat::new(&dial_sock);
        let _task = nat.spawn().unwrap();
        assert_eq!(nat.stats().applied_generation, 1);

        // Switch to airgapped with `terminate_existing: true` and await reactor barrier ack!
        let t0 = std::time::Instant::now();
        let snap = nat
            .update_policy_applied(VmNetworkPolicy::default(), Some(true), true)
            .await
            .unwrap();
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert_eq!(snap.generation, 2);
        assert_eq!(nat.stats().applied_generation, 2);

        // Flip back to non-airgapped and verify monotonic generation == 3.
        let snap2 = nat
            .update_policy_applied(VmNetworkPolicy::default(), Some(false), false)
            .await
            .unwrap();
        assert_eq!(snap2.generation, 3);
        assert_eq!(nat.stats().applied_generation, 3);

        nat.notify_shutdown();
    }

    #[tokio::test]
    async fn ipv6_ndp_ra_na_airgapped_rst_and_icmpv6_prohibited() {
        use smoltcp::wire::{
            Icmpv6Message, Icmpv6Packet, Icmpv6Repr, Ipv6Address, Ipv6Packet, Ipv6Repr, NdiscRepr,
            RawHardwareAddress,
        };

        let dir = tempfile::tempdir().unwrap();
        let dial_sock = dir.path().join("vm-ipv6.dial.sock");
        let snap = VmNetworkRoutingSnapshot {
            airgapped: true,
            policy: VmNetworkPolicy::default(),
            ..Default::default()
        };
        let nat = VmUserspaceNat::with_snapshot(&dial_sock, snap).unwrap();
        // Inject deterministic IPv6 capability so this test NEVER depends on CI host NICs or NAI_NET_IPV6!
        nat.set_ipv6_override(Some(true));
        let _task = nat.spawn().unwrap();

        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress(nai_protocol::GUEST_FIXED_MAC);
        let guest_v6 = Ipv6Address::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 0x0015);
        let ext_v6 = Ipv6Address::new(0xfd12, 0x3456, 0x789a, 0, 0, 0, 0, 0x42);

        // 1. NDP Router Solicitation -> receives Router Advertisement advertising fd00:10:0:2::/64
        let rs = Icmpv6Repr::Ndisc(NdiscRepr::RouterSolicit {
            lladdr: Some(RawHardwareAddress::from(guest_mac)),
        });
        let ip_rs = Ipv6Repr {
            src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x15),
            dst_addr: Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 2),
            next_header: IpProtocol::Icmpv6,
            payload_len: rs.buffer_len(),
            hop_limit: 255,
        };
        let eth_v6 = EthernetRepr {
            src_addr: guest_mac,
            dst_addr: gw_mac,
            ethertype: EthernetProtocol::Ipv6,
        };
        let mut rs_frame = vec![0u8; 14 + 40 + rs.buffer_len()];
        eth_v6.emit(&mut EthernetFrame::new_unchecked(&mut rs_frame));
        ip_rs.emit(&mut Ipv6Packet::new_unchecked(&mut rs_frame[14..]));
        rs.emit(
            &ip_rs.src_addr,
            &ip_rs.dst_addr,
            &mut Icmpv6Packet::new_unchecked(&mut rs_frame[54..]),
            &ChecksumCapabilities::default(),
        );
        nat.send_from_guest(&rs_frame);
        let ra = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(f) = nat.recv_for_guest() {
                    break f;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("must answer NDP RS with RA");
        let ra_eth = EthernetFrame::new_checked(&ra).unwrap();
        assert_eq!(ra_eth.ethertype(), EthernetProtocol::Ipv6);
        let ra_ip = Ipv6Packet::new_checked(ra_eth.payload()).unwrap();
        assert_eq!(ra_ip.hop_limit(), 255);
        let ra_icmp = Icmpv6Packet::new_checked(ra_ip.payload()).unwrap();
        assert_eq!(ra_icmp.msg_type(), Icmpv6Message::RouterAdvert);

        // 2. Airgapped IPv6 TCP SYN to fd12:3456:... -> immediate IPv6 TCP RST+ACK!
        let syn_repr = TcpRepr {
            src_port: 51000,
            dst_port: 443,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(999),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_syn = Ipv6Repr {
            src_addr: guest_v6,
            dst_addr: ext_v6,
            next_header: IpProtocol::Tcp,
            payload_len: syn_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut syn_frame = vec![0u8; 14 + 40 + syn_repr.buffer_len()];
        eth_v6.emit(&mut EthernetFrame::new_unchecked(&mut syn_frame));
        ip_syn.emit(&mut Ipv6Packet::new_unchecked(&mut syn_frame[14..]));
        syn_repr.emit(
            &mut TcpPacket::new_unchecked(&mut syn_frame[54..]),
            &IpAddress::Ipv6(guest_v6),
            &IpAddress::Ipv6(ext_v6),
            &ChecksumCapabilities::default(),
        );
        nat.send_from_guest(&syn_frame);
        let rst = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(f) = nat.recv_for_guest() {
                    break f;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("must synthesize IPv6 TCP RST");
        let rst_ip = Ipv6Packet::new_checked(&rst[14..]).unwrap();
        let rst_tcp = TcpPacket::new_checked(rst_ip.payload()).unwrap();
        assert!(rst_tcp.rst() && rst_tcp.ack());
        assert_eq!(rst_tcp.ack_number(), TcpSeqNumber(1000));
        assert_eq!(nat.stats().egress_denied_tcp, 1);

        // 3. Airgapped ICMPv6 Echo Request -> ICMPv6 Destination Unreachable (AdminProhibit, code 1)
        let ping6 = Icmpv6Repr::EchoRequest {
            ident: 42,
            seq_no: 1,
            data: b"v6ping",
        };
        let ip_ping6 = Ipv6Repr {
            src_addr: guest_v6,
            dst_addr: ext_v6,
            next_header: IpProtocol::Icmpv6,
            payload_len: ping6.buffer_len(),
            hop_limit: 64,
        };
        let mut ping6_frame = vec![0u8; 14 + 40 + ping6.buffer_len()];
        eth_v6.emit(&mut EthernetFrame::new_unchecked(&mut ping6_frame));
        ip_ping6.emit(&mut Ipv6Packet::new_unchecked(&mut ping6_frame[14..]));
        ping6.emit(
            &guest_v6,
            &ext_v6,
            &mut Icmpv6Packet::new_unchecked(&mut ping6_frame[54..]),
            &ChecksumCapabilities::default(),
        );
        nat.send_from_guest(&ping6_frame);
        let unreach = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(f) = nat.recv_for_guest() {
                    break f;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("must synthesize ICMPv6 AdminProhibit");
        let u_ip = Ipv6Packet::new_checked(&unreach[14..]).unwrap();
        let u_icmp = Icmpv6Packet::new_checked(u_ip.payload()).unwrap();
        assert_eq!(u_icmp.msg_type(), Icmpv6Message::DstUnreachable);
        assert_eq!(u_icmp.msg_code(), 1); // AdminProhibit
        assert_eq!(nat.stats().egress_denied_icmp, 1);

        // 4. Two distinct guest IPv6 source addresses using the SAME source port are tracked as
        //    independent 4-tuple TcpFlowKeys (no collision between fixed ULA and SLAAC!).
        let k1 = tcp_bridge::TcpFlowKey {
            guest_ip: std::net::IpAddr::V6("fd00:10:0:2::15".parse().unwrap()),
            guest_port: 51000,
            remote_ip: std::net::IpAddr::V6("fd12:3456:789a::42".parse().unwrap()),
            remote_port: 443,
        };
        let k2 = tcp_bridge::TcpFlowKey {
            guest_ip: std::net::IpAddr::V6("fd00:10:0:2:92:fba4:614e:494a".parse().unwrap()),
            guest_port: 51000,
            remote_ip: std::net::IpAddr::V6("fd12:3456:789a::42".parse().unwrap()),
            remote_port: 443,
        };
        assert_ne!(k1, k2);

        // 5. When IPv6 is explicitly disabled (`Some(false)`), NDP RS must NOT elicit an RA!
        nat.set_ipv6_override(Some(false));
        nat.send_from_guest(&rs_frame);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            nat.recv_for_guest().is_none(),
            "disabled IPv6 mode must suppress NDP Router Advertisement"
        );

        nat.notify_shutdown();
    }

    #[tokio::test]
    async fn ipv6_unsolicited_ra_emitted_after_first_ipv4_guest_frame() {
        use smoltcp::wire::{Icmpv6Message, Icmpv6Packet, Ipv6Address, Ipv6Packet};

        let dir = tempfile::tempdir().unwrap();
        let dial_sock = dir.path().join("vm-unsolicited-ra.dial.sock");
        let nat = VmUserspaceNat::with_snapshot(&dial_sock, VmNetworkRoutingSnapshot::default())
            .unwrap();
        nat.set_ipv6_override(Some(true));
        let _task = nat.spawn().unwrap();

        // No unsolicited RA before the guest NIC transmits any frame.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            nat.recv_for_guest().is_none(),
            "must not emit unsolicited RA before guest NIC activity"
        );

        // Simulate a resumed guest sending only an IPv4 frame (no Router Solicitation).
        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress(nai_protocol::GUEST_FIXED_MAC);
        let mut frame = vec![0u8; 64];
        EthernetRepr {
            src_addr: guest_mac,
            dst_addr: gw_mac,
            ethertype: EthernetProtocol::Arp,
        }
        .emit(&mut EthernetFrame::new_unchecked(&mut frame));
        nat.send_from_guest(&frame);

        let ra = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(f) = nat.recv_for_guest() {
                    if let Ok(eth) = EthernetFrame::new_checked(&f) {
                        if eth.ethertype() == EthernetProtocol::Ipv6 {
                            break f;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("must emit unsolicited NDP RA after first guest frame");

        let ra_eth = EthernetFrame::new_checked(&ra).unwrap();
        assert_eq!(ra_eth.dst_addr(), EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]));
        let ra_ip = Ipv6Packet::new_checked(ra_eth.payload()).unwrap();
        assert_eq!(ra_ip.dst_addr(), Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 1));
        assert_eq!(ra_ip.hop_limit(), 255);
        let ra_icmp = Icmpv6Packet::new_checked(ra_ip.payload()).unwrap();
        assert_eq!(ra_icmp.msg_type(), Icmpv6Message::RouterAdvert);

        // Subsequent guest frames within the renewal window must not spam extra RAs.
        nat.send_from_guest(&frame);
        tokio::time::sleep(Duration::from_millis(40)).await;
        while let Some(f) = nat.recv_for_guest() {
            if let Ok(eth) = EthernetFrame::new_checked(&f) {
                assert_ne!(
                    eth.ethertype(),
                    EthernetProtocol::Ipv6,
                    "must not repeat unsolicited RA before renewal interval"
                );
            }
        }

        nat.notify_shutdown();
    }
}
