//! Independent non-blocking 5-tuple `UdpConntrack` NAT backed by `lru::LruCache`:
//! - O(1) per-flow LRU tracking (`MAX_UDP_FLOWS_PER_VM = 512`) and 60s idle expiry
//! - `TrySendError::Full` tail-drops ONLY the single packet and NEVER deletes the active NAT
//!   mapping or rotates the host ephemeral source port
//! - Preserves zero-length UDP datagrams and exact datagram boundaries
//! - Synthesizes `ICMP Type 3 Code 4 (Next-Hop MTU = 1500)` on `EMSGSIZE` / oversized DF packets.

use crate::l3_nat::{build_icmp_dest_unreachable, build_udp_reply_frames};
use crate::policy::{GUEST_GATEWAY_IP, GUEST_IP};
use bytes::Bytes;
use lru::LruCache;
use smoltcp::wire::EthernetAddress;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub const MAX_UDP_FLOWS_PER_VM: usize = 512;
pub const UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const UDP_PER_FLOW_QUEUE_CAPACITY: usize = 256;
pub const HOST_EGRESS_MTU: u16 = 1500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub guest_src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

/// Callback invoked whenever `UdpConntrack` produces an Ethernet frame for the guest.
pub type GuestFrameSink = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

struct UdpFlowEntry {
    tx: mpsc::Sender<UdpOutboundMsg>,
    last_active: Instant,
}

struct UdpOutboundMsg {
    payload: Bytes,
    /// Original IPv4 header + first 8 bytes of UDP header (used to synthesize ICMP PTB on EMSGSIZE).
    orig_ipv4_quote: Vec<u8>,
}

#[derive(Default)]
pub struct UdpConntrackCounters {
    pub dropped_queue_full: AtomicU64,
    pub icmp_ptb_sent: AtomicU64,
}

/// Per-VM 5-tuple connected non-blocking UDP NAT table backed by `lru::LruCache`.
pub struct UdpConntrack {
    gw_mac: EthernetAddress,
    guest_mac: EthernetAddress,
    sink: GuestFrameSink,
    guest_mtu: Arc<AtomicU64>,
    flows: LruCache<UdpFlowKey, UdpFlowEntry>,
    per_flow_queue_cap: usize,
    pub counters: Arc<UdpConntrackCounters>,
}

impl UdpConntrack {
    pub fn new(
        gw_mac: EthernetAddress,
        guest_mac: EthernetAddress,
        sink: GuestFrameSink,
        guest_mtu: Arc<AtomicU64>,
    ) -> Self {
        Self::with_limits(
            gw_mac,
            guest_mac,
            sink,
            guest_mtu,
            MAX_UDP_FLOWS_PER_VM,
            UDP_PER_FLOW_QUEUE_CAPACITY,
        )
    }

    pub fn with_limits(
        gw_mac: EthernetAddress,
        guest_mac: EthernetAddress,
        sink: GuestFrameSink,
        guest_mtu: Arc<AtomicU64>,
        max_flows: usize,
        per_flow_queue_cap: usize,
    ) -> Self {
        let cap = NonZeroUsize::new(max_flows.max(1)).expect("non-zero LRU capacity");
        Self {
            gw_mac,
            guest_mac,
            sink,
            guest_mtu,
            flows: LruCache::new(cap),
            per_flow_queue_cap: per_flow_queue_cap.max(1),
            counters: Arc::new(UdpConntrackCounters::default()),
        }
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Reap idle flows older than `UDP_FLOW_IDLE_TIMEOUT` from the LRU tail in O(expired).
    pub fn reap_idle(&mut self) {
        let now = Instant::now();
        while let Some((_, entry)) = self.flows.peek_lru() {
            if now.duration_since(entry.last_active) >= UDP_FLOW_IDLE_TIMEOUT
                || entry.tx.is_closed()
            {
                let _ = self.flows.pop_lru();
            } else {
                break;
            }
        }
    }

    /// Forward an already policy-authorized UDP datagram from the guest to `target_ip:dst_port`
    /// while preserving `orig_dst_ip:dst_port` as the source address of reply frames.
    #[allow(clippy::too_many_arguments)]
    pub fn forward_outbound(
        &mut self,
        guest_src_port: u16,
        orig_dst_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
        dst_port: u16,
        df_set: bool,
        orig_ipv4_packet: &[u8],
        payload: &[u8],
    ) {
        // PMTUD guard: reject oversized external DF packets with standard ICMP Type 3 Code 4.
        if !target_ip.is_loopback() && df_set && orig_ipv4_packet.len() > HOST_EGRESS_MTU as usize {
            self.counters.icmp_ptb_sent.fetch_add(1, Ordering::Relaxed);
            let icmp = build_icmp_dest_unreachable(
                self.gw_mac,
                self.guest_mac,
                GUEST_GATEWAY_IP,
                GUEST_IP,
                4,
                HOST_EGRESS_MTU,
                orig_ipv4_packet,
            );
            (self.sink)(icmp);
            return;
        }

        let key = UdpFlowKey {
            guest_src_port,
            dst_ip: orig_dst_ip,
            dst_port,
        };
        let now = Instant::now();
        let quote_len = orig_ipv4_packet.len().min(64);
        let msg = UdpOutboundMsg {
            payload: Bytes::copy_from_slice(payload),
            orig_ipv4_quote: orig_ipv4_packet[..quote_len].to_vec(),
        };

        if let Some(entry) = self.flows.get_mut(&key) {
            entry.last_active = now;
            match entry.tx.try_send(msg) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Tail-drop single packet; NEVER delete mapping or rotate host source port!
                    self.counters
                        .dropped_queue_full
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    self.flows.pop(&key);
                    self.spawn_and_send(key, target_ip, returned, now);
                    return;
                }
            }
        }

        self.spawn_and_send(key, target_ip, msg, now);
    }

    fn spawn_and_send(
        &mut self,
        key: UdpFlowKey,
        target_ip: Ipv4Addr,
        first_msg: UdpOutboundMsg,
        now: Instant,
    ) {
        if self.flows.len() >= self.flows.cap().get() {
            self.reap_idle();
        }

        let (tx, mut rx) = mpsc::channel::<UdpOutboundMsg>(self.per_flow_queue_cap);
        let _ = tx.try_send(first_msg);
        // `LruCache::put` automatically evicts the least-recently-used flow in O(1) when full.
        let _ = self.flows.put(
            key,
            UdpFlowEntry {
                tx,
                last_active: now,
            },
        );

        let gw_mac = self.gw_mac;
        let guest_mac = self.guest_mac;
        let sink = Arc::clone(&self.sink);
        let guest_mtu = Arc::clone(&self.guest_mtu);
        let counters = Arc::clone(&self.counters);

        tokio::spawn(async move {
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                return;
            };
            let target = SocketAddr::V4(SocketAddrV4::new(target_ip, key.dst_port));
            if sock.connect(target).await.is_err() {
                return;
            }
            let mut recv_buf = vec![0u8; 65535];
            let idle_sleep = tokio::time::sleep(UDP_FLOW_IDLE_TIMEOUT);
            tokio::pin!(idle_sleep);

            loop {
                tokio::select! {
                    maybe_msg = rx.recv() => {
                        let Some(msg) = maybe_msg else {
                            break;
                        };
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + UDP_FLOW_IDLE_TIMEOUT);
                        if let Err(e) = sock.send(&msg.payload).await {
                            if e.raw_os_error() == Some(libc::EMSGSIZE) {
                                counters.icmp_ptb_sent.fetch_add(1, Ordering::Relaxed);
                                let icmp = build_icmp_dest_unreachable(
                                    gw_mac,
                                    guest_mac,
                                    GUEST_GATEWAY_IP,
                                    GUEST_IP,
                                    4,
                                    HOST_EGRESS_MTU,
                                    &msg.orig_ipv4_quote,
                                );
                                (sink)(icmp);
                            }
                        }
                    }
                    res = sock.recv(&mut recv_buf) => {
                        match res {
                            Ok(n) => {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + UDP_FLOW_IDLE_TIMEOUT);
                                let mtu = guest_mtu.load(Ordering::Relaxed).max(1500) as usize;
                                let frames = build_udp_reply_frames(
                                    gw_mac,
                                    guest_mac,
                                    key.dst_ip,
                                    GUEST_IP,
                                    key.dst_port,
                                    key.guest_src_port,
                                    &recv_buf[..n],
                                    mtu,
                                );
                                for frame in frames {
                                    (sink)(frame);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    _ = &mut idle_sleep => {
                        break;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_conntrack_preserves_mapping_zero_len_and_emits_icmp_ptb() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut seen_src_port = None;
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
                if let Some(prev) = seen_src_port {
                    assert_eq!(prev, peer.port(), "NAT source port must stay stable");
                } else {
                    seen_src_port = Some(peer.port());
                }
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: GuestFrameSink = Arc::new(move |f| {
            let _ = reply_tx.send(f);
        });
        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let mut ct = UdpConntrack::new(gw_mac, guest_mac, sink, Arc::new(AtomicU64::new(1500)));

        let dummy_ip = vec![0x45u8; 28];
        ct.forward_outbound(
            53000,
            GUEST_GATEWAY_IP,
            Ipv4Addr::LOCALHOST,
            echo_port,
            false,
            &dummy_ip,
            b"hello-udp",
        );
        let f1 = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&f1[42..], b"hello-udp");

        ct.forward_outbound(
            53000,
            GUEST_GATEWAY_IP,
            Ipv4Addr::LOCALHOST,
            echo_port,
            false,
            &dummy_ip,
            b"",
        );
        let f2 = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f2.len(), 42);
        echo_task.await.unwrap();

        let big_ip = vec![0x45u8; 2000];
        ct.forward_outbound(
            53001,
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(8, 8, 8, 8),
            443,
            true,
            &big_ip,
            &vec![1u8; 1972],
        );
        let ptb = reply_rx.try_recv().unwrap();
        assert_eq!(ptb[23], 1);
        assert_eq!(ptb[34], 3);
        assert_eq!(ptb[35], 4);
        assert_eq!(u16::from_be_bytes([ptb[40], ptb[41]]), 1500);
        assert_eq!(ct.counters.icmp_ptb_sent.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn udp_conntrack_enforces_lru_cap_and_full_queue_never_rotates_mapping() {
        let sink: GuestFrameSink = Arc::new(|_| {});
        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

        // Test 1: 512-flow LRU eviction stays strictly bounded at cap
        let mut ct = UdpConntrack::new(
            gw_mac,
            guest_mac,
            Arc::clone(&sink),
            Arc::new(AtomicU64::new(1500)),
        );
        let dummy_ip = vec![0x45u8; 28];
        for p in 0..(MAX_UDP_FLOWS_PER_VM as u16 + 20) {
            ct.forward_outbound(
                10000 + p,
                GUEST_GATEWAY_IP,
                Ipv4Addr::LOCALHOST,
                9,
                false,
                &dummy_ip,
                b"x",
            );
        }
        assert_eq!(ct.active_flows(), MAX_UDP_FLOWS_PER_VM);
        // Oldest flow (10000) must have been evicted, newest must still be present
        assert!(ct
            .flows
            .peek(&UdpFlowKey {
                guest_src_port: 10000,
                dst_ip: GUEST_GATEWAY_IP,
                dst_port: 9,
            })
            .is_none());
        assert!(ct
            .flows
            .peek(&UdpFlowKey {
                guest_src_port: 10000 + MAX_UDP_FLOWS_PER_VM as u16 + 19,
                dst_ip: GUEST_GATEWAY_IP,
                dst_port: 9,
            })
            .is_some());

        // Test 2: Full per-flow queue drops ONLY the extra packet and retains the exact mapping
        let mut ct_small = UdpConntrack::with_limits(
            gw_mac,
            guest_mac,
            sink,
            Arc::new(AtomicU64::new(1500)),
            16,
            1, // queue capacity 1
        );
        let key = UdpFlowKey {
            guest_src_port: 55000,
            dst_ip: GUEST_GATEWAY_IP,
            dst_port: 9,
        };
        // Insert a paused dummy receiver so channel stays full deterministically
        let (tx, _rx_held) = mpsc::channel(1);
        tx.try_send(UdpOutboundMsg {
            payload: Bytes::from_static(b"first"),
            orig_ipv4_quote: dummy_ip.clone(),
        })
        .unwrap();
        let tx_ptr = tx.clone();
        ct_small.flows.put(
            key,
            UdpFlowEntry {
                tx,
                last_active: Instant::now(),
            },
        );
        ct_small.forward_outbound(
            55000,
            GUEST_GATEWAY_IP,
            Ipv4Addr::LOCALHOST,
            9,
            false,
            &dummy_ip,
            b"overflow",
        );
        assert_eq!(ct_small.counters.dropped_queue_full.load(Ordering::Relaxed), 1);
        assert!(
            ct_small
                .flows
                .peek(&key)
                .expect("mapping must remain intact")
                .tx
                .same_channel(&tx_ptr),
            "full queue must NEVER replace the active NAT mapping / host source port"
        );
    }
}
