//! Per-VM high-throughput event-driven userspace network orchestrator (`10.0.2.15/24`, gw `10.0.2.2`,
//! DNS `10.0.2.3`) with:
//! - Single atomic generation-versioned `ActiveNetworkState` (`snapshot` + `policy` + `CancellationToken`)
//! - Synchronous data-plane policy-switch barrier (`update_policy_applied` -> reactor acks after
//!   aborting existing outbound sockets, cancelling in-flight tasks, and invalidating stale connects)
//! - Pluggable `TcpNatEngine` (`SmoltcpEngine` with live `Interface` caps rebuild on VirtIO-Net
//!   offload negotiation, full-cycle `FramePool` reuse, and TSO4/MTU telemetry).

use crate::conntrack::{GuestFrameSink, UdpConntrack};
use crate::dhcp::maybe_build_dhcp_reply;
use crate::dns::handle_dns_query;
use crate::egress_proxy::{
    default_domain_tcp_dial, extract_tls_sni, resolve_allowed_domain_target,
    serve_http_domain_proxy, InspectSniResult, MAX_PREFACE_BYTES, PREFACE_TIMEOUT,
    UPSTREAM_CONNECT_TIMEOUT,
};
use crate::engine::{EngineTelemetry, FramePool, GuestOffloadSink, SmoltcpEngine, TcpNatEngine};
use crate::fragment::Ipv4FragmentReassembler;
use crate::icmp::spawn_external_icmp_echo;
use crate::l3_nat::{
    build_icmp_dest_unreachable, build_icmp_echo_reply, build_tcp_rst_frame,
    build_udp_reply_frames, complete_virtio_tx_checksum,
};
use crate::policy::{
    CompiledNetworkPolicy, EgressDecision, GUEST_DNS_IP, GUEST_GATEWAY_IP, GUEST_IP,
};
use crate::tcp_bridge::{relay_bridge_to_stream, BridgeIo, HOST_READ_CHUNK_BYTES};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::{NetFrameChannel, NetOffloadCaps};
use nai_protocol::{VmNetworkPolicy, VmNetworkRoutingSnapshot, VmNetworkStats};
use parking_lot::{Condvar, Mutex, RwLock};
use smoltcp::wire::{
    ArpPacket, EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv4Message, Icmpv4Packet,
    IpProtocol, Ipv4Packet, TcpPacket, UdpPacket,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;

const GW_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
const DEFAULT_TCP_BUF_BYTES: usize = 512 * 1024;
const MAX_RX_QUEUE_FRAMES: usize = 4096;

fn configured_tcp_buf_bytes() -> usize {
    std::env::var("NAI_NET_TCP_BUF_KB")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|kb| kb.clamp(64, 4096) * 1024)
        .unwrap_or(DEFAULT_TCP_BUF_BYTES)
}

#[derive(Default)]
struct SharedQueues {
    from_guest: VecDeque<([u8; 12], Vec<u8>)>,
    to_guest: VecDeque<([u8; 12], Vec<u8>)>,
    shutdown: bool,
}

#[derive(Default)]
struct NatCounters {
    tx_frames: AtomicU64,
    rx_frames: AtomicU64,
    tx_csum_completed: AtomicU64,
    tcp_active_inbound: AtomicU64,
    tcp_active_outbound: AtomicU64,
    udp_active_flows: AtomicU64,
    dns_queries: AtomicU64,
    egress_denied_tcp: Arc<AtomicU64>,
    egress_denied_udp: AtomicU64,
    egress_denied_icmp: AtomicU64,
    egress_denied_dns: AtomicU64,
    udp_dropped_queue_full: AtomicU64,
    udp_dropped_fragment: AtomicU64,
    udp_icmp_ptb_sent: AtomicU64,
    applied_generation: AtomicU64,
}

struct InboundDialReq {
    guest_port: u16,
    client_stream: UnixStream,
}

struct DirectConnectResult {
    flow: (Ipv4Addr, u16, u16),
    policy_gen: u64,
    syn_frame: Vec<u8>,
    guest_mac: EthernetAddress,
    guest_syn_seq: u32,
    stream: Option<TcpStream>,
}

/// Atomic single-lock network runtime state preventing snapshot/policy skew.
struct ActiveNetworkState {
    snapshot: VmNetworkRoutingSnapshot,
    policy: Arc<CompiledNetworkPolicy>,
    /// Cancelled & rotated whenever a policy update requests `terminate_existing: true`.
    outbound_cancel: CancellationToken,
}

struct PolicySwitchBarrier {
    generation: u64,
    terminate_existing: bool,
    ack: oneshot::Sender<u64>,
}

type DialActivityHook = Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

/// Per-VM userspace NAT engine exposing `NetFrameChannel` to `VirtioNet`, hosting
/// `vm-<id>.dial.sock`, and enforcing runtime-updatable `VmNetworkPolicy` rules.
pub struct VmUserspaceNat {
    queues: Arc<Mutex<SharedQueues>>,
    frame_pool: FramePool,
    tx_notify: Arc<Notify>,
    rx_ready: Arc<(Mutex<()>, Condvar)>,
    dial_sock_path: PathBuf,
    loopback_override: Arc<Mutex<HashMap<u16, SocketAddr>>>,
    on_dial_activity: DialActivityHook,
    active_state: Arc<RwLock<ActiveNetworkState>>,
    barrier_tx: Mutex<Option<mpsc::UnboundedSender<PolicySwitchBarrier>>>,
    offload_caps: Arc<RwLock<NetOffloadCaps>>,
    engine_telemetry: Arc<RwLock<EngineTelemetry>>,
    guest_mtu_atomic: Arc<AtomicU64>,
    counters: Arc<NatCounters>,
}

impl VmUserspaceNat {
    pub fn new(dial_sock_path: impl AsRef<Path>) -> Arc<Self> {
        Self::with_snapshot(dial_sock_path, VmNetworkRoutingSnapshot::default())
            .expect("default network routing snapshot must compile")
    }

    pub fn with_snapshot(
        dial_sock_path: impl AsRef<Path>,
        mut initial_snapshot: VmNetworkRoutingSnapshot,
    ) -> Result<Arc<Self>> {
        if initial_snapshot.generation == 0 {
            initial_snapshot.generation = 1;
        }
        let compiled = Arc::new(CompiledNetworkPolicy::compile(&initial_snapshot)?);
        let init_gen = initial_snapshot.generation;
        let counters = Arc::new(NatCounters::default());
        counters.applied_generation.store(init_gen, Ordering::Release);
        let telemetry = EngineTelemetry::default();
        telemetry.engine_mtu.store(1500, Ordering::Relaxed);
        Ok(Arc::new(Self {
            queues: Arc::new(Mutex::new(SharedQueues::default())),
            frame_pool: FramePool::new(),
            tx_notify: Arc::new(Notify::new()),
            rx_ready: Arc::new((Mutex::new(()), Condvar::new())),
            dial_sock_path: dial_sock_path.as_ref().to_path_buf(),
            loopback_override: Arc::new(Mutex::new(HashMap::new())),
            on_dial_activity: Arc::new(Mutex::new(None)),
            active_state: Arc::new(RwLock::new(ActiveNetworkState {
                snapshot: initial_snapshot,
                policy: compiled,
                outbound_cancel: CancellationToken::new(),
            })),
            barrier_tx: Mutex::new(None),
            offload_caps: Arc::new(RwLock::new(NetOffloadCaps::default())),
            engine_telemetry: Arc::new(RwLock::new(telemetry)),
            guest_mtu_atomic: Arc::new(AtomicU64::new(1500)),
            counters,
        }))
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

    /// Atomically replace the VM's routing snapshot & policy (used by `control_sock` `network_sync`).
    pub fn sync_routing(&self, next: VmNetworkRoutingSnapshot) -> Result<()> {
        let compiled = Arc::new(CompiledNetworkPolicy::compile(&next)?);
        let new_gen = {
            let mut st = self.active_state.write();
            if next.generation > 0 && next.generation < st.snapshot.generation {
                return Ok(());
            }
            let gen = if next.generation > 0 {
                next.generation
            } else {
                st.snapshot.generation.saturating_add(1)
            };
            let mut snap = next;
            snap.generation = gen;
            st.snapshot = snap;
            st.policy = compiled;
            gen
        };
        self.counters
            .applied_generation
            .store(new_gen, Ordering::Release);
        self.tx_notify.notify_one();
        Ok(())
    }

    /// Synchronously publish an updated policy & optional airgapped flag without waiting for the
    /// reactor loop barrier (useful for non-async callers and unit tests).
    pub fn update_policy(
        &self,
        new_policy: VmNetworkPolicy,
        airgapped: Option<bool>,
        terminate_existing: bool,
    ) -> Result<VmNetworkRoutingSnapshot> {
        let (snap, barrier_rx) =
            self.publish_policy_update(new_policy, airgapped, terminate_existing)?;
        drop(barrier_rx);
        Ok(snap)
    }

    /// Atomically publish an updated policy, cancel in-flight outbound async tasks when
    /// `terminate_existing` is true, and **await confirmation from the reactor loop** that active
    /// outbound `smoltcp` flows & pending connects have been torn down BEFORE returning!
    pub async fn update_policy_applied(
        &self,
        new_policy: VmNetworkPolicy,
        airgapped: Option<bool>,
        terminate_existing: bool,
    ) -> Result<VmNetworkRoutingSnapshot> {
        let (snap, barrier_rx) =
            self.publish_policy_update(new_policy, airgapped, terminate_existing)?;
        if let Some(rx) = barrier_rx {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        }
        Ok(snap)
    }

    fn publish_policy_update(
        &self,
        new_policy: VmNetworkPolicy,
        airgapped: Option<bool>,
        terminate_existing: bool,
    ) -> Result<(VmNetworkRoutingSnapshot, Option<oneshot::Receiver<u64>>)> {
        let (snap, old_cancel) = {
            let mut st = self.active_state.write();
            let mut next = st.snapshot.clone();
            next.generation = next.generation.saturating_add(1);
            next.policy = new_policy;
            if let Some(ag) = airgapped {
                next.airgapped = ag;
            }
            let compiled = Arc::new(CompiledNetworkPolicy::compile(&next)?);
            let old_cancel = if terminate_existing {
                Some(std::mem::replace(
                    &mut st.outbound_cancel,
                    CancellationToken::new(),
                ))
            } else {
                None
            };
            st.snapshot = next.clone();
            st.policy = compiled;
            (next, old_cancel)
        };

        // Cancel all in-flight outbound connects & domain-proxy tasks immediately!
        if let Some(tok) = old_cancel {
            tok.cancel();
        }

        let barrier_rx = {
            let guard = self.barrier_tx.lock();
            if let Some(ref tx) = *guard {
                let (ack_tx, ack_rx) = oneshot::channel();
                if tx
                    .send(PolicySwitchBarrier {
                        generation: snap.generation,
                        terminate_existing,
                        ack: ack_tx,
                    })
                    .is_ok()
                {
                    Some(ack_rx)
                } else {
                    None
                }
            } else {
                self.counters
                    .applied_generation
                    .store(snap.generation, Ordering::Release);
                None
            }
        };
        self.tx_notify.notify_one();
        Ok((snap, barrier_rx))
    }

    pub fn current_policy(&self) -> Arc<CompiledNetworkPolicy> {
        Arc::clone(&self.active_state.read().policy)
    }

    fn current_active_tuple(&self) -> (u64, Arc<CompiledNetworkPolicy>, CancellationToken) {
        let st = self.active_state.read();
        (
            st.snapshot.generation,
            Arc::clone(&st.policy),
            st.outbound_cancel.clone(),
        )
    }

    pub fn stats(&self) -> VmNetworkStats {
        let caps = *self.offload_caps.read();
        let eng = self.engine_telemetry.read().clone();
        VmNetworkStats {
            tx_frames: self.counters.tx_frames.load(Ordering::Relaxed),
            rx_frames: self.counters.rx_frames.load(Ordering::Relaxed),
            tcp_active_inbound: self.counters.tcp_active_inbound.load(Ordering::Relaxed),
            tcp_active_outbound: self.counters.tcp_active_outbound.load(Ordering::Relaxed),
            udp_active_flows: self.counters.udp_active_flows.load(Ordering::Relaxed),
            dns_queries: self.counters.dns_queries.load(Ordering::Relaxed),
            egress_denied_tcp: self.counters.egress_denied_tcp.load(Ordering::Relaxed),
            egress_denied_udp: self.counters.egress_denied_udp.load(Ordering::Relaxed),
            egress_denied_icmp: self.counters.egress_denied_icmp.load(Ordering::Relaxed),
            egress_denied_dns: self.counters.egress_denied_dns.load(Ordering::Relaxed),
            udp_dropped_queue_full: self.counters.udp_dropped_queue_full.load(Ordering::Relaxed),
            udp_dropped_fragment: self.counters.udp_dropped_fragment.load(Ordering::Relaxed),
            udp_icmp_ptb_sent: self.counters.udp_icmp_ptb_sent.load(Ordering::Relaxed),
            negotiated_mtu: caps.mtu,
            engine_mtu: eng.engine_mtu.load(Ordering::Relaxed) as u16,
            csum_offload: caps.csum || caps.guest_csum,
            guest_tso4: caps.guest_tso4,
            tso4_super_frames: eng.tso4_super_frames.load(Ordering::Relaxed),
            tso4_tx_bytes: eng.tso4_tx_bytes.load(Ordering::Relaxed),
            tx_csum_completed: self.counters.tx_csum_completed.load(Ordering::Relaxed),
            engine_tx_frames: eng.engine_tx_frames.load(Ordering::Relaxed),
            engine_tx_bytes: eng.engine_tx_bytes.load(Ordering::Relaxed),
            applied_generation: self.counters.applied_generation.load(Ordering::Acquire),
        }
    }

    fn push_frame_to_guest(&self, frame: Vec<u8>) {
        self.push_frame_with_hdr_to_guest([0u8; 12], frame);
    }

    fn push_frame_with_hdr_to_guest(&self, hdr: [u8; 12], frame: Vec<u8>) {
        let dropped = {
            let mut q = self.queues.lock();
            let dropped = if q.to_guest.len() >= MAX_RX_QUEUE_FRAMES {
                q.to_guest.pop_front().map(|(_, f)| f)
            } else {
                None
            };
            q.to_guest.push_back((hdr, frame));
            dropped
        };
        if let Some(old) = dropped {
            self.frame_pool.release(old);
        }
        self.counters.rx_frames.fetch_add(1, Ordering::Relaxed);
        let (lock, cv) = &*self.rx_ready;
        let _g = lock.lock();
        cv.notify_one();
    }

    /// Spawn the background event-driven reactor + `DIAL tcp <port>` listener.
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
        let (dial_tx, mut dial_rx) = mpsc::channel::<InboundDialReq>(128);
        let (barrier_tx, mut barrier_rx) = mpsc::unbounded_channel::<PolicySwitchBarrier>();
        *nat.barrier_tx.lock() = Some(barrier_tx);

        // Task 1: accept `DIAL tcp <port>\n` / `DIAL_QUIET tcp <port>\n` on `vm-<id>.dial.sock`
        let overrides = Arc::clone(&nat.loopback_override);
        let on_activity = Arc::clone(&nat.on_dial_activity);
        let dial_notify = Arc::clone(&nat.tx_notify);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = dial_tx.clone();
                let ov = Arc::clone(&overrides);
                let act = Arc::clone(&on_activity);
                let notify = Arc::clone(&dial_notify);
                tokio::spawn(async move {
                    if let Err(e) = handle_dial_client(stream, tx, ov, act, notify).await {
                        tracing::debug!(error = %e, "dial socket client ended");
                    }
                });
            }
        });

        // Task 2: event-driven non-blocking reactor backed by `TcpNatEngine` (`SmoltcpEngine`)
        let handle = tokio::spawn(async move {
            let nat_plain = Arc::clone(&nat);
            let sink: GuestFrameSink = Arc::new(move |frame| {
                nat_plain.push_frame_to_guest(frame);
            });
            let nat_offload = Arc::clone(&nat);
            let offload_sink: GuestOffloadSink = Arc::new(move |hdr, frame| {
                nat_offload.push_frame_with_hdr_to_guest(hdr, frame);
            });

            let tcp_buf_bytes = configured_tcp_buf_bytes();
            let initial_mtu = nat.guest_mtu_atomic.load(Ordering::Relaxed).max(1500) as usize;
            let mut tcp_engine: Box<dyn TcpNatEngine + Send> = Box::new(SmoltcpEngine::new(
                GW_MAC,
                offload_sink,
                nat.frame_pool.clone(),
                initial_mtu,
                tcp_buf_bytes,
            ));
            *nat.engine_telemetry.write() = tcp_engine.telemetry();

            let mut pending_direct_flows: HashSet<(Ipv4Addr, u16, u16)> = HashSet::new();
            let (direct_tx, mut direct_rx) = mpsc::channel::<DirectConnectResult>(256);

            let default_guest_mac = EthernetAddress(nai_protocol::GUEST_FIXED_MAC);
            let mut udp_conntrack = UdpConntrack::new(
                GW_MAC,
                default_guest_mac,
                Arc::clone(&sink),
                Arc::clone(&nat.guest_mtu_atomic),
            );
            let mut frag_reasm = Ipv4FragmentReassembler::new();

            let mut tmp_buf = vec![0u8; HOST_READ_CHUNK_BYTES];
            // Reusable drain buffer to avoid allocating a fresh `Vec` on every reactor tick.
            let mut drained: Vec<([u8; 12], Vec<u8>)> = Vec::with_capacity(256);
            let mut last_reap = std::time::Instant::now();

            loop {
                if nat.queues.lock().shutdown {
                    break;
                }

                tcp_engine.set_offload_caps(*nat.offload_caps.read());

                if last_reap.elapsed() >= Duration::from_secs(5) {
                    udp_conntrack.reap_idle();
                    frag_reasm.reap_expired();
                    nat.counters
                        .udp_active_flows
                        .store(udp_conntrack.active_flows() as u64, Ordering::Relaxed);
                    nat.counters.udp_dropped_queue_full.store(
                        udp_conntrack
                            .counters
                            .dropped_queue_full
                            .load(Ordering::Relaxed),
                        Ordering::Relaxed,
                    );
                    nat.counters.udp_icmp_ptb_sent.store(
                        udp_conntrack
                            .counters
                            .icmp_ptb_sent
                            .load(Ordering::Relaxed),
                        Ordering::Relaxed,
                    );
                    last_reap = std::time::Instant::now();
                }

                // Process synchronous policy-switch barriers FIRST so `terminate_existing` takes
                // effect atomically before any new frames or completed connects are admitted.
                let mut barrier_acks: Vec<(u64, oneshot::Sender<u64>)> = Vec::new();
                while let Ok(b) = barrier_rx.try_recv() {
                    if b.terminate_existing {
                        tcp_engine.abort_all_outbound();
                        pending_direct_flows.clear();
                    }
                    nat.counters
                        .applied_generation
                        .store(b.generation, Ordering::Release);
                    barrier_acks.push((b.generation, b.ack));
                }

                let (active_gen, cur_policy, outbound_cancel) = nat.current_active_tuple();

                // 1. Drain guest TX frames into reusable `drained` buffer & classify via `smoltcp::wire`.
                drained.clear();
                {
                    let mut q = nat.queues.lock();
                    drained.extend(q.from_guest.drain(..));
                }
                for (hdr, mut frame) in drained.drain(..) {
                    if complete_virtio_tx_checksum(hdr, &mut frame) {
                        nat.counters
                            .tx_csum_completed
                            .fetch_add(1, Ordering::Relaxed);
                    }

                    // 1a. DHCPv4 (`smoltcp::wire::DhcpRepr`)
                    if let Some(reply) = maybe_build_dhcp_reply(&frame, GW_MAC) {
                        (sink)(reply);
                        nat.frame_pool.release(frame);
                        continue;
                    }

                    // 1b. ARP: ignore self-DAD & random IPs; only allow gateway/DNS ARP into engine.
                    if let Some(allow_arp) = classify_arp_frame(&frame) {
                        if allow_arp {
                            tcp_engine.push_guest_frame(frame);
                        } else {
                            nat.frame_pool.release(frame);
                        }
                        continue;
                    }

                    let Ok(eth) = EthernetFrame::new_checked(&frame) else {
                        nat.frame_pool.release(frame);
                        continue;
                    };
                    if eth.ethertype() != EthernetProtocol::Ipv4 {
                        nat.frame_pool.release(frame);
                        continue;
                    }
                    let guest_mac = eth.src_addr();
                    let Ok(ip_pkt) = Ipv4Packet::new_checked(eth.payload()) else {
                        nat.frame_pool.release(frame);
                        continue;
                    };
                    let total_len = ip_pkt.total_len() as usize;
                    if total_len < ip_pkt.header_len() as usize || total_len > eth.payload().len() {
                        nat.frame_pool.release(frame);
                        continue;
                    }
                    let ipv4_slice = &eth.payload()[..total_len];
                    let proto = ip_pkt.next_header();
                    let dst_ip = Ipv4Addr::from(ip_pkt.dst_addr().octets());

                    // 1c. ICMP (100% intercepted before `smoltcp`: zero fake `any_ip` pings)
                    if proto == IpProtocol::Icmp {
                        handle_guest_icmp(
                            ipv4_slice,
                            dst_ip,
                            guest_mac,
                            &cur_policy,
                            &nat.counters,
                            &sink,
                        );
                        nat.frame_pool.release(frame);
                        continue;
                    }

                    // 1d. UDP (100% intercepted before `smoltcp`: DNS or independent UdpConntrack)
                    if proto == IpProtocol::Udp {
                        handle_guest_udp(
                            ipv4_slice,
                            guest_mac,
                            &cur_policy,
                            &mut frag_reasm,
                            &mut udp_conntrack,
                            &nat.counters,
                            &nat.guest_mtu_atomic,
                            &sink,
                        );
                        nat.frame_pool.release(frame);
                        continue;
                    }

                    // 1e. TCP: policy check on SYN before entering `TcpNatEngine`
                    if proto == IpProtocol::Tcp {
                        if let Some((dst_port, src_port, syn_seq)) =
                            parse_outbound_tcp_syn_details(ipv4_slice, dst_ip)
                        {
                            let flow = (dst_ip, dst_port, src_port);
                            if tcp_engine.has_active_outbound(&flow)
                                || pending_direct_flows.contains(&flow)
                            {
                                nat.frame_pool.release(frame);
                                continue;
                            }

                            // Embedded TCP-53 DNS at 10.0.2.3:53
                            if dst_ip == GUEST_DNS_IP && dst_port == 53 {
                                if let Some(io) = tcp_engine.accept_outbound_syn(
                                    flow,
                                    frame,
                                    Arc::clone(&nat.tx_notify),
                                ) {
                                    spawn_tcp_dns_task(
                                        io,
                                        Arc::clone(&cur_policy),
                                        Arc::clone(&nat.counters),
                                    );
                                }
                                continue;
                            }

                            match cur_policy.decide_tcp(dst_ip, dst_port) {
                                EgressDecision::Deny(_) => {
                                    nat.counters
                                        .egress_denied_tcp
                                        .fetch_add(1, Ordering::Relaxed);
                                    let rst = build_tcp_rst_frame(
                                        GW_MAC, guest_mac, dst_ip, GUEST_IP, dst_port, src_port,
                                        syn_seq,
                                    );
                                    (sink)(rst);
                                    nat.frame_pool.release(frame);
                                }
                                EgressDecision::AllowDirect | EgressDecision::AllowHostLoopback => {
                                    let target_ip = if dst_ip == GUEST_GATEWAY_IP {
                                        Ipv4Addr::LOCALHOST
                                    } else {
                                        dst_ip
                                    };
                                    pending_direct_flows.insert(flow);
                                    let tx_done = direct_tx.clone();
                                    let notify = Arc::clone(&nat.tx_notify);
                                    let cancel = outbound_cancel.clone();
                                    let policy_gen = active_gen;
                                    tokio::spawn(async move {
                                        let target =
                                            SocketAddr::V4(SocketAddrV4::new(target_ip, dst_port));
                                        let stream = tokio::select! {
                                            _ = cancel.cancelled() => None,
                                            res = tokio::time::timeout(
                                                Duration::from_secs(10),
                                                TcpStream::connect(target),
                                            ) => res.ok().and_then(|r| r.ok()),
                                        };
                                        let _ = tx_done
                                            .send(DirectConnectResult {
                                                flow,
                                                policy_gen,
                                                syn_frame: frame,
                                                guest_mac,
                                                guest_syn_seq: syn_seq,
                                                stream,
                                            })
                                            .await;
                                        notify.notify_one();
                                    });
                                }
                                EgressDecision::InspectDomain { port } => {
                                    if let Some(io) = tcp_engine.accept_outbound_syn(
                                        flow,
                                        frame,
                                        Arc::clone(&nat.tx_notify),
                                    ) {
                                        spawn_domain_proxy_task(
                                            io,
                                            port,
                                            Arc::clone(&cur_policy),
                                            Arc::clone(&nat.counters.egress_denied_tcp),
                                            outbound_cancel.clone(),
                                        );
                                    }
                                }
                            }
                            continue;
                        }
                        // Non-SYN TCP packet: hand straight to TCP engine.
                        tcp_engine.push_guest_frame(frame);
                        continue;
                    }

                    nat.frame_pool.release(frame);
                }

                // 2. Collect completed direct outbound host connects and re-verify against the
                //    CURRENT active policy generation before admitting into `smoltcp`!
                let (latest_gen, latest_policy, latest_cancel) = nat.current_active_tuple();
                while let Ok(res) = direct_rx.try_recv() {
                    pending_direct_flows.remove(&res.flow);
                    let (dst_ip, dst_port, src_port) = res.flow;
                    let still_allowed = res.policy_gen == latest_gen
                        || matches!(
                            latest_policy.decide_tcp(dst_ip, dst_port),
                            EgressDecision::AllowDirect | EgressDecision::AllowHostLoopback
                        );
                    match (still_allowed, res.stream) {
                        (true, Some(stream)) => {
                            let _ = stream.set_nodelay(true);
                            if let Some(io) = tcp_engine.accept_outbound_syn(
                                res.flow,
                                res.syn_frame,
                                Arc::clone(&nat.tx_notify),
                            ) {
                                let cancel = latest_cancel.clone();
                                tokio::spawn(async move {
                                    tokio::select! {
                                        _ = cancel.cancelled() => {}
                                        _ = relay_bridge_to_stream(io, stream) => {}
                                    }
                                });
                            }
                        }
                        (false, maybe_stream) => {
                            drop(maybe_stream);
                            nat.counters
                                .egress_denied_tcp
                                .fetch_add(1, Ordering::Relaxed);
                            let rst = build_tcp_rst_frame(
                                GW_MAC,
                                res.guest_mac,
                                dst_ip,
                                GUEST_IP,
                                dst_port,
                                src_port,
                                res.guest_syn_seq,
                            );
                            (sink)(rst);
                            nat.frame_pool.release(res.syn_frame);
                        }
                        (true, None) => {
                            let rst = build_tcp_rst_frame(
                                GW_MAC,
                                res.guest_mac,
                                dst_ip,
                                GUEST_IP,
                                dst_port,
                                src_port,
                                res.guest_syn_seq,
                            );
                            (sink)(rst);
                            nat.frame_pool.release(res.syn_frame);
                        }
                    }
                }

                // 3. Accept new inbound `dial.sock` connections (control plane: ALWAYS exempt!).
                while let Ok(req) = dial_rx.try_recv() {
                    if let Some(io) =
                        tcp_engine.connect_inbound(req.guest_port, Arc::clone(&nat.tx_notify))
                    {
                        tokio::spawn(relay_bridge_to_stream(io, req.client_stream));
                    }
                }

                // 4. Non-blocking TCP engine poll & full-window pump (also transmits RSTs from aborts!).
                tcp_engine.poll_and_pump(&mut tmp_buf);

                // Acknowledge all policy-switch barriers ONLY AFTER `poll_and_pump` flushed RSTs!
                for (gen, ack) in barrier_acks {
                    let _ = ack.send(gen);
                }

                let (in_cnt, out_cnt) = tcp_engine.active_counts();
                nat.counters
                    .tcp_active_inbound
                    .store(in_cnt, Ordering::Relaxed);
                nat.counters
                    .tcp_active_outbound
                    .store(out_cnt, Ordering::Relaxed);
                nat.counters
                    .udp_active_flows
                    .store(udp_conntrack.active_flows() as u64, Ordering::Relaxed);

                // 5. Event-driven wait until next guest TX, host I/O event, or `smoltcp` timer.
                if !nat.queues.lock().from_guest.is_empty() {
                    continue;
                }
                let poll_wait = tcp_engine.poll_delay();
                if !poll_wait.is_zero() {
                    let _ = tokio::time::timeout(poll_wait, nat.tx_notify.notified()).await;
                }
            }
        });

        Ok(handle)
    }
}

impl NetFrameChannel for VmUserspaceNat {
    fn send_from_guest(&self, frame: &[u8]) {
        self.send_from_guest_with_hdr([0u8; 12], frame);
    }

    fn send_from_guest_with_hdr(&self, hdr: [u8; 12], frame: &[u8]) {
        let mut buf = self.frame_pool.acquire(frame.len());
        buf.copy_from_slice(frame);
        self.queues.lock().from_guest.push_back((hdr, buf));
        self.counters.tx_frames.fetch_add(1, Ordering::Relaxed);
        self.tx_notify.notify_one();
    }

    fn recv_for_guest(&self) -> Option<Vec<u8>> {
        self.queues.lock().to_guest.pop_front().map(|(_, f)| f)
    }

    fn recv_for_guest_with_hdr(&self) -> Option<([u8; 12], Vec<u8>)> {
        self.queues.lock().to_guest.pop_front()
    }

    fn wait_for_guest(&self, timeout: Duration) {
        {
            let q = self.queues.lock();
            if !q.to_guest.is_empty() || q.shutdown {
                return;
            }
        }
        let (lock, cv) = &*self.rx_ready;
        let mut g = lock.lock();
        {
            let q = self.queues.lock();
            if !q.to_guest.is_empty() || q.shutdown {
                return;
            }
        }
        cv.wait_for(&mut g, timeout);
    }

    fn notify_shutdown(&self) {
        self.queues.lock().shutdown = true;
        self.active_state.read().outbound_cancel.cancel();
        self.tx_notify.notify_waiters();
        let (lock, cv) = &*self.rx_ready;
        let _g = lock.lock();
        cv.notify_all();
    }

    fn on_negotiated_offloads(&self, caps: NetOffloadCaps) {
        tracing::info!(
            mtu = caps.mtu,
            csum = caps.csum,
            guest_csum = caps.guest_csum,
            guest_tso4 = caps.guest_tso4,
            host_tso4 = caps.host_tso4,
            "virtio-net offloads negotiated"
        );
        *self.offload_caps.write() = caps;
        self.guest_mtu_atomic
            .store(caps.mtu.max(1500) as u64, Ordering::Relaxed);
        self.tx_notify.notify_one();
    }
}

/// Spawn domain-allowlist egress handler over unified `BridgeIo` with immediate cancellation on
/// `terminate_existing` policy transitions:
/// - Port 80: real `hyper 1` per-request HTTP/1.1 reverse proxy
/// - Port 443: `tls-parser` ClientHello SNI + ECH rejection + transparent relay.
fn spawn_domain_proxy_task(
    mut io: BridgeIo,
    port: u16,
    policy: Arc<CompiledNetworkPolicy>,
    denied_counter: Arc<AtomicU64>,
    cancel: CancellationToken,
) {
    if port == 80 {
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = serve_http_domain_proxy(io, policy, denied_counter, 80, default_domain_tcp_dial) => {}
            }
        });
        return;
    }

    tokio::spawn(async move {
        let mut preface = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + PREFACE_TIMEOUT;
        let hostname = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break None;
            }
            let read_res = tokio::select! {
                _ = cancel.cancelled() => return,
                r = tokio::time::timeout(remaining, io.read(&mut chunk)) => r,
            };
            match read_res {
                Ok(Ok(n)) if n > 0 => {
                    if preface.len() + n > MAX_PREFACE_BYTES {
                        break None;
                    }
                    preface.extend_from_slice(&chunk[..n]);
                    match extract_tls_sni(&preface) {
                        InspectSniResult::Found(host) => break Some(host),
                        InspectSniResult::NeedMore => continue,
                        InspectSniResult::Invalid => break None,
                    }
                }
                _ => break None,
            }
        };

        let Some(hostname) = hostname else {
            denied_counter.fetch_add(1, Ordering::Relaxed);
            io.abort().await;
            return;
        };

        let target_opt = tokio::select! {
            _ = cancel.cancelled() => return,
            r = resolve_allowed_domain_target(&policy, &hostname, port) => r,
        };
        let Some(target_addr) = target_opt else {
            tracing::debug!(%hostname, port, "TLS SNI egress denied by policy");
            denied_counter.fetch_add(1, Ordering::Relaxed);
            io.abort().await;
            return;
        };

        let connect_res = tokio::select! {
            _ = cancel.cancelled() => return,
            r = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(target_addr)) => r,
        };
        let Ok(Ok(mut upstream)) = connect_res else {
            io.abort().await;
            return;
        };
        let _ = upstream.set_nodelay(true);
        if upstream.write_all(&preface).await.is_err() {
            io.abort().await;
            return;
        }
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = relay_bridge_to_stream(io, upstream) => {}
        }
    });
}

/// Spawn embedded TCP-53 DNS server over unified `BridgeIo`.
fn spawn_tcp_dns_task(
    mut io: BridgeIo,
    policy: Arc<CompiledNetworkPolicy>,
    counters: Arc<NatCounters>,
) {
    tokio::spawn(async move {
        loop {
            let mut len_buf = [0u8; 2];
            if io.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let msg_len = u16::from_be_bytes(len_buf) as usize;
            if msg_len == 0 || msg_len > 65535 {
                break;
            }
            let mut query = vec![0u8; msg_len];
            if io.read_exact(&mut query).await.is_err() {
                break;
            }
            counters.dns_queries.fetch_add(1, Ordering::Relaxed);
            if let Some(reply) = handle_dns_query(&query, &policy).await {
                if reply.denied {
                    counters.egress_denied_dns.fetch_add(1, Ordering::Relaxed);
                }
                let hdr = (reply.wire.len() as u16).to_be_bytes();
                if io.write_all(&hdr).await.is_err() || io.write_all(&reply.wire).await.is_err() {
                    break;
                }
            }
        }
        let _ = io.shutdown().await;
    });
}

fn handle_guest_icmp(
    ipv4_slice: &[u8],
    dst_ip: Ipv4Addr,
    guest_mac: EthernetAddress,
    policy: &CompiledNetworkPolicy,
    counters: &NatCounters,
    sink: &GuestFrameSink,
) {
    let Ok(ip_pkt) = Ipv4Packet::new_checked(ipv4_slice) else {
        return;
    };
    let Ok(icmp) = Icmpv4Packet::new_checked(ip_pkt.payload()) else {
        return;
    };
    if icmp.msg_type() != Icmpv4Message::EchoRequest || icmp.msg_code() != 0 {
        return;
    }
    let icmp_id = icmp.echo_ident();
    let icmp_seq = icmp.echo_seq_no();
    let payload = icmp.data();

    if dst_ip == GUEST_GATEWAY_IP || dst_ip == GUEST_DNS_IP {
        let reply = build_icmp_echo_reply(
            GW_MAC, guest_mac, dst_ip, GUEST_IP, icmp_id, icmp_seq, payload,
        );
        (sink)(reply);
        return;
    }

    match policy.decide_icmp(dst_ip) {
        Ok(()) => {
            spawn_external_icmp_echo(
                GW_MAC,
                guest_mac,
                dst_ip,
                icmp_id,
                icmp_seq,
                payload.to_vec(),
                Arc::clone(sink),
            );
        }
        Err(_) => {
            counters.egress_denied_icmp.fetch_add(1, Ordering::Relaxed);
            let unreach = build_icmp_dest_unreachable(
                GW_MAC,
                guest_mac,
                GUEST_GATEWAY_IP,
                GUEST_IP,
                13,
                0,
                ipv4_slice,
            );
            (sink)(unreach);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_guest_udp(
    ipv4_slice: &[u8],
    guest_mac: EthernetAddress,
    policy: &Arc<CompiledNetworkPolicy>,
    frag_reasm: &mut Ipv4FragmentReassembler,
    udp_conntrack: &mut UdpConntrack,
    counters: &Arc<NatCounters>,
    guest_mtu_atomic: &Arc<AtomicU64>,
    sink: &GuestFrameSink,
) {
    let Ok(raw_ip) = Ipv4Packet::new_checked(ipv4_slice) else {
        return;
    };
    let df_set = raw_ip.dont_frag();
    let is_frag = raw_ip.more_frags() || raw_ip.frag_offset() > 0;

    let owned_reassembled: Vec<u8>;
    let ipv4 = if is_frag {
        match frag_reasm.push(ipv4_slice) {
            Ok(Some(full)) => {
                owned_reassembled = full;
                &owned_reassembled[..]
            }
            Ok(None) => return,
            Err(_) => {
                counters.udp_dropped_fragment.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    } else {
        ipv4_slice
    };

    let Ok(ip_pkt) = Ipv4Packet::new_checked(ipv4) else {
        return;
    };
    let dst_ip = Ipv4Addr::from(ip_pkt.dst_addr().octets());
    if dst_ip.is_broadcast() || dst_ip.is_multicast() || dst_ip == GUEST_IP {
        return;
    }
    let Ok(udp) = UdpPacket::new_checked(ip_pkt.payload()) else {
        return;
    };
    let src_port = udp.src_port();
    let dst_port = udp.dst_port();
    if src_port == 68 && dst_port == 67 {
        return;
    }

    if dst_ip == GUEST_DNS_IP && dst_port == 53 {
        counters.dns_queries.fetch_add(1, Ordering::Relaxed);
        let query = udp.payload().to_vec();
        let pol = Arc::clone(policy);
        let sink = Arc::clone(sink);
        let counters = Arc::clone(counters);
        let guest_mtu = Arc::clone(guest_mtu_atomic);
        tokio::spawn(async move {
            if let Some(reply) = handle_dns_query(&query, &pol).await {
                if reply.denied {
                    counters.egress_denied_dns.fetch_add(1, Ordering::Relaxed);
                }
                let mtu = guest_mtu.load(Ordering::Relaxed).max(1500) as usize;
                let frames = build_udp_reply_frames(
                    GW_MAC,
                    guest_mac,
                    GUEST_DNS_IP,
                    GUEST_IP,
                    53,
                    src_port,
                    &reply.wire,
                    mtu,
                );
                for f in frames {
                    (sink)(f);
                }
            }
        });
        return;
    }

    match policy.decide_udp(dst_ip, dst_port) {
        EgressDecision::AllowDirect => {
            udp_conntrack.forward_outbound(
                src_port,
                dst_ip,
                dst_ip,
                dst_port,
                df_set,
                ipv4,
                udp.payload(),
            );
        }
        EgressDecision::AllowHostLoopback => {
            udp_conntrack.forward_outbound(
                src_port,
                dst_ip,
                Ipv4Addr::LOCALHOST,
                dst_port,
                df_set,
                ipv4,
                udp.payload(),
            );
        }
        EgressDecision::Deny(_) | EgressDecision::InspectDomain { .. } => {
            counters.egress_denied_udp.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn handle_dial_client(
    stream: UnixStream,
    dial_tx: mpsc::Sender<InboundDialReq>,
    overrides: Arc<Mutex<HashMap<u16, SocketAddr>>>,
    on_activity: DialActivityHook,
    tx_notify: Arc<Notify>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let parts: Vec<&str> = line.split_whitespace().collect();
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

    let override_addr = overrides.lock().get(&port).copied();
    if let Some(addr) = override_addr {
        match TcpStream::connect(addr).await {
            Ok(mut upstream) => {
                s.write_all(b"OK\n").await?;
                let _ = tokio::io::copy_bidirectional_with_sizes(
                    &mut s,
                    &mut upstream,
                    256 * 1024,
                    256 * 1024,
                )
                .await;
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
    tx_notify.notify_one();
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

fn classify_arp_frame(frame: &[u8]) -> Option<bool> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    let Ok(arp) = ArpPacket::new_checked(eth.payload()) else {
        return Some(false);
    };
    let target = arp.target_protocol_addr();
    Some(target == [10, 0, 2, 2] || target == [10, 0, 2, 3])
}

fn parse_outbound_tcp_syn_details(ipv4: &[u8], dst: Ipv4Addr) -> Option<(u16, u16, u32)> {
    if dst == GUEST_IP || dst.is_broadcast() || dst.is_multicast() {
        return None;
    }
    let ip = Ipv4Packet::new_checked(ipv4).ok()?;
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if tcp.syn() && !tcp.ack() {
        Some((tcp.dst_port(), tcp.src_port(), tcp.seq_number().0 as u32))
    } else {
        None
    }
}
