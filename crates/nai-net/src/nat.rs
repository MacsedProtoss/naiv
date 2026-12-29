//! Per-VM high-throughput event-driven dual-stack (IPv4 + IPv6) userspace network orchestrator:
//! - Fixed COW-fork-safe topology:
//!   - IPv4: guest `10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`
//!   - IPv6: guest `fd00:10:0:2::15/64` (or SLAAC via NDP RA), gw `fd00:10:0:2::2` / `fe80::2`,
//!     DNS `fd00:10:0:2::3`
//! - Single atomic generation-versioned `ActiveNetworkState` + synchronous `PolicySwitchBarrier`
//! - Pluggable `TcpNatEngine` (`SmoltcpEngine` with live `Interface` caps rebuild, `FramePool`, TSO4).

use crate::conntrack::{GuestFrameSink, UdpConntrack};
use crate::dhcp::maybe_build_dhcp_reply;
use crate::dns::{handle_dns_query, truncate_dns_wire_if_needed};
use crate::egress_proxy::{
    connect_allowed_domain, default_domain_tcp_dial, extract_tls_sni, host_has_ipv6,
    serve_http_domain_proxy, InspectSniResult, MAX_PREFACE_BYTES, PREFACE_TIMEOUT,
};
use crate::engine::{
    normalize_ephemeral_port, restored_ephemeral_port, EngineTelemetry, FramePool,
    GuestOffloadSink, SmoltcpEngine, TcpNatEngine, EPHEMERAL_PORT_MIN,
};
use crate::fragment::Ipv4FragmentReassembler;
use crate::icmp::{spawn_external_icmp_echo, spawn_external_icmpv6_echo};
use crate::l3_nat::{
    build_icmp_dest_unreachable, build_icmp_echo_reply, build_icmpv6_dest_unreachable,
    build_icmpv6_echo_reply, build_ndp_neighbor_advertisement, build_ndp_router_advertisement,
    build_tcp_rst_frame, build_tcp_rst_v6_frame, build_udp_reply_frames, build_udp_v6_reply_frame,
    complete_virtio_tx_checksum, parse_ipv6_transport,
};
use crate::policy::{
    CompiledNetworkPolicy, EgressDecision, GUEST_DNS_IP, GUEST_DNS_IPV6, GUEST_GATEWAY_IP,
    GUEST_GATEWAY_IPV6, GUEST_GATEWAY_LL_IPV6, GUEST_IP, GUEST_IPV6,
};
use crate::tcp_bridge::{relay_bridge_to_stream, BridgeIo, TcpFlowKey, HOST_READ_CHUNK_BYTES};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::{NetFrameChannel, NetOffloadCaps};
use nai_protocol::{VmNetworkPolicy, VmNetworkRoutingSnapshot, VmNetworkStats};
use parking_lot::{Condvar, Mutex, RwLock};
use smoltcp::wire::{
    ArpPacket, EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv4Message, Icmpv4Packet,
    Icmpv6DstUnreachable, Icmpv6Message, Icmpv6Packet, IpProtocol, Ipv4Packet, Ipv6Packet,
    TcpPacket, UdpPacket,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;

const GW_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
const ALL_NODES_MCAST_MAC: EthernetAddress = EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
const ALL_NODES_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const DEFAULT_TCP_BUF_BYTES: usize = 512 * 1024;
const MAX_RX_QUEUE_FRAMES: usize = 4096;
/// Periodic unsolicited NDP RA renewal interval (10 min, well below 30 min `router_lifetime`).
const NDP_RA_RENEWAL_INTERVAL: Duration = Duration::from_secs(600);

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
    flow: TcpFlowKey,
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
    outbound_cancel: CancellationToken,
}

struct PolicySwitchBarrier {
    generation: u64,
    terminate_existing: bool,
    ack: oneshot::Sender<u64>,
}

type DialActivityHook = Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

#[derive(Clone)]
enum LocalTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
    UnixHttpLocalhost(PathBuf),
}

/// Per-VM dual-stack userspace NAT engine exposing `NetFrameChannel` to `VirtioNet`, hosting
/// `vm-<id>.dial.sock`, and enforcing runtime-updatable `VmNetworkPolicy` rules.
pub struct VmUserspaceNat {
    queues: Arc<Mutex<SharedQueues>>,
    frame_pool: FramePool,
    tx_notify: Arc<Notify>,
    rx_ready: Condvar,
    dial_sock_path: PathBuf,
    loopback_override: Arc<Mutex<HashMap<u16, LocalTarget>>>,
    on_dial_activity: DialActivityHook,
    active_state: Arc<RwLock<ActiveNetworkState>>,
    barrier_tx: Mutex<Option<mpsc::UnboundedSender<PolicySwitchBarrier>>>,
    offload_caps: Arc<RwLock<NetOffloadCaps>>,
    engine_telemetry: Arc<RwLock<EngineTelemetry>>,
    guest_mtu_atomic: Arc<AtomicU64>,
    /// Deterministic IPv6 mode override (`0` = auto via `host_has_ipv6()`, `1` = force on, `2` = force off).
    ipv6_override: AtomicU8,
    /// Monotonic inbound ephemeral source-port cursor shared with `SmoltcpEngine` and persisted in `vmstate.bin`.
    next_ephemeral_port: Arc<AtomicU16>,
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
        counters
            .applied_generation
            .store(init_gen, Ordering::Release);
        let telemetry = EngineTelemetry::default();
        telemetry.engine_mtu.store(1500, Ordering::Relaxed);
        Ok(Arc::new(Self {
            queues: Arc::new(Mutex::new(SharedQueues::default())),
            frame_pool: FramePool::new(),
            tx_notify: Arc::new(Notify::new()),
            rx_ready: Condvar::new(),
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
            ipv6_override: AtomicU8::new(0),
            next_ephemeral_port: Arc::new(AtomicU16::new(EPHEMERAL_PORT_MIN)),
            counters,
        }))
    }

    /// Deterministically override IPv6 enablement on this instance (`Some(true)` / `Some(false)` /
    /// `None` for automatic host detection), enabling host-independent CI unit testing.
    pub fn set_ipv6_override(&self, override_val: Option<bool>) {
        let code = match override_val {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        self.ipv6_override.store(code, Ordering::Relaxed);
    }

    fn ipv6_enabled(&self) -> bool {
        match self.ipv6_override.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => host_has_ipv6(),
        }
    }

    pub fn set_on_dial_activity(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.on_dial_activity.lock() = Some(cb);
    }

    pub fn dial_sock_path(&self) -> &Path {
        &self.dial_sock_path
    }

    pub fn register_loopback_override(&self, guest_port: u16, target: SocketAddr) {
        self.loopback_override
            .lock()
            .insert(guest_port, LocalTarget::Tcp(target));
    }

    /// Forward to a trusted service socket chosen at VM startup. The dial
    /// protocol carries a port only, never a host socket path.
    pub fn register_unix_override(&self, guest_port: u16, target: PathBuf) {
        self.loopback_override
            .lock()
            .insert(guest_port, LocalTarget::Unix(target));
    }

    /// Redirect `DIAL tcp <guest_port>` directly to a host Unix socket (such as `vphoned`'s
    /// `vsock.sock`). HTTP/1.1 requests rewrite `Host: localhost` and strip `Origin`; non-HTTP
    /// streams tunnel raw bytes directly.
    pub fn register_unix_http_localhost_override(&self, guest_port: u16, target: PathBuf) {
        self.loopback_override
            .lock()
            .insert(guest_port, LocalTarget::UnixHttpLocalhost(target));
    }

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
        self.rx_ready.notify_one();
    }

    /// A dedicated frame pump can wait without a polling timeout. The queue
    /// and shutdown flag use the same lock as both kinds of receiver.
    /// Drain already queued frames before reporting shutdown.
    pub fn recv_for_guest_blocking(&self) -> Option<Vec<u8>> {
        let mut q = self.queues.lock();
        loop {
            if let Some((_, frame)) = q.to_guest.pop_front() {
                return Some(frame);
            }
            if q.shutdown {
                return None;
            }
            self.rx_ready.wait(&mut q);
        }
    }

    pub fn spawn(self: &Arc<Self>) -> Result<tokio::task::JoinHandle<()>> {
        let start = self.prepare_spawn()?;
        Ok(start())
    }

    /// Bind the VM's private dial listener in this runtime, but defer accepting
    /// connections until the device backends are ready. Pending callers wait in
    /// the kernel's bounded listen queue. Dropping the starter closes the listener.
    pub fn prepare_spawn(
        self: &Arc<Self>,
    ) -> Result<impl FnOnce() -> tokio::task::JoinHandle<()> + Send + 'static> {
        if self.dial_sock_path.exists() {
            let _ = std::fs::remove_file(&self.dial_sock_path);
        }
        if let Some(parent) = self.dial_sock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(&self.dial_sock_path).with_context(|| {
            format!(
                "bind internal dial socket {}",
                self.dial_sock_path.display()
            )
        })?;
        let nat = Arc::clone(self);
        Ok(move || Self::spawn_bound(nat, listener))
    }

    fn spawn_bound(nat: Arc<Self>, listener: UnixListener) -> tokio::task::JoinHandle<()> {
        let (dial_tx, mut dial_rx) = mpsc::channel::<InboundDialReq>(128);
        let (barrier_tx, mut barrier_rx) = mpsc::unbounded_channel::<PolicySwitchBarrier>();
        *nat.barrier_tx.lock() = Some(barrier_tx);

        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        // Task 1: accept `DIAL tcp <port>\n` / `DIAL_QUIET tcp <port>\n` on `vm-<id>.dial.sock`
        let overrides = Arc::clone(&nat.loopback_override);
        let on_activity = Arc::clone(&nat.on_dial_activity);
        let dial_notify = Arc::clone(&nat.tx_notify);
        let accept_guard = AbortOnDrop(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = dial_tx.clone();
                let ov = Arc::clone(&overrides);
                let act = Arc::clone(&on_activity);
                let notify = Arc::clone(&dial_notify);
                tokio::spawn(async move {
                    // Prefer reactor shutdown even if the client is also readable.
                    let result = tokio::select! {
                        biased;
                        _ = tx.closed() => return,
                        result = handle_dial_client(stream, &tx, ov, act, notify) => result,
                    };
                    if let Err(e) = result {
                        tracing::debug!(error = %e, "dial socket client ended");
                    }
                });
            }
        }));

        // Task 2: event-driven dual-stack (IPv4 + IPv6) reactor backed by `TcpNatEngine`
        tokio::spawn(async move {
            let _accept_guard = accept_guard;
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
            let mut tcp_engine: Box<dyn TcpNatEngine + Send> =
                Box::new(SmoltcpEngine::with_ephemeral_port_cursor(
                    GW_MAC,
                    offload_sink,
                    nat.frame_pool.clone(),
                    initial_mtu,
                    tcp_buf_bytes,
                    Arc::clone(&nat.next_ephemeral_port),
                ));
            *nat.engine_telemetry.write() = tcp_engine.telemetry();

            let mut pending_direct_flows: HashSet<TcpFlowKey> = HashSet::new();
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
            let mut drained: Vec<([u8; 12], Vec<u8>)> = Vec::with_capacity(256);
            let mut last_reap = std::time::Instant::now();
            let mut last_ra_sent: Option<std::time::Instant> = None;
            let mut guest_seen_frame = false;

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
                        udp_conntrack.counters.icmp_ptb_sent.load(Ordering::Relaxed),
                        Ordering::Relaxed,
                    );
                    last_reap = std::time::Instant::now();
                }

                // Process synchronous policy-switch barriers FIRST.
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

                // 1. Drain guest TX frames into reusable `drained` buffer & dispatch IPv4 + IPv6.
                drained.clear();
                {
                    let mut q = nat.queues.lock();
                    drained.extend(q.from_guest.drain(..));
                }
                for (hdr, mut frame) in drained.drain(..) {
                    guest_seen_frame = true;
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

                    // 1b. ARP (IPv4): ignore self-DAD & external IPs; only allow gw/DNS ARP.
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
                    let guest_mac = eth.src_addr();

                    match eth.ethertype() {
                        EthernetProtocol::Ipv4 => {
                            let Ok(ip_pkt) = Ipv4Packet::new_checked(eth.payload()) else {
                                nat.frame_pool.release(frame);
                                continue;
                            };
                            let total_len = ip_pkt.total_len() as usize;
                            if total_len < ip_pkt.header_len() as usize
                                || total_len > eth.payload().len()
                            {
                                nat.frame_pool.release(frame);
                                continue;
                            }
                            let ipv4_slice = &eth.payload()[..total_len];
                            let proto = ip_pkt.next_header();
                            let dst_ip = Ipv4Addr::from(ip_pkt.dst_addr().octets());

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

                            if proto == IpProtocol::Tcp {
                                if let Some((dst_port, src_port, syn_seq)) =
                                    parse_outbound_tcp4_syn_details(ipv4_slice, dst_ip)
                                {
                                    handle_outbound_tcp_syn(
                                        TcpFlowKey {
                                            guest_ip: IpAddr::V4(GUEST_IP),
                                            guest_port: src_port,
                                            remote_ip: IpAddr::V4(dst_ip),
                                            remote_port: dst_port,
                                        },
                                        syn_seq,
                                        guest_mac,
                                        frame,
                                        active_gen,
                                        &cur_policy,
                                        &outbound_cancel,
                                        &mut *tcp_engine,
                                        &mut pending_direct_flows,
                                        &direct_tx,
                                        &nat.counters,
                                        &nat.tx_notify,
                                        &nat.frame_pool,
                                        &sink,
                                    );
                                    continue;
                                }
                                tcp_engine.push_guest_frame(frame);
                                continue;
                            }
                            nat.frame_pool.release(frame);
                        }

                        EthernetProtocol::Ipv6 => {
                            // Respect `NAI_NET_IPV6=off` (or per-instance override / IPv4-only host)
                            // consistently across NDP RA and IPv6 dataplane.
                            if !nat.ipv6_enabled() {
                                nat.frame_pool.release(frame);
                                continue;
                            }
                            let Ok(ip6_pkt) = Ipv6Packet::new_checked(eth.payload()) else {
                                nat.frame_pool.release(frame);
                                continue;
                            };
                            let total_len = 40usize.saturating_add(ip6_pkt.payload_len() as usize);
                            if total_len > eth.payload().len() {
                                nat.frame_pool.release(frame);
                                continue;
                            }
                            let ipv6_slice = &eth.payload()[..total_len];
                            let src_v6 = Ipv6Addr::from(ip6_pkt.src_addr().octets());
                            let dst_v6 = Ipv6Addr::from(ip6_pkt.dst_addr().octets());
                            let Some((proto, l4_off, is_frag)) = parse_ipv6_transport(ipv6_slice)
                            else {
                                nat.frame_pool.release(frame);
                                continue;
                            };
                            // Fail-closed on fragmented IPv6 packets to prevent L4 policy evasion.
                            if is_frag {
                                nat.counters
                                    .udp_dropped_fragment
                                    .fetch_add(1, Ordering::Relaxed);
                                nat.frame_pool.release(frame);
                                continue;
                            }
                            let l4_slice = &ipv6_slice[l4_off..];

                            if proto == IpProtocol::Icmpv6 {
                                let (forward_to_smoltcp, sent_ra) = handle_guest_icmpv6(
                                    ipv6_slice,
                                    l4_slice,
                                    src_v6,
                                    dst_v6,
                                    guest_mac,
                                    &cur_policy,
                                    &nat.counters,
                                    &nat.guest_mtu_atomic,
                                    &sink,
                                );
                                if sent_ra {
                                    last_ra_sent = Some(std::time::Instant::now());
                                }
                                if forward_to_smoltcp {
                                    tcp_engine.push_guest_frame(frame);
                                } else {
                                    nat.frame_pool.release(frame);
                                }
                                continue;
                            }

                            if proto == IpProtocol::Udp {
                                handle_guest_udp6(
                                    ipv6_slice,
                                    l4_slice,
                                    src_v6,
                                    dst_v6,
                                    guest_mac,
                                    &cur_policy,
                                    &mut udp_conntrack,
                                    &nat.counters,
                                    &nat.guest_mtu_atomic,
                                    &sink,
                                );
                                nat.frame_pool.release(frame);
                                continue;
                            }

                            if proto == IpProtocol::Tcp {
                                if let Some((dst_port, src_port, syn_seq)) =
                                    parse_outbound_tcp6_syn_details(l4_slice, dst_v6)
                                {
                                    handle_outbound_tcp_syn(
                                        TcpFlowKey {
                                            guest_ip: IpAddr::V6(src_v6),
                                            guest_port: src_port,
                                            remote_ip: IpAddr::V6(dst_v6),
                                            remote_port: dst_port,
                                        },
                                        syn_seq,
                                        guest_mac,
                                        frame,
                                        active_gen,
                                        &cur_policy,
                                        &outbound_cancel,
                                        &mut *tcp_engine,
                                        &mut pending_direct_flows,
                                        &direct_tx,
                                        &nat.counters,
                                        &nat.tx_notify,
                                        &nat.frame_pool,
                                        &sink,
                                    );
                                    continue;
                                }
                                tcp_engine.push_guest_frame(frame);
                                continue;
                            }
                            nat.frame_pool.release(frame);
                        }

                        _ => {
                            nat.frame_pool.release(frame);
                        }
                    }
                }

                // 2. Collect completed direct outbound host connects (IPv4 & IPv6) and re-verify
                //    against the CURRENT active policy generation before admitting into `smoltcp`!
                let (latest_gen, latest_policy, latest_cancel) = nat.current_active_tuple();
                while let Ok(res) = direct_rx.try_recv() {
                    pending_direct_flows.remove(&res.flow);
                    let still_allowed = res.policy_gen == latest_gen
                        || matches!(
                            latest_policy.decide_tcp(res.flow.remote_ip, res.flow.remote_port),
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
                            send_tcp_rst_for_flow(
                                GW_MAC,
                                res.guest_mac,
                                res.flow,
                                res.guest_syn_seq,
                                &sink,
                            );
                            nat.frame_pool.release(res.syn_frame);
                        }
                        (true, None) => {
                            send_tcp_rst_for_flow(
                                GW_MAC,
                                res.guest_mac,
                                res.flow,
                                res.guest_syn_seq,
                                &sink,
                            );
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

                // 4. Non-blocking TCP engine poll & full-window pump (also flushes abort RSTs!).
                tcp_engine.poll_and_pump(&mut tmp_buf);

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

                // Emit an initial unsolicited NDP RA once the guest NIC is active (e.g. after a
                // warm-snapshot resume where wall-clock jumps can expire cached SLAAC router
                // lifetimes) and renew every 10m (< 30m router_lifetime) so long-lived guests
                // never lose their default IPv6 route. Skip unsolicited RA when airgapped.
                // Checked after guest TX processing so the first frame emits immediately instead
                // of waiting for an idle poll_delay interval.
                if guest_seen_frame
                    && !latest_policy.airgapped
                    && last_ra_sent
                        .map(|t| t.elapsed() >= NDP_RA_RENEWAL_INTERVAL)
                        .unwrap_or(true)
                    && nat.ipv6_enabled()
                {
                    let mtu = nat.guest_mtu_atomic.load(Ordering::Relaxed).max(1500) as u32;
                    let ra = build_ndp_router_advertisement(
                        GW_MAC,
                        ALL_NODES_MCAST_MAC,
                        GUEST_GATEWAY_LL_IPV6,
                        ALL_NODES_IPV6,
                        mtu,
                    );
                    (sink)(ra);
                    last_ra_sent = Some(std::time::Instant::now());
                }

                // 5. Event-driven wait until next guest TX, host I/O event, or `smoltcp` timer.
                if !nat.queues.lock().from_guest.is_empty() {
                    continue;
                }
                let poll_wait = tcp_engine.poll_delay();
                if !poll_wait.is_zero() {
                    let _ = tokio::time::timeout(poll_wait, nat.tx_notify.notified()).await;
                }
            }
        })
    }
}

fn send_tcp_rst_for_flow(
    gw_mac: EthernetAddress,
    guest_mac: EthernetAddress,
    flow: TcpFlowKey,
    syn_seq: u32,
    sink: &GuestFrameSink,
) {
    let rst = match (flow.remote_ip, flow.guest_ip) {
        (IpAddr::V4(d4), IpAddr::V4(g4)) => build_tcp_rst_frame(
            gw_mac,
            guest_mac,
            d4,
            g4,
            flow.remote_port,
            flow.guest_port,
            syn_seq,
        ),
        (IpAddr::V6(d6), IpAddr::V6(g6)) => build_tcp_rst_v6_frame(
            gw_mac,
            guest_mac,
            d6,
            g6,
            flow.remote_port,
            flow.guest_port,
            syn_seq,
        ),
        _ => return,
    };
    (sink)(rst);
}

#[allow(clippy::too_many_arguments)]
fn handle_outbound_tcp_syn(
    flow: TcpFlowKey,
    syn_seq: u32,
    guest_mac: EthernetAddress,
    frame: Vec<u8>,
    active_gen: u64,
    cur_policy: &Arc<CompiledNetworkPolicy>,
    outbound_cancel: &CancellationToken,
    tcp_engine: &mut dyn TcpNatEngine,
    pending_direct_flows: &mut HashSet<TcpFlowKey>,
    direct_tx: &mpsc::Sender<DirectConnectResult>,
    counters: &Arc<NatCounters>,
    tx_notify: &Arc<Notify>,
    frame_pool: &FramePool,
    sink: &GuestFrameSink,
) {
    if tcp_engine.has_active_outbound(&flow) || pending_direct_flows.contains(&flow) {
        frame_pool.release(frame);
        return;
    }

    // Embedded TCP-53 DNS at 10.0.2.3:53 or fd00:10:0:2::3:53
    if CompiledNetworkPolicy::is_dns_ip(flow.remote_ip) && flow.remote_port == 53 {
        if let Some(io) = tcp_engine.accept_outbound_syn(flow, frame, Arc::clone(tx_notify)) {
            spawn_tcp_dns_task(io, Arc::clone(cur_policy), Arc::clone(counters));
        }
        return;
    }

    match cur_policy.decide_tcp(flow.remote_ip, flow.remote_port) {
        EgressDecision::Deny(_) => {
            counters.egress_denied_tcp.fetch_add(1, Ordering::Relaxed);
            send_tcp_rst_for_flow(GW_MAC, guest_mac, flow, syn_seq, sink);
            frame_pool.release(frame);
        }
        EgressDecision::AllowDirect | EgressDecision::AllowHostLoopback => {
            let target_ip = if CompiledNetworkPolicy::is_gateway_ip(flow.remote_ip) {
                match flow.remote_ip {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                }
            } else {
                flow.remote_ip
            };
            pending_direct_flows.insert(flow);
            let tx_done = direct_tx.clone();
            let notify = Arc::clone(tx_notify);
            let cancel = outbound_cancel.clone();
            let policy_gen = active_gen;
            tokio::spawn(async move {
                let target = SocketAddr::new(target_ip, flow.remote_port);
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
            if let Some(io) = tcp_engine.accept_outbound_syn(flow, frame, Arc::clone(tx_notify)) {
                spawn_domain_proxy_task(
                    io,
                    port,
                    Arc::clone(cur_policy),
                    Arc::clone(&counters.egress_denied_tcp),
                    outbound_cancel.clone(),
                );
            }
        }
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
        let mut q = self.queues.lock();
        if q.to_guest.is_empty() && !q.shutdown {
            self.rx_ready.wait_for(&mut q, timeout);
        }
    }

    fn notify_shutdown(&self) {
        self.queues.lock().shutdown = true;
        self.active_state.read().outbound_cancel.cancel();
        // Retain a permit if the sole reactor is between checking shutdown
        // and registering its waiter.
        self.tx_notify.notify_one();
        self.rx_ready.notify_all();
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

    fn next_ephemeral_port(&self) -> Option<u16> {
        Some(normalize_ephemeral_port(
            self.next_ephemeral_port.load(Ordering::Relaxed),
        ))
    }

    fn restore_ephemeral_port(&self, saved: u16) {
        self.next_ephemeral_port
            .store(restored_ephemeral_port(saved), Ordering::Relaxed);
    }
}

fn spawn_domain_proxy_task(
    mut io: BridgeIo,
    port: u16,
    policy: Arc<CompiledNetworkPolicy>,
    denied_counter: Arc<AtomicU64>,
    cancel: CancellationToken,
) {
    if port == 80 {
        tokio::spawn(async move {
            let dial_cancel = cancel.clone();
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = serve_http_domain_proxy(
                    io,
                    policy,
                    denied_counter,
                    80,
                    move |pol, host, p| default_domain_tcp_dial(pol, host, p, dial_cancel.clone()),
                ) => {}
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

        let mut upstream =
            match connect_allowed_domain(&policy, &hostname, port, cancel.clone()).await {
                Ok(s) => s,
                Err(status) => {
                    if status == http::StatusCode::FORBIDDEN {
                        tracing::debug!(%hostname, port, "TLS SNI egress denied by policy");
                        denied_counter.fetch_add(1, Ordering::Relaxed);
                    }
                    io.abort().await;
                    return;
                }
            };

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

/// Handle guest ICMPv6 packets (NDP RS/NS/NA and ICMPv6 Echo Request).
/// Returns `(forward_to_smoltcp, sent_ra)`.
#[allow(clippy::too_many_arguments)]
fn handle_guest_icmpv6(
    ipv6_slice: &[u8],
    l4_slice: &[u8],
    src_v6: Ipv6Addr,
    dst_v6: Ipv6Addr,
    guest_mac: EthernetAddress,
    policy: &CompiledNetworkPolicy,
    counters: &NatCounters,
    guest_mtu_atomic: &Arc<AtomicU64>,
    sink: &GuestFrameSink,
) -> (bool, bool) {
    let Ok(icmp6) = Icmpv6Packet::new_checked(l4_slice) else {
        return (false, false);
    };
    match icmp6.msg_type() {
        // NDP Router Solicitation (Type 133): respond with RA advertising `fd00:10:0:2::/64`.
        Icmpv6Message::RouterSolicit => {
            let (reply_dst, reply_mac) = if src_v6.is_unspecified() {
                (ALL_NODES_IPV6, ALL_NODES_MCAST_MAC)
            } else {
                (src_v6, guest_mac)
            };
            let mtu = guest_mtu_atomic.load(Ordering::Relaxed).max(1500) as u32;
            let ra = build_ndp_router_advertisement(
                GW_MAC,
                reply_mac,
                GUEST_GATEWAY_LL_IPV6,
                reply_dst,
                mtu,
            );
            (sink)(ra);
            (false, true)
        }
        // NDP Neighbor Solicitation (Type 135): answer ONLY for virtual gw/DNS; drop DAD & random IPs.
        Icmpv6Message::NeighborSolicit => {
            if l4_slice.len() < 24 {
                return (false, false);
            }
            let target = Ipv6Addr::from(icmp6.target_addr().octets());
            if target == GUEST_GATEWAY_LL_IPV6
                || target == GUEST_GATEWAY_IPV6
                || target == GUEST_DNS_IPV6
            {
                let solicited = !src_v6.is_unspecified();
                let (reply_dst, reply_mac) = if solicited {
                    (src_v6, guest_mac)
                } else {
                    (ALL_NODES_IPV6, ALL_NODES_MCAST_MAC)
                };
                let na = build_ndp_neighbor_advertisement(
                    GW_MAC, reply_mac, target, reply_dst, solicited, true,
                );
                (sink)(na);
            }
            (false, false)
        }
        // NDP Neighbor Advertisement (Type 136): forward into `smoltcp` so its neighbor cache learns
        // guest MAC when `smoltcp` resolves `fd00:10:0:2::15` (or guest SLAAC address).
        Icmpv6Message::NeighborAdvert => (true, false),
        // ICMPv6 Echo Request (Type 128): intercept 100% before `smoltcp` (no fake `any_ip` ping6!).
        Icmpv6Message::EchoRequest if icmp6.msg_code() == 0 => {
            if l4_slice.len() < 8 {
                return (false, false);
            }
            let icmp_id = icmp6.echo_ident();
            let icmp_seq = icmp6.echo_seq_no();
            let payload = &l4_slice[8..];

            if dst_v6 == GUEST_GATEWAY_LL_IPV6
                || dst_v6 == GUEST_GATEWAY_IPV6
                || dst_v6 == GUEST_DNS_IPV6
            {
                let reply = build_icmpv6_echo_reply(
                    GW_MAC, guest_mac, dst_v6, src_v6, icmp_id, icmp_seq, payload,
                );
                (sink)(reply);
                return (false, false);
            }

            match policy.decide_icmp(dst_v6) {
                Ok(()) => {
                    spawn_external_icmpv6_echo(
                        GW_MAC,
                        guest_mac,
                        src_v6,
                        dst_v6,
                        icmp_id,
                        icmp_seq,
                        payload.to_vec(),
                        Arc::clone(sink),
                    );
                }
                Err(_) => {
                    counters.egress_denied_icmp.fetch_add(1, Ordering::Relaxed);
                    let router_ip = if src_v6.is_unicast_link_local() {
                        GUEST_GATEWAY_LL_IPV6
                    } else {
                        GUEST_GATEWAY_IPV6
                    };
                    if let Some(unreach) = build_icmpv6_dest_unreachable(
                        GW_MAC,
                        guest_mac,
                        router_ip,
                        src_v6,
                        Icmpv6DstUnreachable::AdminProhibit,
                        ipv6_slice,
                    ) {
                        (sink)(unreach);
                    }
                }
            }
            (false, false)
        }
        _ => (false, false),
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
                counters
                    .udp_dropped_fragment
                    .fetch_add(1, Ordering::Relaxed);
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
                let max_udp4_payload = mtu.saturating_sub(28);
                let wire = truncate_dns_wire_if_needed(
                    reply.wire,
                    reply.client_udp_limit,
                    max_udp4_payload,
                );
                let frames = build_udp_reply_frames(
                    GW_MAC,
                    guest_mac,
                    GUEST_DNS_IP,
                    GUEST_IP,
                    53,
                    src_port,
                    &wire,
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
                GUEST_IP,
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
                GUEST_IP,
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

#[allow(clippy::too_many_arguments)]
fn handle_guest_udp6(
    ipv6_slice: &[u8],
    l4_slice: &[u8],
    src_v6: Ipv6Addr,
    dst_v6: Ipv6Addr,
    guest_mac: EthernetAddress,
    policy: &Arc<CompiledNetworkPolicy>,
    udp_conntrack: &mut UdpConntrack,
    counters: &Arc<NatCounters>,
    guest_mtu_atomic: &Arc<AtomicU64>,
    sink: &GuestFrameSink,
) {
    if dst_v6.is_multicast() || dst_v6.is_unspecified() || dst_v6 == GUEST_IPV6 {
        return;
    }
    let Ok(udp) = UdpPacket::new_checked(l4_slice) else {
        return;
    };
    let src_port = udp.src_port();
    let dst_port = udp.dst_port();

    // Embedded IPv6 DNS server at `fd00:10:0:2::3:53` (RFC 1035 TC=1 truncation if > Guest MTU)
    if dst_v6 == GUEST_DNS_IPV6 && dst_port == 53 {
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
                let max_udp6_payload = mtu.saturating_sub(48);
                let wire = truncate_dns_wire_if_needed(
                    reply.wire,
                    reply.client_udp_limit,
                    max_udp6_payload,
                );
                let frame = build_udp_v6_reply_frame(
                    GW_MAC,
                    guest_mac,
                    GUEST_DNS_IPV6,
                    src_v6,
                    53,
                    src_port,
                    &wire,
                );
                (sink)(frame);
            }
        });
        return;
    }

    match policy.decide_udp(dst_v6, dst_port) {
        EgressDecision::AllowDirect => {
            udp_conntrack.forward_outbound(
                src_v6,
                src_port,
                dst_v6,
                dst_v6,
                dst_port,
                true,
                ipv6_slice,
                udp.payload(),
            );
        }
        EgressDecision::AllowHostLoopback => {
            udp_conntrack.forward_outbound(
                src_v6,
                src_port,
                dst_v6,
                Ipv6Addr::LOCALHOST,
                dst_port,
                true,
                ipv6_slice,
                udp.payload(),
            );
        }
        EgressDecision::Deny(_) | EgressDecision::InspectDomain { .. } => {
            counters.egress_denied_udp.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn starts_with_http_method(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    METHODS.iter().any(|m| {
        let n = buf.len().min(m.len());
        n > 0 && buf[..n] == m[..n]
    })
}

async fn serve_unix_http_localhost_override(
    mut client: UnixStream,
    mut initial: Vec<u8>,
    first_vsock: UnixStream,
    sock_path: PathBuf,
) -> Result<()> {
    use http::header::{HeaderValue, CONNECTION, HOST, ORIGIN, UPGRADE};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    if initial.len() < 4 {
        let mut peek = [0u8; 8];
        let n = client.read(&mut peek).await?;
        if n == 0 {
            return Ok(());
        }
        initial.extend_from_slice(&peek[..n]);
    }

    if !starts_with_http_method(&initial) {
        let mut upstream = first_vsock;
        upstream.write_all(&initial).await?;
        let _ = tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut upstream,
            256 * 1024,
            256 * 1024,
        )
        .await;
        return Ok(());
    }

    let first_slot = Arc::new(Mutex::new(Some(first_vsock)));
    let sock_arc = Arc::new(sock_path);
    let svc = service_fn(move |mut req: http::Request<Incoming>| {
        let slot = Arc::clone(&first_slot);
        let sock = Arc::clone(&sock_arc);
        async move {
            let taken = slot.lock().take();
            let vsock = match taken {
                Some(s) => s,
                None => UnixStream::connect(sock.as_path())
                    .await
                    .with_context(|| format!("connect unix override {}", sock.display()))?,
            };
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(vsock))
                .await
                .context("unix override HTTP/1.1 handshake")?;
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });

            let wants_upgrade = req.headers().contains_key(UPGRADE);
            let client_up = wants_upgrade.then(|| hyper::upgrade::on(&mut req));
            req.headers_mut()
                .insert(HOST, HeaderValue::from_static("localhost"));
            req.headers_mut().remove(ORIGIN);
            if !wants_upgrade {
                req.headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
            }

            let mut resp = sender.send_request(req).await?;
            if !wants_upgrade {
                resp.headers_mut().remove(CONNECTION);
            }
            if let Some(c_up) = client_up {
                if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS {
                    let u_up = hyper::upgrade::on(&mut resp);
                    tokio::spawn(async move {
                        if let (Ok(c), Ok(u)) = tokio::join!(c_up, u_up) {
                            let mut cio = TokioIo::new(c);
                            let mut uio = TokioIo::new(u);
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut cio,
                                &mut uio,
                                256 * 1024,
                                256 * 1024,
                            )
                            .await;
                        }
                    });
                }
            }
            Ok::<_, anyhow::Error>(resp)
        }
    });

    let combined = tokio_util::io::InspectReader::new(client, |_| {});
    let (rd, wr) = tokio::io::split(combined);
    let chained_rd = tokio::io::AsyncReadExt::chain(std::io::Cursor::new(initial), rd);
    let io = TokioIo::new(tokio::io::join(chained_rd, wr));
    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
        .context("unix http override connection")
}

async fn handle_dial_client(
    stream: UnixStream,
    dial_tx: &mpsc::Sender<InboundDialReq>,
    overrides: Arc<Mutex<HashMap<u16, LocalTarget>>>,
    on_activity: DialActivityHook,
    tx_notify: Arc<Notify>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    // Another worker may have stopped the reactor during this read.
    if dial_tx.is_closed() {
        return Ok(());
    }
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
    let target = overrides.lock().get(&port).cloned();
    if let Some(LocalTarget::Unix(path)) = target {
        let mut upstream = match UnixStream::connect(path).await {
            Ok(stream) => stream,
            Err(error) => {
                let _ = reader.write_all(b"ERR guest service unavailable\n").await;
                return Err(error.into());
            }
        };
        reader.write_all(b"OK\n").await?;
        // Preserve any payload coalesced with DIAL. This path does not
        // parse or rewrite HTTP headers (including Host and Origin).
        tokio::io::copy_bidirectional_with_sizes(&mut reader, &mut upstream, 16 * 1024, 64 * 1024)
            .await?;
        return Ok(());
    }
    if let Some(LocalTarget::UnixHttpLocalhost(path)) = target {
        let first_vsock = match UnixStream::connect(&path).await {
            Ok(stream) => stream,
            Err(error) => {
                let _ = reader.write_all(b"ERR guest service unavailable\n").await;
                return Err(error.into());
            }
        };
        let buffered = reader.buffer().to_vec();
        let mut s = reader.into_inner();
        s.write_all(b"OK\n").await?;
        let _ = serve_unix_http_localhost_override(s, buffered, first_vsock, path).await;
        return Ok(());
    }

    let mut s = reader.into_inner();
    if let Some(LocalTarget::Tcp(addr)) = target {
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

pub async fn dial_guest_tcp(dial_sock_path: &Path, guest_port: u16) -> Result<UnixStream> {
    dial_guest_tcp_with_cmd(dial_sock_path, guest_port, "DIAL").await
}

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

fn parse_outbound_tcp4_syn_details(ipv4: &[u8], dst: Ipv4Addr) -> Option<(u16, u16, u32)> {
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

fn parse_outbound_tcp6_syn_details(l4: &[u8], dst: Ipv6Addr) -> Option<(u16, u16, u32)> {
    if dst == GUEST_IPV6 || dst.is_multicast() || dst.is_unspecified() {
        return None;
    }
    let tcp = TcpPacket::new_checked(l4).ok()?;
    if tcp.syn() && !tcp.ack() {
        Some((tcp.dst_port(), tcp.src_port(), tcp.seq_number().0 as u32))
    } else {
        None
    }
}
#[cfg(test)]
mod unix_override_tests {
    use super::*;

    #[tokio::test]
    async fn queued_dial_waits_for_start_and_does_not_report_false_readiness() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("guest");
            let dial = dir.path().join("dial");
            let listener = UnixListener::bind(&path).unwrap();
            let nat = VmUserspaceNat::new(&dial);
            nat.register_unix_override(1339, path.clone());
            let start = nat.prepare_spawn().unwrap();
            let mut client = UnixStream::connect(&dial).await.unwrap();
            client.write_all(b"DIAL tcp 1339\nping").await.unwrap();
            let mut response = [0; 3];
            let early = tokio::time::timeout(Duration::from_millis(50), async {
                tokio::select! {
                    res = listener.accept() => { let _ = res; }
                    res = client.read(&mut response) => { let _ = res; }
                }
            })
            .await;
            assert!(
                early.is_err(),
                "dial must stay queued until start() is called"
            );
            let task = start();
            let (mut server, _) = listener.accept().await.unwrap();
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"OK\n");
            let mut request = [0; 4];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            task.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_reactor_stops_accepting_unix_override_dials() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for i in 0..10 {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join(format!("guest-{i}"));
                let dial = dir.path().join(format!("dial-{i}"));
                let listener = UnixListener::bind(&path).unwrap();
                let nat = VmUserspaceNat::new(&dial);
                nat.register_unix_override(1339, path.clone());
                let start = nat.prepare_spawn().unwrap();
                let task = start();
                task.abort();
                let _ = task.await;
                drop(nat);

                let dial_res =
                    tokio::time::timeout(Duration::from_millis(200), dial_guest_tcp(&dial, 1339))
                        .await;
                assert!(
                    matches!(dial_res, Ok(Err(_))),
                    "dial after reactor cancellation must fail cleanly, got {dial_res:?}"
                );
                let accepted =
                    tokio::time::timeout(Duration::from_millis(30), listener.accept()).await;
                assert!(
                    accepted.is_err(),
                    "upstream listener must not accept dials after reactor cancellation"
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_reactor_closes_pending_and_active_unix_dials() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("guest");
            let dial = dir.path().join("dial");
            let listener = UnixListener::bind(&path).unwrap();
            let nat = VmUserspaceNat::new(&dial);
            nat.register_unix_override(1339, path.clone());
            let task = nat.spawn().unwrap();

            let mut pending = UnixStream::connect(&dial).await.unwrap();
            pending.write_all(b"DIAL tcp ").await.unwrap();
            // Completing a second dial ensures the first has already been accepted.
            let mut active = dial_guest_tcp(&dial, 1339).await.unwrap();
            let (mut upstream, _) = listener.accept().await.unwrap();

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            drop(nat);
            drop(listener);
            std::fs::remove_file(&path).unwrap();
            let replacement = UnixListener::bind(&path).unwrap();

            // An old client must not reach a new service at the same path.
            let _ = pending.write_all(b"1339\nping").await;
            for stream in [&mut pending, &mut active, &mut upstream] {
                assert!(matches!(stream.read(&mut [0; 1]).await, Ok(0) | Err(_)));
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), replacement.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_start_disconnects_a_queued_dial_without_acknowledging_it() {
        let dir = tempfile::tempdir().unwrap();
        let dial = dir.path().join("dial");
        let nat = VmUserspaceNat::new(&dial);
        let start = nat.prepare_spawn().unwrap();
        let mut client = UnixStream::connect(&dial).await.unwrap();
        client.write_all(b"DIAL tcp 1339\n").await.unwrap();
        drop(start);
        let mut buf = [0; 3];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(read, Err(_) | Ok(0)));
    }

    #[test]
    fn blocking_guest_receive_drains_in_order_and_stops_on_shutdown() {
        use std::sync::mpsc::sync_channel;

        let nat = VmUserspaceNat::new("unused");
        nat.push_frame_to_guest(vec![0]);
        let rx = Arc::clone(&nat);
        let (sent, received) = sync_channel(1);
        let thread = std::thread::spawn(move || {
            while let Some(frame) = rx.recv_for_guest_blocking() {
                sent.send(Some(frame)).unwrap();
            }
            sent.send(None).unwrap();
        });
        let next = || received.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(next(), Some(vec![0]));
        // Race arrivals with the reader going back to sleep.
        for i in 1..=128 {
            nat.push_frame_to_guest(vec![i]);
            assert_eq!(next(), Some(vec![i]));
        }
        nat.notify_shutdown();
        assert_eq!(next(), None);
        thread.join().unwrap();
    }

    #[test]
    fn shutdown_before_wait_does_not_lose_a_queued_guest_frame() {
        let nat = VmUserspaceNat::new("unused");
        nat.push_frame_to_guest(vec![1]);
        nat.notify_shutdown();
        assert_eq!(nat.recv_for_guest_blocking(), Some(vec![1]));
        assert_eq!(nat.recv_for_guest_blocking(), None);
        nat.wait_for_guest(Duration::from_secs(1));
    }

    #[tokio::test]
    async fn unix_override_preserves_request_bytes_and_half_close() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("guest");
            let dial = dir.path().join("dial");
            let nat = VmUserspaceNat::new(&dial);
            nat.register_unix_override(1339, path.clone());
            let task = nat.spawn().unwrap();
            assert!(dial_guest_tcp(&dial, 1339).await.is_err());
            let listener = UnixListener::bind(&path).unwrap();
            let mut client = UnixStream::connect(&dial).await.unwrap();
            let payload = b"GET /health HTTP/1.1\r\nHost: test\r\nOrigin: null\r\n\r\n";
            client
                .write_all(&[b"DIAL tcp 1339\n".as_slice(), payload].concat())
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            server.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, payload);
            let response = vec![42; 512 * 1024];
            let ((), result) = tokio::join!(
                async {
                    server.write_all(&response).await.unwrap();
                    server.shutdown().await.unwrap();
                },
                async {
                    let mut data = Vec::new();
                    client.read_to_end(&mut data).await.unwrap();
                    data
                }
            );
            assert_eq!(&result[..3], b"OK\n");
            assert_eq!(result[3..], response);
            task.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unsolicited_ipv6_ra_arrives_immediately_under_idle_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let nat = VmUserspaceNat::new(dir.path().join("dial.sock"));
        nat.set_ipv6_override(Some(true));
        let task = nat.spawn().unwrap();
        // Let the reactor enter its 500ms idle poll_delay wait with no active TCP bridges.
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Send a minimal non-IPv6 guest TX frame (ARP-like ethertype 0x0806) to mark the NIC active.
        let mut frame = vec![0u8; 60];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        let sent_at = std::time::Instant::now();
        nat.send_from_guest_with_hdr([0u8; 12], &frame);
        let received = tokio::task::spawn_blocking({
            let nat = Arc::clone(&nat);
            move || nat.recv_for_guest_blocking()
        });
        let result = tokio::time::timeout(Duration::from_millis(100), received).await;
        // A timeout cannot cancel a running blocking receiver. Wake it before any assertion.
        nat.notify_shutdown();
        task.abort();
        let ra = result
            .expect("unsolicited IPv6 RA must arrive well before 500ms idle poll_delay")
            .unwrap()
            .expect("expected unsolicited IPv6 RA frame");
        assert!(
            sent_at.elapsed() < Duration::from_millis(100),
            "RA took {:?}",
            sent_at.elapsed()
        );
        // Ethernet type 0x86DD (IPv6) + ICMPv6 next header (58) + Router Advertisement (134)
        assert_eq!(&ra[12..14], &0x86DDu16.to_be_bytes());
        assert_eq!(ra[20], 58);
        assert_eq!(ra[54], 134);
    }
}
