//! Unified memory reclaim coordinator (`Auto` / `Balloon` / `Hvc` / `None`) and
//! host-driven `ActiveBalloonController` backed by `nai-agent` 64-bit memory telemetry.

use anyhow::{bail, Result};
use nai_devices::{VirtioBalloonBackend, VirtioPciDevice};
use nai_protocol::{
    AgentMemStats, MachineProfile, MemoryReclaimConfig, MemoryReclaimMode, MemoryReclaimSummary,
};
use parking_lot::{Condvar, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;
const BALLOON_PAGE_BYTES: u64 = 4096;
const BOOT_GRACE_SECS: u64 = 30;
const COOLDOWN_SECS: u64 = 20;
const IN_FLIGHT_TIMEOUT_SECS: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPressureLevel {
    Normal,
    Warn,
    Critical,
}

impl HostPressureLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "warn" | "warning" => Self::Warn,
            _ => Self::Normal,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InFlightOp {
    Idle,
    Inflating {
        target_4k: u32,
        started_at: Instant,
    },
    Deflating {
        target_4k: u32,
        step_mib: u64,
        started_at: Instant,
    },
}

struct ControllerState {
    in_flight: InFlightOp,
    draining: bool,
    boot_time: Instant,
    last_active_ts: Instant,
    cooldown_until: Option<Instant>,
    consecutive_reclaim_ticks: u32,
    host_pressure: HostPressureLevel,
    prev_blk_ops: u64,
    prev_net_frames: u64,
    prev_gpu_frames: u64,
    prev_swapouts: Option<u64>,
    last_agent_connected: bool,
    last_available_bytes: Option<u64>,
    last_guest_pressure_level: u32,
    emergency_deflates: u64,
}

/// Unified per-VM memory reclaim coordinator shared across vCPUs, `VirtioBalloonBackend`,
/// `nai-net` `dial.sock` activity hooks, and `control_rpc`.
pub struct MemoryReclaimCoordinator {
    configured_mode: MemoryReclaimMode,
    guest_ram_bytes: u64,
    min_memory_bytes: u64,
    elastic_boot_floor: bool,
    target_headroom_bytes: u64,
    idle_threshold_secs: u64,
    is_fork_restore: bool,
    balloon: Option<(Arc<VirtioBalloonBackend>, Arc<VirtioPciDevice>)>,
    hvc_observed: AtomicBool,
    hvc_calls: AtomicU64,
    hvc_reclaimed_bytes: AtomicU64,
    state: Mutex<ControllerState>,
    in_flight_cv: Condvar,
}

impl MemoryReclaimCoordinator {
    pub fn new(
        profile: MachineProfile,
        guest_ram_bytes: u64,
        cfg: &MemoryReclaimConfig,
        is_fork_restore: bool,
        restored_hvc_observed: bool,
        balloon: Option<(Arc<VirtioBalloonBackend>, Arc<VirtioPciDevice>)>,
    ) -> Arc<Self> {
        let default_min_bytes = match profile {
            MachineProfile::MacosHeadless => (1536 * MIB).max(guest_ram_bytes * 40 / 100),
            MachineProfile::MacosGui | MachineProfile::Vphone => {
                (2048 * MIB).max(guest_ram_bytes * 50 / 100)
            }
        }
        .min(guest_ram_bytes);
        let min_memory_bytes = cfg
            .min_memory_mib
            .map(|m| (m * MIB).clamp(512 * MIB, guest_ram_bytes))
            .unwrap_or(default_min_bytes);
        let default_headroom_mib = match profile {
            MachineProfile::MacosHeadless => 512,
            MachineProfile::MacosGui | MachineProfile::Vphone => 768,
        };
        let target_headroom_bytes = cfg
            .target_headroom_mib
            .unwrap_or(default_headroom_mib)
            .clamp(128, 4096)
            * MIB;
        let idle_threshold_secs = cfg.idle_threshold_secs.unwrap_or(15).max(3);
        let now = Instant::now();

        let coord = Arc::new(Self {
            configured_mode: cfg.mode,
            guest_ram_bytes,
            min_memory_bytes,
            elastic_boot_floor: cfg.elastic_boot_floor && cfg.min_memory_mib.is_some(),
            target_headroom_bytes,
            idle_threshold_secs,
            is_fork_restore,
            balloon,
            hvc_observed: AtomicBool::new(restored_hvc_observed),
            hvc_calls: AtomicU64::new(0),
            hvc_reclaimed_bytes: AtomicU64::new(0),
            state: Mutex::new(ControllerState {
                in_flight: InFlightOp::Idle,
                draining: false,
                boot_time: now,
                last_active_ts: now,
                cooldown_until: None,
                consecutive_reclaim_ticks: 0,
                host_pressure: HostPressureLevel::Normal,
                prev_blk_ops: 0,
                prev_net_frames: 0,
                prev_gpu_frames: 0,
                prev_swapouts: None,
                last_agent_connected: false,
                last_available_bytes: None,
                last_guest_pressure_level: 1,
                emergency_deflates: 0,
            }),
            in_flight_cv: Condvar::new(),
        });

        // Wire VirtioBalloonBackend callbacks into coordinator
        if let Some((ref backend, _)) = coord.balloon {
            let c_ok = Arc::downgrade(&coord);
            backend.set_on_driver_ok(Arc::new(move || {
                if let Some(c) = c_ok.upgrade() {
                    c.on_balloon_driver_ok();
                }
            }));
            let c_act = Arc::downgrade(&coord);
            backend.set_on_activity(Arc::new(move |is_inflate, cur_4k| {
                if let Some(c) = c_act.upgrade() {
                    c.on_balloon_queue_activity(is_inflate, cur_4k);
                }
            }));
        }

        coord
    }

    pub fn configured_mode(&self) -> MemoryReclaimMode {
        self.configured_mode
    }

    pub fn active_mode(&self) -> MemoryReclaimMode {
        match self.configured_mode {
            MemoryReclaimMode::Auto => {
                if self.hvc_observed.load(Ordering::Acquire) {
                    MemoryReclaimMode::Hvc
                } else if self.balloon.is_some() {
                    MemoryReclaimMode::Balloon
                } else {
                    MemoryReclaimMode::None
                }
            }
            MemoryReclaimMode::Balloon => {
                if self.balloon.is_some() {
                    MemoryReclaimMode::Balloon
                } else {
                    MemoryReclaimMode::None
                }
            }
            MemoryReclaimMode::Hvc => MemoryReclaimMode::Hvc,
            MemoryReclaimMode::None => MemoryReclaimMode::None,
        }
    }

    /// Whether `vcpu.rs` should accept and process `hvc #0x4e42` hypercalls.
    pub fn allow_hvc(&self) -> bool {
        matches!(
            self.configured_mode,
            MemoryReclaimMode::Auto | MemoryReclaimMode::Hvc
        )
    }

    pub fn hvc_observed(&self) -> bool {
        self.hvc_observed.load(Ordering::Acquire)
    }

    /// Record a `NAIOS_HVC_PING` call and promote `Auto` -> `Hvc` (draining any inflated balloon).
    pub fn record_hvc_ping(&self) {
        self.hvc_calls.fetch_add(1, Ordering::Relaxed);
        let was_observed = self.hvc_observed.swap(true, Ordering::AcqRel);
        if !was_observed && self.configured_mode == MemoryReclaimMode::Auto {
            tracing::info!("observed naiOS hvc #0x4e42; promoting Auto memory reclaim to Hvc");
            self.deflate_balloon_to_zero_if_any();
        }
    }

    /// Record a `NAIOS_HVC_FREE_RANGE` / `FREE_BATCH` reclaim and promote `Auto` -> `Hvc`.
    pub fn record_hvc_reclaim(&self, reclaimed_bytes: u64) {
        self.hvc_calls.fetch_add(1, Ordering::Relaxed);
        if reclaimed_bytes > 0 {
            self.hvc_reclaimed_bytes
                .fetch_add(reclaimed_bytes, Ordering::Relaxed);
        }
        let was_observed = self.hvc_observed.swap(true, Ordering::AcqRel);
        if !was_observed && self.configured_mode == MemoryReclaimMode::Auto {
            tracing::info!("observed naiOS hvc #0x4e42 free report; promoting Auto to Hvc");
            self.deflate_balloon_to_zero_if_any();
        }
    }

    fn deflate_balloon_to_zero_if_any(&self) {
        if let Some((ref backend, ref pci)) = self.balloon {
            let st = backend.stats_snapshot();
            if st.driver_ok && (st.inflated_4k_pages > 0 || st.num_pages > 0) {
                backend.set_target_pages(pci, 0);
            }
        }
    }

    fn max_balloon_bytes(&self) -> u64 {
        self.guest_ram_bytes.saturating_sub(self.min_memory_bytes)
    }

    fn on_balloon_driver_ok(&self) {
        if self.is_fork_restore
            || !self.elastic_boot_floor
            || self.active_mode() != MemoryReclaimMode::Balloon
        {
            return;
        }
        let Some((ref backend, ref pci)) = self.balloon else {
            return;
        };
        let target_bytes = self.max_balloon_bytes();
        let target_4k = (target_bytes / BALLOON_PAGE_BYTES).min(u32::MAX as u64) as u32;
        if target_4k == 0 {
            return;
        }
        {
            let mut g = self.state.lock();
            g.in_flight = InFlightOp::Inflating {
                target_4k,
                started_at: Instant::now(),
            };
        }
        tracing::info!(
            floor_mib = self.min_memory_bytes / MIB,
            balloon_mib = target_bytes / MIB,
            "virtio-balloon DRIVER_OK: pre-inflating elastic cold-boot floor"
        );
        backend.set_target_pages(pci, target_4k);
    }

    fn on_balloon_queue_activity(&self, is_inflate: bool, cur_4k: u64) {
        let mut g = self.state.lock();
        let done = match g.in_flight {
            InFlightOp::Idle => true,
            InFlightOp::Inflating { target_4k, .. } => is_inflate && cur_4k >= target_4k as u64,
            InFlightOp::Deflating { target_4k, .. } => !is_inflate && cur_4k <= target_4k as u64,
        };
        if done {
            g.in_flight = InFlightOp::Idle;
            self.in_flight_cv.notify_all();
        }
    }

    /// Record explicit host/control-plane VM activity (`dial.sock` accept, `resume`, GUI input/viewer)
    /// and perform proactive relief deflate if the balloon is inflated under normal host pressure.
    pub fn note_activity(&self) {
        let proactive_target = {
            let mut g = self.state.lock();
            let now = Instant::now();
            g.last_active_ts = now;
            g.consecutive_reclaim_ticks = 0;
            if g.draining
                || g.in_flight != InFlightOp::Idle
                || g.host_pressure != HostPressureLevel::Normal
                || self.active_mode() != MemoryReclaimMode::Balloon
            {
                None
            } else if let Some((ref backend, _)) = self.balloon {
                let st = backend.stats_snapshot();
                if st.driver_ok && st.inflated_4k_pages > 0 {
                    // Proactive relief: release up to 256 MiB ahead of workload allocation
                    let step_4k = (256 * MIB) / BALLOON_PAGE_BYTES;
                    let next_4k = st.inflated_4k_pages.saturating_sub(step_4k) as u32;
                    g.in_flight = InFlightOp::Deflating {
                        target_4k: next_4k,
                        step_mib: 256,
                        started_at: now,
                    };
                    g.cooldown_until = Some(now + Duration::from_secs(COOLDOWN_SECS));
                    Some(next_4k)
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let (Some(target_4k), Some((ref backend, ref pci))) = (proactive_target, &self.balloon) {
            backend.set_target_pages(pci, target_4k);
        }
    }

    pub fn set_host_pressure(&self, level: HostPressureLevel) {
        self.state.lock().host_pressure = level;
    }

    /// Zero-wakeup idle gating: returns `true` only when the background controller actually needs
    /// to poll `nai-agent` `mem_stats` (0 idle wakeups when unballooned & host pressure is normal).
    pub fn needs_agent_poll(&self) -> bool {
        if self.active_mode() != MemoryReclaimMode::Balloon {
            return false;
        }
        let Some((ref backend, _)) = self.balloon else {
            return false;
        };
        let st = backend.stats_snapshot();
        if !st.driver_ok {
            return false;
        }
        let g = self.state.lock();
        if g.draining {
            return false;
        }
        if st.inflated_4k_pages > 0 || g.in_flight != InFlightOp::Idle {
            return true;
        }
        if g.host_pressure != HostPressureLevel::Normal {
            return true;
        }
        if !self.is_fork_restore && g.boot_time.elapsed() < Duration::from_secs(BOOT_GRACE_SECS) {
            return false;
        }
        g.last_active_ts.elapsed() >= Duration::from_secs(self.idle_threshold_secs)
    }

    /// Compute guest available bytes from `AgentMemStats`, properly scaling XNU's
    /// `kern.memorystatus_level` against boot `guest_ram_bytes` (`max_mem`).
    pub fn compute_available_bytes(&self, stats: &AgentMemStats) -> u64 {
        if stats.memorystatus_level > 0 {
            let base = if stats.total_bytes > 0 {
                stats.total_bytes
            } else {
                self.guest_ram_bytes
            };
            (base.saturating_mul(stats.memorystatus_level as u64)) / 100
        } else {
            stats.free_bytes.saturating_add(stats.external_bytes / 2)
        }
    }

    /// Run one closed-loop evaluation tick (called every ~3 s by the background controller task).
    pub fn evaluate_tick(
        &self,
        polled_agent: bool,
        agent_stats: Option<&AgentMemStats>,
        blk_ops: u64,
        net_frames: u64,
        gpu_frames: u64,
    ) {
        if self.active_mode() != MemoryReclaimMode::Balloon {
            return;
        }
        let Some((ref backend, ref pci)) = self.balloon else {
            return;
        };
        let bstat = backend.stats_snapshot();
        if !bstat.driver_ok {
            return;
        }

        let now = Instant::now();
        let mut target_to_push: Option<u32> = None;

        {
            let mut g = self.state.lock();
            if g.draining {
                return;
            }

            // 1. Update hardware activity watermark using real-workload thresholds so our own
            //    `mem_stats` TCP poll (~6-12 virtio-net frames) and background APFS ticks do not
            //    falsely reset `last_active_ts`.
            let blk_delta = blk_ops.saturating_sub(g.prev_blk_ops);
            let net_delta = net_frames.saturating_sub(g.prev_net_frames);
            let gpu_delta = gpu_frames.saturating_sub(g.prev_gpu_frames);
            g.prev_blk_ops = blk_ops;
            g.prev_net_frames = net_frames;
            g.prev_gpu_frames = gpu_frames;
            if blk_delta >= 32 || net_delta >= 64 || gpu_delta >= 3 {
                g.last_active_ts = now;
                g.consecutive_reclaim_ticks = 0;
            }

            // 2. Single-In-Flight timeout recovery (3 s)
            match g.in_flight {
                InFlightOp::Inflating { started_at, .. } => {
                    if now.duration_since(started_at) >= Duration::from_secs(IN_FLIGHT_TIMEOUT_SECS)
                    {
                        let synced = backend.sync_target_to_inflated_silent();
                        tracing::warn!(
                            synced_4k_pages = synced,
                            "virtio-balloon inflate step timed out; silently reset num_pages and cooling down"
                        );
                        g.in_flight = InFlightOp::Idle;
                        g.cooldown_until = Some(now + Duration::from_secs(COOLDOWN_SECS));
                        self.in_flight_cv.notify_all();
                    }
                    return;
                }
                InFlightOp::Deflating {
                    step_mib,
                    started_at,
                    ..
                } => {
                    if now.duration_since(started_at) >= Duration::from_secs(IN_FLIGHT_TIMEOUT_SECS)
                    {
                        let cur_4k = bstat.inflated_4k_pages;
                        if cur_4k == 0 {
                            g.in_flight = InFlightOp::Idle;
                            self.in_flight_cv.notify_all();
                            return;
                        }
                        let next_step = (step_mib / 2).max(16);
                        let sub_4k = (next_step * MIB) / BALLOON_PAGE_BYTES;
                        let retry_target = cur_4k.saturating_sub(sub_4k) as u32;
                        tracing::warn!(
                            prev_step_mib = step_mib,
                            retry_step_mib = next_step,
                            retry_target_4k = retry_target,
                            "virtio-balloon deflate step timed out; halving step and retrying"
                        );
                        g.in_flight = InFlightOp::Deflating {
                            target_4k: retry_target,
                            step_mib: next_step,
                            started_at: now,
                        };
                        target_to_push = Some(retry_target);
                    } else {
                        return;
                    }
                }
                InFlightOp::Idle => {}
            }

            if target_to_push.is_none() {
                // 3. Process guest 64-bit memory telemetry from nai-agent
                let Some(stats) = agent_stats else {
                    if polled_agent {
                        g.last_agent_connected = false;
                    }
                    // Without nai-agent telemetry, never blindly auto-inflate!
                    return;
                };
                g.last_agent_connected = true;
                let avail_bytes = self.compute_available_bytes(stats);
                g.last_available_bytes = Some(avail_bytes);
                g.last_guest_pressure_level = stats.vm_pressure_level;

                let swapout_delta = g
                    .prev_swapouts
                    .map(|p| stats.swapouts.saturating_sub(p))
                    .unwrap_or(0);
                g.prev_swapouts = Some(stats.swapouts);

                let inflated_bytes = bstat.inflated_4k_pages.saturating_mul(BALLOON_PAGE_BYTES);
                let effective_ram = self.guest_ram_bytes.saturating_sub(inflated_bytes);

                let emergency_threshold = (effective_ram / 10).clamp(256 * MIB, 640 * MIB);
                let burst_threshold =
                    (effective_ram * 18 / 100).clamp(self.target_headroom_bytes, 1024 * MIB);
                let reclaim_step = if self.guest_ram_bytes >= 8 * 1024 * MIB {
                    256 * MIB
                } else {
                    128 * MIB
                };
                let hysteresis = (self.guest_ram_bytes / 32).clamp(128 * MIB, 256 * MIB);
                let reclaim_threshold = burst_threshold
                    .saturating_add(reclaim_step)
                    .saturating_add(hysteresis);

                // 4. Emergency / burst deflate (always allowed, even during BootGrace / Fork)
                if inflated_bytes > 0
                    && (stats.vm_pressure_level >= 4
                        || avail_bytes < emergency_threshold
                        || swapout_delta > 0)
                {
                    let step_mib = 256u64;
                    let sub_4k = (step_mib * MIB) / BALLOON_PAGE_BYTES;
                    let next_4k = bstat.inflated_4k_pages.saturating_sub(sub_4k) as u32;
                    g.emergency_deflates = g.emergency_deflates.saturating_add(1);
                    g.consecutive_reclaim_ticks = 0;
                    g.cooldown_until = Some(now + Duration::from_secs(COOLDOWN_SECS));
                    g.in_flight = InFlightOp::Deflating {
                        target_4k: next_4k,
                        step_mib,
                        started_at: now,
                    };
                    target_to_push = Some(next_4k);
                } else if inflated_bytes > 0
                    && (stats.vm_pressure_level >= 2 || avail_bytes < burst_threshold)
                {
                    let step_mib = 128u64;
                    let sub_4k = (step_mib * MIB) / BALLOON_PAGE_BYTES;
                    let next_4k = bstat.inflated_4k_pages.saturating_sub(sub_4k) as u32;
                    g.consecutive_reclaim_ticks = 0;
                    g.cooldown_until = Some(now + Duration::from_secs(COOLDOWN_SECS));
                    g.in_flight = InFlightOp::Deflating {
                        target_4k: next_4k,
                        step_mib,
                        started_at: now,
                    };
                    target_to_push = Some(next_4k);
                } else {
                    // 5. Gentle idle / host-pressure inflate
                    let in_boot_grace = !self.is_fork_restore
                        && now.duration_since(g.boot_time) < Duration::from_secs(BOOT_GRACE_SECS);
                    let in_cooldown = g.cooldown_until.is_some_and(|until| now < until);
                    let idle_ok = now.duration_since(g.last_active_ts)
                        >= Duration::from_secs(self.idle_threshold_secs)
                        || g.host_pressure != HostPressureLevel::Normal;
                    let max_balloon = self.max_balloon_bytes();

                    if !in_boot_grace
                        && !in_cooldown
                        && idle_ok
                        && inflated_bytes < max_balloon
                        && avail_bytes >= reclaim_threshold
                    {
                        g.consecutive_reclaim_ticks = g.consecutive_reclaim_ticks.saturating_add(1);
                        let required_ticks = if g.host_pressure != HostPressureLevel::Normal {
                            1
                        } else {
                            2
                        };
                        if g.consecutive_reclaim_ticks >= required_ticks {
                            g.consecutive_reclaim_ticks = 0;
                            let next_bytes =
                                (inflated_bytes.saturating_add(reclaim_step)).min(max_balloon);
                            let next_4k =
                                (next_bytes / BALLOON_PAGE_BYTES).min(u32::MAX as u64) as u32;
                            if next_4k > bstat.inflated_4k_pages as u32 {
                                g.in_flight = InFlightOp::Inflating {
                                    target_4k: next_4k,
                                    started_at: now,
                                };
                                target_to_push = Some(next_4k);
                            }
                        }
                    } else {
                        g.consecutive_reclaim_ticks = 0;
                    }
                }
            }
        }

        if let Some(target_4k) = target_to_push {
            backend.set_target_pages(pci, target_4k);
        }
    }

    /// Explicitly set the balloon target size in MiB (clamped to `guest_ram - min_memory`).
    pub fn set_balloon_target_mib(&self, target_mib: u64) -> Result<u64> {
        let Some((ref backend, ref pci)) = self.balloon else {
            bail!("virtio-balloon is not attached on this VM");
        };
        let bstat = backend.stats_snapshot();
        if !bstat.driver_ok {
            bail!("guest virtio-balloon driver is not ready (DRIVER_OK not set)");
        }
        let clamped_bytes = (target_mib * MIB).min(self.max_balloon_bytes());
        let target_4k = (clamped_bytes / BALLOON_PAGE_BYTES).min(u32::MAX as u64) as u32;
        {
            let mut g = self.state.lock();
            let now = Instant::now();
            g.in_flight = if target_4k as u64 > bstat.inflated_4k_pages {
                InFlightOp::Inflating {
                    target_4k,
                    started_at: now,
                }
            } else if (target_4k as u64) < bstat.inflated_4k_pages {
                InFlightOp::Deflating {
                    target_4k,
                    step_mib: 256,
                    started_at: now,
                }
            } else {
                InFlightOp::Idle
            };
        }
        backend.set_target_pages(pci, target_4k);
        Ok(clamped_bytes / MIB)
    }

    /// Compute the target balloon bytes for `--reclaim-before-save` using the corrected
    /// additive formula `min(max_balloon, current_balloon + avail.saturating_sub(headroom))`.
    pub fn compute_pre_save_target_bytes(
        &self,
        current_balloon_bytes: u64,
        available_bytes: u64,
    ) -> u64 {
        let reclaimable = available_bytes.saturating_sub(self.target_headroom_bytes);
        current_balloon_bytes
            .saturating_add(reclaimable)
            .min(self.max_balloon_bytes())
    }

    /// Compute adaptive pre-snapshot balloon reclaim timeout from actual bytes to inflate:
    /// measured throughput is ~520 MiB/s; budget 4 ms/MiB (~256 MiB/s, 2x safety margin) + 2s base,
    /// clamped to `[3s, 60s]` so small VMs return swiftly while 16+ GiB VMs are never truncated at 3s.
    pub fn compute_pre_save_reclaim_timeout(to_inflate_bytes: u64) -> Duration {
        let to_inflate_mib = to_inflate_bytes / MIB;
        let ms = 2_000u64
            .saturating_add(to_inflate_mib.saturating_mul(4))
            .clamp(3_000, 60_000);
        Duration::from_millis(ms)
    }

    /// Execute optional pre-snapshot balloon reclaim + Drain Barrier before `pause_all()`.
    ///
    /// When `timeout` is `None`, dynamically scales the deadline from `target_bytes - cur_bytes`
    /// via [`Self::compute_pre_save_reclaim_timeout`].
    /// Caller MUST call [`Self::finish_snapshot`] after `save_snapshot` / `resume_all()`.
    pub fn prepare_for_snapshot(
        &self,
        reclaim_before_save: bool,
        was_paused: bool,
        agent_stats: Option<&AgentMemStats>,
        timeout: Option<Duration>,
    ) {
        if was_paused || self.active_mode() != MemoryReclaimMode::Balloon {
            return;
        }
        let Some((ref backend, ref pci)) = self.balloon else {
            return;
        };
        if !backend.stats_snapshot().driver_ok {
            return;
        }

        // First drain any existing in-flight step
        {
            let mut g = self.state.lock();
            g.draining = true;
            let deadline = Instant::now() + Duration::from_millis(500);
            while g.in_flight != InFlightOp::Idle {
                let now = Instant::now();
                if now >= deadline {
                    backend.sync_target_to_inflated_silent();
                    g.in_flight = InFlightOp::Idle;
                    break;
                }
                self.in_flight_cv.wait_until(&mut g, deadline);
            }
        }

        if !reclaim_before_save {
            return;
        }

        let Some(stats) = agent_stats else {
            return;
        };
        let avail_bytes = self.compute_available_bytes(stats);
        let start_bstat = backend.stats_snapshot();
        let cur_bytes = start_bstat
            .inflated_4k_pages
            .saturating_mul(BALLOON_PAGE_BYTES);
        let target_bytes = self.compute_pre_save_target_bytes(cur_bytes, avail_bytes);
        if target_bytes <= cur_bytes {
            return;
        }

        let effective_timeout = timeout.unwrap_or_else(|| {
            Self::compute_pre_save_reclaim_timeout(target_bytes.saturating_sub(cur_bytes))
        });
        let deadline = Instant::now() + effective_timeout;
        let mut cur = cur_bytes;
        while cur < target_bytes && Instant::now() < deadline {
            let step_end = (cur + 256 * MIB).min(target_bytes);
            let step_4k = (step_end / BALLOON_PAGE_BYTES).min(u32::MAX as u64) as u32;
            {
                let mut g = self.state.lock();
                g.in_flight = InFlightOp::Inflating {
                    target_4k: step_4k,
                    started_at: Instant::now(),
                };
            }
            backend.set_target_pages(pci, step_4k);

            let mut g = self.state.lock();
            while g.in_flight != InFlightOp::Idle {
                let now = Instant::now();
                if now >= deadline {
                    backend.sync_target_to_inflated_silent();
                    g.in_flight = InFlightOp::Idle;
                    break;
                }
                self.in_flight_cv.wait_until(&mut g, deadline);
            }
            cur = backend
                .stats_snapshot()
                .inflated_4k_pages
                .saturating_mul(BALLOON_PAGE_BYTES);
            if cur < step_end {
                break;
            }
        }
    }

    /// Release the snapshot Drain Barrier so normal closed-loop ticks resume.
    pub fn finish_snapshot(&self) {
        self.state.lock().draining = false;
    }

    /// Return a live telemetry summary for `control_sock` `"status"`, `nai inspect`, and Prometheus.
    pub fn summary(&self) -> MemoryReclaimSummary {
        let active = self.active_mode();
        let (balloon_attached, bstat) = match &self.balloon {
            Some((b, _)) => (true, b.stats_snapshot()),
            None => (false, Default::default()),
        };
        let g = self.state.lock();
        let reclaimed_private_bytes = self
            .hvc_reclaimed_bytes
            .load(Ordering::Relaxed)
            .saturating_add(bstat.reclaimed_private_bytes);
        let guest_pressure_level = match g.last_guest_pressure_level {
            4.. => "critical",
            2..=3 => "warn",
            _ => "normal",
        }
        .to_string();

        MemoryReclaimSummary {
            configured_mode: self.configured_mode,
            active_mode: active,
            balloon_attached,
            balloon_driver_ok: bstat.driver_ok,
            agent_telemetry_connected: g.last_agent_connected,
            guest_ram_mib: self.guest_ram_bytes / MIB,
            min_memory_mib: self.min_memory_bytes / MIB,
            balloon_target_mib: ((bstat.num_pages as u64) * BALLOON_PAGE_BYTES) / MIB,
            balloon_inflated_mib: (bstat.inflated_4k_pages * BALLOON_PAGE_BYTES) / MIB,
            guest_available_mib: g.last_available_bytes.map(|b| b / MIB),
            guest_pressure_level,
            reclaimed_private_bytes,
            hvc_calls: self.hvc_calls.load(Ordering::Relaxed),
            balloon_inflates: bstat.inflate_calls,
            balloon_deflates: bstat.deflate_calls,
            balloon_emergency_deflates: g.emergency_deflates,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_devices::{GuestMemory, MemoryDiscardSink, NullIrqSink, VirtioBackend};

    struct DummyMem;
    impl GuestMemory for DummyMem {
        fn read_bytes(&self, _gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            dst.fill(0);
            Ok(())
        }
        fn write_bytes(&self, _gpa: u64, _src: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct DummyDiscard;
    impl MemoryDiscardSink for DummyDiscard {
        fn discard_guest_batch(&self, ranges: &mut Vec<(u64, u64)>) -> u64 {
            ranges.iter().map(|&(_, l)| l).sum()
        }
    }

    fn make_balloon(ram_bytes: u64) -> (Arc<VirtioBalloonBackend>, Arc<VirtioPciDevice>) {
        let backend = Arc::new(VirtioBalloonBackend::new(
            0x1_0000_0000,
            ram_bytes,
            Arc::new(DummyDiscard),
        ));
        let dev = Arc::new(VirtioPciDevice::new(
            4,
            0x5000_0000,
            backend.clone(),
            Arc::new(DummyMem),
            Arc::new(NullIrqSink),
            68,
        ));
        (backend, dev)
    }

    #[test]
    fn auto_mode_promotes_to_hvc_and_balloon_none_suppress_hvc() {
        let ram = 4096 * MIB;
        let b = make_balloon(ram);
        let coord = MemoryReclaimCoordinator::new(
            MachineProfile::MacosHeadless,
            ram,
            &MemoryReclaimConfig::default(),
            false,
            false,
            Some(b),
        );
        assert_eq!(coord.active_mode(), MemoryReclaimMode::Balloon);
        assert!(coord.allow_hvc());
        coord.record_hvc_ping();
        assert!(coord.hvc_observed());
        assert_eq!(coord.active_mode(), MemoryReclaimMode::Hvc);

        let coord_balloon = MemoryReclaimCoordinator::new(
            MachineProfile::MacosHeadless,
            ram,
            &MemoryReclaimConfig {
                mode: MemoryReclaimMode::Balloon,
                ..Default::default()
            },
            false,
            false,
            Some(make_balloon(ram)),
        );
        assert!(!coord_balloon.allow_hvc());

        let coord_none = MemoryReclaimCoordinator::new(
            MachineProfile::MacosHeadless,
            ram,
            &MemoryReclaimConfig {
                mode: MemoryReclaimMode::None,
                ..Default::default()
            },
            false,
            false,
            None,
        );
        assert!(!coord_none.allow_hvc());
        assert_eq!(coord_none.active_mode(), MemoryReclaimMode::None);
    }

    #[test]
    fn pre_save_target_formula_adds_to_current_balloon_and_clamps() {
        let ram = 4096 * MIB;
        let coord = MemoryReclaimCoordinator::new(
            MachineProfile::MacosHeadless,
            ram,
            &MemoryReclaimConfig {
                mode: MemoryReclaimMode::Balloon,
                min_memory_mib: Some(1536),
                target_headroom_mib: Some(512),
                ..Default::default()
            },
            false,
            false,
            Some(make_balloon(ram)),
        );
        // Current balloon = 1500 MiB, remaining available = 800 MiB, headroom = 512 MiB
        // -> reclaimable = 288 MiB -> target = 1788 MiB (NEVER deflates to 288 MiB!)
        let target = coord.compute_pre_save_target_bytes(1500 * MIB, 800 * MIB);
        assert_eq!(target, 1788 * MIB);

        // Clamped to guest_ram - min_memory = 2560 MiB
        let clamped = coord.compute_pre_save_target_bytes(2000 * MIB, 2000 * MIB);
        assert_eq!(clamped, 2560 * MIB);
    }

    #[test]
    fn memorystatus_level_scales_against_boot_ram_not_effective_ram() {
        let ram = 8192 * MIB;
        let coord = MemoryReclaimCoordinator::new(
            MachineProfile::MacosHeadless,
            ram,
            &MemoryReclaimConfig::default(),
            false,
            false,
            Some(make_balloon(ram)),
        );
        let stats = AgentMemStats {
            total_bytes: ram,
            memorystatus_level: 25,
            ..Default::default()
        };
        assert_eq!(coord.compute_available_bytes(&stats), 2048 * MIB);
    }

    #[test]
    fn zero_wakeup_idle_gating_stays_off_when_unballooned_and_active() {
        let ram = 4096 * MIB;
        let (backend, dev) = make_balloon(ram);
        let coord = MemoryReclaimCoordinator::new(
            MachineProfile::MacosHeadless,
            ram,
            &MemoryReclaimConfig::default(),
            true,
            false,
            Some((backend, dev)),
        );
        // Before DRIVER_OK -> no polling
        assert!(!coord.needs_agent_poll());
        // Simulate DRIVER_OK -> still active (idle < 15s), unballooned, host normal -> no polling
        coord.balloon.as_ref().unwrap().0.on_restore_active();
        assert!(!coord.needs_agent_poll());
        // Host pressure warn -> immediately wakes agent polling
        coord.set_host_pressure(HostPressureLevel::Warn);
        assert!(coord.needs_agent_poll());
    }

    #[test]
    fn dynamic_pre_save_reclaim_timeout_scales_with_inflate_bytes() {
        // Tiny inflate (< 250 MiB) -> 3s minimum floor.
        assert_eq!(
            MemoryReclaimCoordinator::compute_pre_save_reclaim_timeout(128 * MIB),
            Duration::from_millis(3_000)
        );
        // 4 GiB VM reclaiming ~2 GiB -> 2s + 2048*4ms = 10.192s.
        assert_eq!(
            MemoryReclaimCoordinator::compute_pre_save_reclaim_timeout(2048 * MIB),
            Duration::from_millis(10_192)
        );
        // 16 GiB VM reclaiming ~12 GiB -> 2s + 12288*4ms = 51.152s (not truncated at 3s/6s!).
        assert_eq!(
            MemoryReclaimCoordinator::compute_pre_save_reclaim_timeout(12_288 * MIB),
            Duration::from_millis(51_152)
        );
        // Huge 32 GiB VM reclaiming 24 GiB -> capped at 60s.
        assert_eq!(
            MemoryReclaimCoordinator::compute_pre_save_reclaim_timeout(24_576 * MIB),
            Duration::from_millis(60_000)
        );
    }
}
