//! Bounded in-memory per-VM metrics ring buffer (5 minutes @ 1 Hz), live SSE channel,
//! HTTP request latency histogram, and Prometheus `/metrics` text exposition renderer.

use crate::cluster::{disk_free_gb, host_memory_pressure, host_total_memory_mb, host_total_vcpus};
use crate::state::ManagerState;
use nai_protocol::{
    MemoryReclaimSummary, VmMemoryMetrics, VmMetricsSample, VmState, VmStorageMetrics,
};
use nai_storage::{SharedPoolStats, StorageDaemonClient};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::sync::broadcast;

const SAMPLES_PER_VM: usize = 300;

/// Prometheus exposition media type (`text/plain; version=0.0.4`).
pub(crate) const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Histogram latency buckets (seconds), aligned with `nai-gateway`, `nai-scheduler`, and AgentENV.
const DURATION_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

struct VmMetricBucket {
    ring: VecDeque<VmMetricsSample>,
    tx: broadcast::Sender<VmMetricsSample>,
}

struct HistogramSeries {
    counts: [u64; 14], // matches DURATION_BUCKETS.len()
    total: u64,
    sum_secs: f64,
}

impl Default for HistogramSeries {
    fn default() -> Self {
        Self {
            counts: [0; 14],
            total: 0,
            sum_secs: 0.0,
        }
    }
}

pub(crate) struct MetricsStore {
    buckets: Mutex<HashMap<String, VmMetricBucket>>,
    reclaim_cache: Mutex<HashMap<String, MemoryReclaimSummary>>,
    sys: Mutex<System>,
    http_hist: Mutex<BTreeMap<(String, String, u16), HistogramSeries>>,
}

impl MetricsStore {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            reclaim_cache: Mutex::new(HashMap::new()),
            sys: Mutex::new(System::new()),
            http_hist: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn record_reclaim(&self, vm_id: &str, summary: MemoryReclaimSummary) {
        self.reclaim_cache.lock().insert(vm_id.to_string(), summary);
    }

    pub(crate) fn latest_reclaim(&self, vm_id: &str) -> Option<MemoryReclaimSummary> {
        self.reclaim_cache.lock().get(vm_id).cloned()
    }

    pub(crate) fn observe_http(&self, method: &str, path: &str, status: u16, elapsed_secs: f64) {
        if path == "/metrics" {
            return;
        }
        let secs = if elapsed_secs.is_finite() && elapsed_secs >= 0.0 {
            elapsed_secs
        } else {
            0.0
        };
        let route = normalize_manager_route(path);
        let key = (method.to_string(), route.to_string(), status);
        let mut hist = self.http_hist.lock();
        let entry = hist.entry(key).or_default();
        if let Some(idx) = DURATION_BUCKETS.iter().position(|&b| secs <= b) {
            entry.counts[idx] = entry.counts[idx].saturating_add(1);
        }
        entry.total = entry.total.saturating_add(1);
        entry.sum_secs += secs;
    }

    pub(crate) fn latest(&self, vm_id: &str) -> Option<VmMetricsSample> {
        self.buckets
            .lock()
            .get(vm_id)
            .and_then(|b| b.ring.back().cloned())
    }

    pub(crate) fn record(&self, vm_id: &str, sample: VmMetricsSample) {
        let mut map = self.buckets.lock();
        let bucket = map.entry(vm_id.to_string()).or_insert_with(|| {
            let (tx, _) = broadcast::channel(32);
            VmMetricBucket {
                ring: VecDeque::with_capacity(SAMPLES_PER_VM),
                tx,
            }
        });
        if bucket.ring.len() >= SAMPLES_PER_VM {
            bucket.ring.pop_front();
        }
        bucket.ring.push_back(sample.clone());
        let _ = bucket.tx.send(sample);
    }

    pub(crate) fn history(
        &self,
        vm_id: &str,
        start_ms: Option<u64>,
        end_ms: Option<u64>,
    ) -> Vec<VmMetricsSample> {
        let map = self.buckets.lock();
        let Some(bucket) = map.get(vm_id) else {
            return Vec::new();
        };
        bucket
            .ring
            .iter()
            .filter(|s| {
                start_ms.is_none_or(|st| s.timestamp_ms >= st)
                    && end_ms.is_none_or(|en| s.timestamp_ms <= en)
            })
            .cloned()
            .collect()
    }

    pub(crate) fn subscribe(
        &self,
        vm_id: &str,
    ) -> (
        Option<VmMetricsSample>,
        broadcast::Receiver<VmMetricsSample>,
    ) {
        let mut map = self.buckets.lock();
        let bucket = map.entry(vm_id.to_string()).or_insert_with(|| {
            let (tx, _) = broadcast::channel(32);
            VmMetricBucket {
                ring: VecDeque::with_capacity(SAMPLES_PER_VM),
                tx,
            }
        });
        (bucket.ring.back().cloned(), bucket.tx.subscribe())
    }

    pub(crate) fn remove(&self, vm_id: &str) {
        self.buckets.lock().remove(vm_id);
        self.reclaim_cache.lock().remove(vm_id);
    }

    /// Physical footprint of the entire VMM process, including non-guest memory.
    #[cfg(target_os = "macos")]
    fn sample_phys_footprint_bytes(pid: u32) -> Option<u64> {
        let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            libc::proc_pid_rusage(
                pid as libc::c_int,
                libc::RUSAGE_INFO_V4,
                (&mut info as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
            )
        };
        if ret == 0 {
            Some(info.ri_phys_footprint)
        } else {
            None
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn sample_phys_footprint_bytes(_pid: u32) -> Option<u64> {
        None
    }

    /// Sample host RSS, macOS `phys_footprint` (bytes), and CPU% for a live child PID.
    pub(crate) fn sample_process(
        &self,
        pid: Option<u32>,
        allocated_bytes: u64,
        upper_disk_bytes: u64,
        timestamp_ms: u64,
    ) -> VmMetricsSample {
        let (host_rss_bytes, cpu_percent) = pid
            .and_then(|raw_pid| {
                let target = Pid::from_u32(raw_pid);
                let mut sys = self.sys.lock();
                sys.refresh_processes_specifics(
                    ProcessesToUpdate::Some(&[target]),
                    true,
                    ProcessRefreshKind::nothing().with_memory().with_cpu(),
                );
                let proc_info = sys.process(target)?;
                Some((proc_info.memory(), proc_info.cpu_usage()))
            })
            .unwrap_or((0, 0.0));

        let phys_footprint_bytes = pid.and_then(Self::sample_phys_footprint_bytes);
        VmMetricsSample {
            timestamp_ms,
            cpu_percent,
            memory: VmMemoryMetrics {
                allocated_bytes,
                host_rss_bytes,
                phys_footprint_bytes,
                // Process totals cannot identify shared or dirty guest pages.
                cow_shared_bytes: None,
                cow_dirty_bytes: None,
            },
            storage: VmStorageMetrics {
                upper_disk_bytes,
                lazy_cache_hit_bytes: 0,
                lazy_cache_miss_bytes: 0,
                lazy_cache_hits: 0,
                lazy_cache_misses: 0,
            },
        }
    }

    /// Render Prometheus text exposition (`0.0.4`) for this Mac node, live VMs, `nai-storaged`,
    /// and HTTP request latency histograms.
    pub(crate) fn render_prometheus(
        &self,
        state: &ManagerState,
        storaged: Option<&SharedPoolStats>,
    ) -> String {
        let mut out = String::with_capacity(4096);

        // 1. Node hardware & VM state counts.
        let total_vcpus = host_total_vcpus();
        let total_mem_bytes = (host_total_memory_mb() as u64).saturating_mul(1024 * 1024);
        let disk_free_bytes =
            (disk_free_gb(&state.data_dir) as u64).saturating_mul(1024 * 1024 * 1024);
        let pressure_str = host_memory_pressure();
        let pressure_level = match pressure_str {
            "critical" => 2,
            "warn" => 1,
            _ => 0,
        };

        let mut running = 0usize;
        let mut paused = 0usize;
        let mut created = 0usize;
        let mut stopped = 0usize;
        let mut failed = 0usize;
        let mut used_vcpus = 0u64;
        let mut alloc_mem_bytes = 0u64;
        let mut live_vms: Vec<(String, String, u32, u64)> = Vec::new();

        {
            let vms = state.vms.lock();
            for vm in vms.values() {
                match vm.record.state {
                    VmState::Running => {
                        running += 1;
                        used_vcpus = used_vcpus.saturating_add(vm.record.cpus as u64);
                        let mem_b = vm.record.memory_mib.saturating_mul(1024 * 1024);
                        alloc_mem_bytes = alloc_mem_bytes.saturating_add(mem_b);
                        live_vms.push((
                            vm.record.vm_id.clone(),
                            vm.record.devices.as_str().to_string(),
                            vm.record.cpus,
                            mem_b,
                        ));
                    }
                    VmState::Paused => {
                        paused += 1;
                        let mem_b = vm.record.memory_mib.saturating_mul(1024 * 1024);
                        alloc_mem_bytes = alloc_mem_bytes.saturating_add(mem_b);
                    }
                    VmState::Starting => {}
                    VmState::Created => created += 1,
                    VmState::Stopped => stopped += 1,
                    VmState::Failed => failed += 1,
                }
            }
        }
        live_vms.sort_by(|a, b| a.0.cmp(&b.0));

        let starting = state.vm_starting_count.load(Ordering::Relaxed);
        let free_mem_bytes = total_mem_bytes.saturating_sub(alloc_mem_bytes);
        let images_total = state.images.lock().len();
        let volumes_total = state.volumes.lock().len();
        let snapshots_total = state
            .snapshots
            .list_published()
            .map(|v| v.len())
            .unwrap_or(0);

        let _ = write!(
            out,
            "# HELP nai_node_vcpus_total Total physical vCPUs on this Mac node\n\
             # TYPE nai_node_vcpus_total gauge\n\
             nai_node_vcpus_total {total_vcpus}\n\
             # HELP nai_node_vcpus_used Allocated vCPUs across running VMs on this node\n\
             # TYPE nai_node_vcpus_used gauge\n\
             nai_node_vcpus_used {used_vcpus}\n\
             # HELP nai_node_memory_bytes_total Total host memory in bytes\n\
             # TYPE nai_node_memory_bytes_total gauge\n\
             nai_node_memory_bytes_total {total_mem_bytes}\n\
             # HELP nai_node_memory_bytes_allocated Allocated guest memory across active/paused VMs\n\
             # TYPE nai_node_memory_bytes_allocated gauge\n\
             nai_node_memory_bytes_allocated {alloc_mem_bytes}\n\
             # HELP nai_node_memory_bytes_free Estimated free host memory in bytes\n\
             # TYPE nai_node_memory_bytes_free gauge\n\
             nai_node_memory_bytes_free {free_mem_bytes}\n\
             # HELP nai_node_disk_free_bytes Available disk bytes on naiv data directory\n\
             # TYPE nai_node_disk_free_bytes gauge\n\
             nai_node_disk_free_bytes {disk_free_bytes}\n\
             # HELP nai_node_memory_pressure_level macOS UMA memory pressure level (0=normal, 1=warn, 2=critical)\n\
             # TYPE nai_node_memory_pressure_level gauge\n\
             nai_node_memory_pressure_level {pressure_level}\n\
             # HELP nai_node_vms Number of VMs on this node by state\n\
             # TYPE nai_node_vms gauge\n\
             nai_node_vms{{state=\"running\"}} {running}\n\
             nai_node_vms{{state=\"paused\"}} {paused}\n\
             nai_node_vms{{state=\"created\"}} {created}\n\
             nai_node_vms{{state=\"stopped\"}} {stopped}\n\
             nai_node_vms{{state=\"failed\"}} {failed}\n\
             # HELP nai_node_vms_starting Number of VMs currently booting on this node\n\
             # TYPE nai_node_vms_starting gauge\n\
             nai_node_vms_starting {starting}\n\
             # HELP nai_node_images_total Local registered images on this node\n\
             # TYPE nai_node_images_total gauge\n\
             nai_node_images_total {images_total}\n\
             # HELP nai_node_snapshots_total Local snapshots stored on this node\n\
             # TYPE nai_node_snapshots_total gauge\n\
             nai_node_snapshots_total {snapshots_total}\n\
             # HELP nai_node_volumes_total Local volumes managed by this node\n\
             # TYPE nai_node_volumes_total gauge\n\
             nai_node_volumes_total {volumes_total}\n"
        );

        // 2. Ephemeral per-running-VM gauges (computed on scrape so stopped VMs leave no stale series).
        if !live_vms.is_empty() {
            let _ = writeln!(
                out,
                "# HELP nai_vm_vcpus Allocated vCPUs per running VM\n# TYPE nai_vm_vcpus gauge"
            );
            for (id, profile, cpus, _) in &live_vms {
                let _ = writeln!(
                    out,
                    "nai_vm_vcpus{{vm_id=\"{}\",profile=\"{}\"}} {}",
                    escape_prom_label(id),
                    escape_prom_label(profile),
                    cpus
                );
            }
            let _ = writeln!(
                out,
                "# HELP nai_vm_memory_allocated_bytes Configured RAM bytes per running VM\n# TYPE nai_vm_memory_allocated_bytes gauge"
            );
            for (id, profile, _, mem_b) in &live_vms {
                let _ = writeln!(
                    out,
                    "nai_vm_memory_allocated_bytes{{vm_id=\"{}\",profile=\"{}\"}} {}",
                    escape_prom_label(id),
                    escape_prom_label(profile),
                    mem_b
                );
            }

            let mut sampled: Vec<(&str, &str, VmMetricsSample)> = Vec::new();
            for (id, profile, _, _) in &live_vms {
                if let Some(s) = self.latest(id) {
                    sampled.push((id.as_str(), profile.as_str(), s));
                }
            }
            if !sampled.is_empty() {
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_memory_rss_bytes Latest sampled host RSS bytes per running VM\n# TYPE nai_vm_memory_rss_bytes gauge"
                );
                for (id, profile, s) in &sampled {
                    let _ = writeln!(
                        out,
                        "nai_vm_memory_rss_bytes{{vm_id=\"{}\",profile=\"{}\"}} {}",
                        escape_prom_label(id),
                        escape_prom_label(profile),
                        s.memory.host_rss_bytes
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_memory_phys_footprint_bytes Latest sampled macOS VMM physical footprint bytes per running VM\n# TYPE nai_vm_memory_phys_footprint_bytes gauge"
                );
                for (id, profile, s) in &sampled {
                    let Some(bytes) = s.memory.phys_footprint_bytes else {
                        continue;
                    };
                    let _ = writeln!(
                        out,
                        "nai_vm_memory_phys_footprint_bytes{{vm_id=\"{}\",profile=\"{}\"}} {}",
                        escape_prom_label(id),
                        escape_prom_label(profile),
                        bytes
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_cpu_percent Latest sampled host CPU percent per running VM\n# TYPE nai_vm_cpu_percent gauge"
                );
                for (id, profile, s) in &sampled {
                    let _ = writeln!(
                        out,
                        "nai_vm_cpu_percent{{vm_id=\"{}\",profile=\"{}\"}} {}",
                        escape_prom_label(id),
                        escape_prom_label(profile),
                        s.cpu_percent
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_storage_upper_bytes Latest sampled writable upper disk bytes per running VM\n# TYPE nai_vm_storage_upper_bytes gauge"
                );
                for (id, profile, s) in &sampled {
                    let _ = writeln!(
                        out,
                        "nai_vm_storage_upper_bytes{{vm_id=\"{}\",profile=\"{}\"}} {}",
                        escape_prom_label(id),
                        escape_prom_label(profile),
                        s.storage.upper_disk_bytes
                    );
                }
            }

            let mut reclaim_rows: Vec<(&str, MemoryReclaimSummary)> = Vec::new();
            for (id, _, _, _) in &live_vms {
                if let Some(r) = self.latest_reclaim(id) {
                    reclaim_rows.push((id.as_str(), r));
                }
            }
            if !reclaim_rows.is_empty() {
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_memory_reclaim_info Active memory reclaim mode per running VM\n# TYPE nai_vm_memory_reclaim_info gauge"
                );
                for (id, r) in &reclaim_rows {
                    let _ = writeln!(
                        out,
                        "nai_vm_memory_reclaim_info{{vm_id=\"{}\",configured_mode=\"{}\",active_mode=\"{}\"}} 1",
                        escape_prom_label(id),
                        r.configured_mode.as_str(),
                        r.active_mode.as_str()
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_balloon_target_bytes Current target VirtIO balloon size in bytes\n# TYPE nai_vm_balloon_target_bytes gauge"
                );
                for (id, r) in &reclaim_rows {
                    let _ = writeln!(
                        out,
                        "nai_vm_balloon_target_bytes{{vm_id=\"{}\"}} {}",
                        escape_prom_label(id),
                        r.balloon_target_mib.saturating_mul(1024 * 1024)
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_balloon_inflated_bytes Current inflated VirtIO balloon size in bytes\n# TYPE nai_vm_balloon_inflated_bytes gauge"
                );
                for (id, r) in &reclaim_rows {
                    let _ = writeln!(
                        out,
                        "nai_vm_balloon_inflated_bytes{{vm_id=\"{}\"}} {}",
                        escape_prom_label(id),
                        r.balloon_inflated_mib.saturating_mul(1024 * 1024)
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_memory_reclaimed_private_bytes_total Cumulative host private bytes reclaimed per VM\n# TYPE nai_vm_memory_reclaimed_private_bytes_total counter"
                );
                for (id, r) in &reclaim_rows {
                    let _ = writeln!(
                        out,
                        "nai_vm_memory_reclaimed_private_bytes_total{{vm_id=\"{}\",source=\"{}\"}} {}",
                        escape_prom_label(id),
                        r.active_mode.as_str(),
                        r.reclaimed_private_bytes
                    );
                }
                let _ = writeln!(
                    out,
                    "# HELP nai_vm_balloon_emergency_deflates_total Cumulative emergency balloon deflates per VM\n# TYPE nai_vm_balloon_emergency_deflates_total counter"
                );
                for (id, r) in &reclaim_rows {
                    let _ = writeln!(
                        out,
                        "nai_vm_balloon_emergency_deflates_total{{vm_id=\"{}\"}} {}",
                        escape_prom_label(id),
                        r.balloon_emergency_deflates
                    );
                }
            }
        }

        // 3. `nai-storaged` shared cache & OverlayBD pool metrics.
        match storaged {
            Some(st) => {
                let total_ops = st.cache_hits.saturating_add(st.cache_misses);
                let hit_ratio = if total_ops > 0 {
                    (st.cache_hits as f64) / (total_ops as f64)
                } else {
                    0.0
                };
                let _ = write!(
                    out,
                    "# HELP nai_storaged_up Whether nai-storaged is reachable on this node (1=up, 0=down)\n\
                     # TYPE nai_storaged_up gauge\n\
                     nai_storaged_up 1\n\
                     # HELP nai_storaged_cache_bytes_used Shared remote layer cache bytes used\n\
                     # TYPE nai_storaged_cache_bytes_used gauge\n\
                     nai_storaged_cache_bytes_used {}\n\
                     # HELP nai_storaged_cache_capacity_bytes Configured shared cache capacity in bytes\n\
                     # TYPE nai_storaged_cache_capacity_bytes gauge\n\
                     nai_storaged_cache_capacity_bytes {}\n\
                     # HELP nai_storaged_cache_entries Number of cached remote layers in nai-storaged\n\
                     # TYPE nai_storaged_cache_entries gauge\n\
                     nai_storaged_cache_entries {}\n\
                     # HELP nai_storaged_mmap_bytes Bytes mapped via mmap in shared pool\n\
                     # TYPE nai_storaged_mmap_bytes gauge\n\
                     nai_storaged_mmap_bytes {}\n\
                     # HELP nai_storaged_cache_hits_total Shared block cache hits\n\
                     # TYPE nai_storaged_cache_hits_total counter\n\
                     nai_storaged_cache_hits_total {}\n\
                     # HELP nai_storaged_cache_misses_total Shared block cache misses\n\
                     # TYPE nai_storaged_cache_misses_total counter\n\
                     nai_storaged_cache_misses_total {}\n\
                     # HELP nai_storaged_cache_refills_total Shared block cache refill operations\n\
                     # TYPE nai_storaged_cache_refills_total counter\n\
                     nai_storaged_cache_refills_total {}\n\
                     # HELP nai_storaged_cache_hit_ratio Shared block cache hit ratio (0..1)\n\
                     # TYPE nai_storaged_cache_hit_ratio gauge\n\
                     nai_storaged_cache_hit_ratio {}\n\
                     # HELP nai_storaged_active_stacks Active open OverlayBD read-only stacks\n\
                     # TYPE nai_storaged_active_stacks gauge\n\
                     nai_storaged_active_stacks {}\n\
                     # HELP nai_storaged_stack_refs Total VM references across open OverlayBD stacks\n\
                     # TYPE nai_storaged_stack_refs gauge\n\
                     nai_storaged_stack_refs {}\n\
                     # HELP nai_storaged_stack_opens_total Cumulative stack open operations\n\
                     # TYPE nai_storaged_stack_opens_total counter\n\
                     nai_storaged_stack_opens_total {}\n\
                     # HELP nai_storaged_stack_reuses_total Cumulative stack deduplication reuses\n\
                     # TYPE nai_storaged_stack_reuses_total counter\n\
                     nai_storaged_stack_reuses_total {}\n\
                     # HELP nai_storaged_local_promotions_total Cumulative local-fd stack promotions\n\
                     # TYPE nai_storaged_local_promotions_total counter\n\
                     nai_storaged_local_promotions_total {}\n\
                     # HELP nai_storaged_layer_promotions_total Cumulative promoted sealed layers\n\
                     # TYPE nai_storaged_layer_promotions_total counter\n\
                     nai_storaged_layer_promotions_total {}\n",
                    st.bytes_used,
                    st.capacity_bytes,
                    st.cache_entries,
                    st.mmap_bytes,
                    st.cache_hits,
                    st.cache_misses,
                    st.cache_refills,
                    hit_ratio,
                    st.active_stacks,
                    st.total_stack_refs,
                    st.stack_opens,
                    st.stack_reuses,
                    st.local_promotions,
                    st.layer_promotions,
                );
            }
            None => {
                let _ = write!(
                    out,
                    "# HELP nai_storaged_up Whether nai-storaged is reachable on this node (1=up, 0=down)\n\
                     # TYPE nai_storaged_up gauge\n\
                     nai_storaged_up 0\n"
                );
            }
        }

        // 4. HTTP request duration histogram.
        self.write_http_histogram(&mut out);

        out
    }

    fn write_http_histogram(&self, out: &mut String) {
        let hist = self.http_hist.lock();
        let _ = write!(
            out,
            "# HELP nai_manager_http_request_duration_seconds Node HTTP request duration by method, route, and status.\n\
             # TYPE nai_manager_http_request_duration_seconds histogram\n"
        );
        for ((method, route, status), series) in hist.iter() {
            let m = escape_prom_label(method);
            let r = escape_prom_label(route);
            let mut cum = 0u64;
            for (i, &bound) in DURATION_BUCKETS.iter().enumerate() {
                cum = cum.saturating_add(series.counts[i]);
                let _ = writeln!(
                    out,
                    "nai_manager_http_request_duration_seconds_bucket{{method=\"{m}\",route=\"{r}\",status=\"{status}\",le=\"{bound}\"}} {cum}"
                );
            }
            let _ = writeln!(
                out,
                "nai_manager_http_request_duration_seconds_bucket{{method=\"{m}\",route=\"{r}\",status=\"{status}\",le=\"+Inf\"}} {}",
                series.total
            );
            let _ = writeln!(
                out,
                "nai_manager_http_request_duration_seconds_sum{{method=\"{m}\",route=\"{r}\",status=\"{status}\"}} {}",
                series.sum_secs
            );
            let _ = writeln!(
                out,
                "nai_manager_http_request_duration_seconds_count{{method=\"{m}\",route=\"{r}\",status=\"{status}\"}} {}",
                series.total
            );
        }
    }
}

/// Query `nai-storaged` pool stats with a tight scrape timeout so `/metrics` never stalls.
pub(crate) async fn query_storaged_stats(sock_path: Option<&Path>) -> Option<SharedPoolStats> {
    let path = sock_path?;
    if !path.exists() {
        return None;
    }
    let client = tokio::time::timeout(
        Duration::from_millis(500),
        StorageDaemonClient::connect(path),
    )
    .await
    .ok()?
    .ok()?;
    tokio::time::timeout(Duration::from_millis(500), client.stats())
        .await
        .ok()?
        .ok()
}

pub(crate) fn escape_prom_label(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn normalize_manager_route(path: &str) -> &'static str {
    let trimmed = path.trim_end_matches('/');
    match trimmed {
        "" | "/" => "/",
        "/healthz" => "/healthz",
        "/metrics" => "/metrics",
        "/v1/system/info" => "/v1/system/info",
        "/v1/system/doctor" => "/v1/system/doctor",
        "/v1/system/df" => "/v1/system/df",
        "/v1/events" => "/v1/events",
        "/v1/daemon/shutdown" => "/v1/daemon/shutdown",
        "/v1/images" => "/v1/images",
        "/v1/images/pull" => "/v1/images/pull",
        "/v1/images/tag" => "/v1/images/tag",
        "/v1/images/register" => "/v1/images/register",
        "/v1/images/import-raw" => "/v1/images/import-raw",
        "/v1/images/import-ipsw" => "/v1/images/import-ipsw",
        "/v1/storage/cached" => "/v1/storage/cached",
        "/v1/storage/cache/prune" => "/v1/storage/cache/prune",
        "/v1/vms" => "/v1/vms",
        "/v1/vms/metrics" => "/v1/vms/metrics",
        "/v1/snapshots" => "/v1/snapshots",
        "/v1/snapshots/tree" => "/v1/snapshots/tree",
        "/v1/snapshots/prune" => "/v1/snapshots/prune",
        "/v1/volumes" => "/v1/volumes",
        "/v1/disks" => "/v1/disks",
        "/v1/tasks" => "/v1/tasks",
        _ => {
            if let Some(rest) = trimmed.strip_prefix("/v1/vms/") {
                let mut segs = rest.split('/');
                let _id = segs.next();
                match segs.next() {
                    None => "/v1/vms/{id}",
                    Some("start") => "/v1/vms/{id}/start",
                    Some("stop") => "/v1/vms/{id}/stop",
                    Some("pause") => "/v1/vms/{id}/pause",
                    Some("resume") => "/v1/vms/{id}/resume",
                    Some("fork") => "/v1/vms/{id}/fork",
                    Some("snapshots") => "/v1/vms/{id}/snapshots",
                    Some("metrics") => "/v1/vms/{id}/metrics",
                    Some("stats") => "/v1/vms/{id}/stats",
                    Some("ports") => "/v1/vms/{id}/ports",
                    Some("network") => "/v1/vms/{id}/network",
                    Some("mounts") => "/v1/vms/{id}/mounts",
                    Some("logs") => "/v1/vms/{id}/logs",
                    Some("display") => "/v1/vms/{id}/display",
                    Some("screenshot") => "/v1/vms/{id}/screenshot",
                    Some("input") => "/v1/vms/{id}/input",
                    Some("recording") => "/v1/vms/{id}/recording",
                    Some("camera") => "/v1/vms/{id}/camera",
                    Some("exec") => "/v1/vms/{id}/exec",
                    Some("console") => "/v1/vms/{id}/console",
                    Some("tunnel") => "/v1/vms/{id}/tunnel",
                    Some("cp") => "/v1/vms/{id}/cp",
                    Some("proxy") => "/v1/vms/{id}/proxy",
                    _ => "/v1/vms/{id}/*",
                }
            } else if trimmed.starts_with("/v1/images/") {
                "/v1/images/{id}"
            } else if trimmed.starts_with("/v1/snapshots/") {
                "/v1/snapshots/{id}"
            } else if trimmed.starts_with("/v1/volumes/") {
                "/v1/volumes/{id}"
            } else if trimmed.starts_with("/v1/tasks/") {
                "/v1/tasks/{id}"
            } else {
                "other"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_sampling_leaves_guest_cow_counts_unknown() {
        let sample = MetricsStore::new().sample_process(Some(std::process::id()), 1 << 30, 0, 0);
        let memory = serde_json::to_value(sample.memory).unwrap();
        for key in ["cow_dirty_bytes", "cow_shared_bytes"] {
            assert_eq!(memory.get(key), Some(&serde_json::Value::Null));
        }
    }

    #[test]
    fn route_normalization_prevents_cardinality_explosion() {
        assert_eq!(
            normalize_manager_route("/v1/vms/vm-123/metrics"),
            "/v1/vms/{id}/metrics"
        );
        assert_eq!(
            normalize_manager_route("/v1/vms/metrics"),
            "/v1/vms/metrics"
        );
        assert_eq!(
            normalize_manager_route("/v1/vms/abc-def/proxy/8080/foo"),
            "/v1/vms/{id}/proxy"
        );
        assert_eq!(
            normalize_manager_route("/v1/images/img-42/materialize"),
            "/v1/images/{id}"
        );
    }

    #[test]
    fn http_histogram_formats_cumulative_buckets() {
        let store = MetricsStore::new();
        store.observe_http("GET", "/v1/vms/vm-1/metrics", 200, 0.004);
        store.observe_http("GET", "/v1/vms/vm-2/metrics", 200, 0.08);
        store.observe_http("GET", "/metrics", 200, 0.01); // ignored

        let mut out = String::new();
        store.write_http_histogram(&mut out);
        assert!(out.contains(r#"nai_manager_http_request_duration_seconds_bucket{method="GET",route="/v1/vms/{id}/metrics",status="200",le="0.005"} 1"#));
        assert!(out.contains(r#"nai_manager_http_request_duration_seconds_bucket{method="GET",route="/v1/vms/{id}/metrics",status="200",le="0.1"} 2"#));
        assert!(out.contains(r#"nai_manager_http_request_duration_seconds_count{method="GET",route="/v1/vms/{id}/metrics",status="200"} 2"#));
        assert!(!out.contains(r#"route="/metrics""#));
    }
}
