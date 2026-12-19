//! Bounded in-memory per-VM metrics ring buffer (5 minutes @ 1 Hz) and live SSE channel,
//! backed by `sysinfo` (in-process macOS `proc_pidinfo`, zero `ps` subprocess forks).

use nai_protocol::{VmMemoryMetrics, VmMetricsSample, VmStorageMetrics};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::sync::broadcast;

const SAMPLES_PER_VM: usize = 300;

struct VmMetricBucket {
    ring: VecDeque<VmMetricsSample>,
    tx: broadcast::Sender<VmMetricsSample>,
}

pub(crate) struct MetricsStore {
    buckets: Mutex<HashMap<String, VmMetricBucket>>,
    sys: Mutex<System>,
}

impl MetricsStore {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            sys: Mutex::new(System::new()),
        }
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
    ) -> (Option<VmMetricsSample>, broadcast::Receiver<VmMetricsSample>) {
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
    }

    /// Sample host RSS (bytes) and CPU% for a live child PID via `sysinfo`.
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

        let cow_shared_bytes = allocated_bytes.saturating_sub(host_rss_bytes);
        VmMetricsSample {
            timestamp_ms,
            cpu_percent,
            memory: VmMemoryMetrics {
                allocated_bytes,
                host_rss_bytes,
                cow_shared_bytes,
                cow_dirty_bytes: host_rss_bytes,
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
}
