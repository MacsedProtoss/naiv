//! Bounded in-memory per-VM metrics ring buffer (5 minutes @ 1 Hz) and live SSE channel.

use nai_protocol::{VmMemoryMetrics, VmMetricsSample, VmStorageMetrics};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::process::Command;
use tokio::sync::broadcast;

const SAMPLES_PER_VM: usize = 300;

struct VmMetricBucket {
    ring: VecDeque<VmMetricsSample>,
    tx: broadcast::Sender<VmMetricsSample>,
}

pub(crate) struct MetricsStore {
    buckets: Mutex<HashMap<String, VmMetricBucket>>,
}

impl MetricsStore {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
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

    pub(crate) fn subscribe(&self, vm_id: &str) -> (Option<VmMetricsSample>, broadcast::Receiver<VmMetricsSample>) {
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
}

/// Sample host RSS (bytes) and CPU% for a live child PID via `ps` (portable across macOS).
pub(crate) fn sample_process_metrics(
    pid: Option<u32>,
    allocated_bytes: u64,
    upper_disk_bytes: u64,
    timestamp_ms: u64,
) -> VmMetricsSample {
    let (host_rss_bytes, cpu_percent) = pid
        .and_then(|p| {
            let out = Command::new("ps")
                .args(["-o", "rss=,pcpu=", "-p", &p.to_string()])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut parts = text.split_whitespace();
            let rss_kib: u64 = parts.next()?.parse().ok()?;
            let cpu: f32 = parts.next()?.parse().ok()?;
            Some((rss_kib.saturating_mul(1024), cpu))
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
