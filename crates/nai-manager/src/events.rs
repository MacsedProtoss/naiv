//! Global monotonic real-time event bus powering `GET /v1/events` (SSE)
//! with bounded in-memory replay for `since_seq`.

use crate::now_unix_ms;
use nai_protocol::EventEnvelope;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;

const RING_CAPACITY: usize = 1024;
const BROADCAST_CAPACITY: usize = 512;

pub(crate) struct EventBus {
    next_seq: AtomicU64,
    ring: Mutex<VecDeque<EventEnvelope>>,
    tx: broadcast::Sender<EventEnvelope>,
}

impl EventBus {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            next_seq: AtomicU64::new(1),
            ring: Mutex::new(VecDeque::with_capacity(RING_CAPACITY)),
            tx,
        }
    }

    pub(crate) fn emit(
        &self,
        event_type: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
        payload: Value,
    ) -> EventEnvelope {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let env = EventEnvelope {
            seq,
            timestamp_ms: now_unix_ms(),
            event_type: event_type.into(),
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            payload,
        };
        {
            let mut ring = self.ring.lock();
            if ring.len() >= RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(env.clone());
        }
        let _ = self.tx.send(env.clone());
        env
    }

    /// Return buffered events with `seq > since_seq` (optionally filtered by `resource_type`)
    /// plus a live broadcast receiver subscribed *before* snapshot capture so no events are missed.
    pub(crate) fn subscribe(
        &self,
        since_seq: Option<u64>,
        resource_type: Option<&str>,
    ) -> (Vec<EventEnvelope>, broadcast::Receiver<EventEnvelope>) {
        let rx = self.tx.subscribe();
        let backlog = match since_seq {
            Some(after) => {
                let ring = self.ring.lock();
                ring.iter()
                    .filter(|e| {
                        e.seq > after
                            && resource_type.is_none_or(|rt| e.resource_type == rt)
                    })
                    .cloned()
                    .collect()
            }
            None => Vec::new(),
        };
        (backlog, rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn event_bus_replays_since_seq_and_filters_resource_type() {
        let bus = EventBus::new();
        let e1 = bus.emit("vm.created", "vm", "vm1", json!({"state": "created"}));
        let e2 = bus.emit("image.updated", "image", "img1", json!({}));
        let e3 = bus.emit("vm.state_changed", "vm", "vm1", json!({"state": "running"}));
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e3.seq, 3);

        let (backlog, mut rx) = bus.subscribe(Some(1), Some("vm"));
        assert_eq!(backlog.len(), 1);
        assert_eq!(backlog[0].seq, 3);

        let e4 = bus.emit("vm.state_changed", "vm", "vm1", json!({"state": "stopped"}));
        let live = rx.recv().await.unwrap();
        assert_eq!(live.seq, e4.seq);
    }
}
