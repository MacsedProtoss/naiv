use super::{Descriptor, VirtioBackend, VIRTIO_PCI_DEVICE_VSOCK};
use crate::bus::GuestMemory;
use parking_lot::Mutex;
use std::collections::VecDeque;

/// Lightweight `virtio-vsock` backend for `nai-agent` control & `ResumeContext` delivery.
pub struct VirtioVsockBackend {
    guest_cid: u64,
    inbox_for_guest: Mutex<VecDeque<Vec<u8>>>,
    outbox_from_guest: Mutex<VecDeque<Vec<u8>>>,
}

impl VirtioVsockBackend {
    pub fn new(guest_cid: u64) -> Self {
        Self {
            guest_cid,
            inbox_for_guest: Mutex::new(VecDeque::new()),
            outbox_from_guest: Mutex::new(VecDeque::new()),
        }
    }

    pub fn push_to_guest(&self, packet: Vec<u8>) {
        self.inbox_for_guest.lock().push_back(packet);
    }

    pub fn pop_from_guest(&self) -> Option<Vec<u8>> {
        self.outbox_from_guest.lock().pop_front()
    }
}

impl VirtioBackend for VirtioVsockBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_VSOCK
    }
    fn pci_class_code(&self) -> u32 {
        0x0780_0000
    }
    fn device_features(&self) -> u64 {
        0
    }
    fn num_queues(&self) -> usize {
        3 // 0 = RX, 1 = TX, 2 = Event
    }
    fn read_config(&self, offset: u64, size: u8) -> u64 {
        let cfg = self.guest_cid.to_le_bytes();
        let off = offset as usize;
        let mut v = 0u64;
        for i in 0..size as usize {
            if off + i < cfg.len() {
                v |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        v
    }
    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        match q_idx {
            0 => {
                // RX: host -> guest (defer if inbox empty)
                let pkt = self.inbox_for_guest.lock().pop_front()?;
                let mut pos = 0usize;
                for d in chain {
                    if d.is_write_only() && pos < pkt.len() {
                        let n = (d.len as usize).min(pkt.len() - pos);
                        let _ = mem.write_bytes(d.addr, &pkt[pos..pos + n]);
                        pos += n;
                    }
                }
                Some(pos as u32)
            }
            1 => {
                // TX: guest -> host
                let mut pkt = Vec::new();
                for d in chain {
                    let mut tmp = vec![0u8; d.len as usize];
                    if mem.read_bytes(d.addr, &mut tmp).is_ok() {
                        pkt.extend_from_slice(&tmp);
                    }
                }
                if !pkt.is_empty() {
                    self.outbox_from_guest.lock().push_back(pkt);
                }
                Some(0)
            }
            _ => None,
        }
    }
}
