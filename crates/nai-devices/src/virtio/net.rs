use super::{
    Descriptor, VirtioBackend, VIRTIO_NET_F_MAC, VIRTIO_NET_F_STATUS, VIRTIO_PCI_DEVICE_NET,
};
use crate::bus::{GuestMemory, NetFrameChannel};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// `virtio-net` backend — strictly omits `VIRTIO_NET_F_CTRL_VQ` for macOS compatibility.
pub struct VirtioNetBackend {
    mac: [u8; 6],
    channel: Arc<dyn NetFrameChannel>,
    io_frames: AtomicU64,
}

impl VirtioNetBackend {
    pub fn new(mac: [u8; 6], channel: Arc<dyn NetFrameChannel>) -> Self {
        Self {
            mac,
            channel,
            io_frames: AtomicU64::new(0),
        }
    }

    pub fn io_frames(&self) -> u64 {
        self.io_frames.load(Ordering::Relaxed)
    }
}

impl VirtioBackend for VirtioNetBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_NET
    }
    fn pci_class_code(&self) -> u32 {
        0x0200_0000 // Ethernet controller
    }
    fn device_features(&self) -> u64 {
        // CRITICAL: NEVER set VIRTIO_NET_F_CTRL_VQ (bit 17)!
        let features = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
        debug_assert_eq!(features & super::VIRTIO_NET_F_CTRL_VQ, 0);
        features
    }
    fn num_queues(&self) -> usize {
        2 // 0 = RX, 1 = TX (no CTRL VQ!)
    }
    fn read_config(&self, offset: u64, size: u8) -> u64 {
        let mut cfg = [0u8; 16];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&1u16.to_le_bytes()); // VIRTIO_NET_S_LINK_UP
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
        const NET_HDR_LEN: usize = 12; // virtio_net_hdr_v1
        if q_idx == 1 {
            // TX: guest -> host smoltcp NAT
            let mut full = Vec::new();
            for d in chain {
                let mut tmp = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut tmp).is_ok() {
                    full.extend_from_slice(&tmp);
                }
            }
            if full.len() > NET_HDR_LEN {
                self.io_frames.fetch_add(1, Ordering::Relaxed);
                tracing::trace!(len = full.len() - NET_HDR_LEN, "virtio-net TX frame from guest");
                self.channel.send_from_guest(&full[NET_HDR_LEN..]);
            }
            Some(0)
        } else {
            // RX: host smoltcp NAT -> guest
            // Return None if no frame is available so guest RX descriptor stays posted!
            let frame = self.channel.recv_for_guest()?;
            self.io_frames.fetch_add(1, Ordering::Relaxed);
            tracing::trace!(len = frame.len(), "virtio-net RX frame to guest");
            let mut full = vec![0u8; NET_HDR_LEN + frame.len()];
            full[NET_HDR_LEN..].copy_from_slice(&frame);
            let mut pos = 0usize;
            for d in chain {
                if !d.is_write_only() || pos >= full.len() {
                    continue;
                }
                let n = (d.len as usize).min(full.len() - pos);
                let _ = mem.write_bytes(d.addr, &full[pos..pos + n]);
                pos += n;
            }
            Some(pos as u32)
        }
    }
}
