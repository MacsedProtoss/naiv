use super::{Descriptor, VirtioBackend, VIRTIO_PCI_DEVICE_RNG};
use crate::bus::GuestMemory;
use rand::RngCore;

/// `virtio-rng` backend backed by host OS CSPRNG.
pub struct VirtioRngBackend;

impl VirtioBackend for VirtioRngBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_RNG
    }
    fn pci_class_code(&self) -> u32 {
        0x00ff_0000
    }
    fn device_features(&self) -> u64 {
        0
    }
    fn num_queues(&self) -> usize {
        1
    }
    fn read_config(&self, _offset: u64, _size: u8) -> u64 {
        0
    }
    fn process_chain(
        &self,
        _q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        let mut written = 0u32;
        let mut rng = rand::thread_rng();
        for d in chain {
            if d.is_write_only() {
                let mut buf = vec![0u8; d.len as usize];
                rng.fill_bytes(&mut buf);
                if mem.write_bytes(d.addr, &buf).is_ok() {
                    written += d.len;
                }
            }
        }
        Some(written)
    }
}
