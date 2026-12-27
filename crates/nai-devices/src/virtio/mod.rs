//! PCIe ECAM + Dynamic PCIe MMIO Window + Modern Virtio-PCI transport (with MSI-X) +
//! `vmapple-virtio-blk-pci`, `virtio-net-pci`, `virtio-rng-pci`, `virtio-vsock-pci`.
//!
//! Strictly enforces the `vmapple` / macOS Virtio-PCI quirks:
//! 1. PCI capabilities appear in strictly ascending config-space offset order (including MSI-X).
//! 2. `vmapple-virtio-blk-pci` uses Vendor `0x106b` (Apple), Device `0x1a00`, Class `0x010000`,
//!    `VIRTIO_BLK_F_ZONED`, `apple_type` (`1=root`, `2=aux`) at `virtio_blk_config + 0x3C`,
//!    and handles `VIRTIO_BLK_T_APPLE_BARRIER = 0x10000`.
//! 3. `virtio-net-pci` NEVER negotiates `VIRTIO_NET_F_CTRL_VQ`, and keeps RX descriptors queued
//!    asynchronously until `smoltcp` delivers an Ethernet frame.
//! 4. `PciMmioWindow` dynamically tracks macOS `IOPCIFamily` BAR0 reprogramming across `0x5000_0000..4GiB`.

mod balloon;
mod blk;
mod gpu;
mod net;
mod pci;
mod rng;
mod snd;
mod vsock;

pub use balloon::*;
pub use blk::*;
pub use gpu::*;
pub use net::*;
pub use pci::*;
pub use rng::*;
pub use snd::*;
pub use vsock::*;

use crate::bus::GuestMemory;
use serde::{Deserialize, Serialize};

// PCIe constants
pub const PCI_VENDOR_REDHAT: u16 = 0x1af4;
pub const PCI_VENDOR_APPLE: u16 = 0x106b;

pub const VIRTIO_PCI_DEVICE_NET: u16 = 0x1041;
pub const VIRTIO_PCI_DEVICE_BLK: u16 = 0x1042;
pub const VIRTIO_PCI_DEVICE_APPLE_BLK: u16 = 0x1a00;
pub const VIRTIO_PCI_DEVICE_APPLE_HID: u16 = 0x1a04;
pub const VIRTIO_PCI_DEVICE_RNG: u16 = 0x1044;
pub const VIRTIO_PCI_DEVICE_BALLOON: u16 = 0x1045;
pub const VIRTIO_PCI_DEVICE_VSOCK: u16 = 0x1053;
pub const VIRTIO_PCI_DEVICE_SND: u16 = 0x1059;
pub const VIRTIO_PCI_DEVICE_FS: u16 = 0x105a;

pub const VIRTIO_BALLOON_F_MUST_TELL_HOST: u64 = 1 << 0;

pub const VIRTIO_BLK_APPLE_SUBSYS_ID: u16 = 0x1a00;

// Virtio feature bits
pub const VIRTIO_RING_F_INDIRECT_DESC: u64 = 1 << 28;
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub const VIRTIO_BLK_F_SIZE_MAX: u64 = 1 << 1;
pub const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
pub const VIRTIO_BLK_F_RO: u64 = 1 << 5;
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
pub const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;
pub const VIRTIO_BLK_F_WRITE_ZEROES: u64 = 1 << 14;
pub const VIRTIO_BLK_F_ZONED: u64 = 1 << 17;
pub const VIRTIO_BLK_T_APPLE_BARRIER: u32 = 0x1_0000;

pub const VIRTIO_NET_F_CSUM: u64 = 1 << 0;
pub const VIRTIO_NET_F_GUEST_CSUM: u64 = 1 << 1;
pub const VIRTIO_NET_F_MTU: u64 = 1 << 3;
pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
pub const VIRTIO_NET_F_GUEST_TSO4: u64 = 1 << 7;
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;
pub const VIRTIO_NET_F_STATUS: u64 = 1 << 16;
/// Explicitly NEVER set in `VirtioNet`: macOS `AppleVirtIONet` breaks if CTRL_VQ is offered.
pub const VIRTIO_NET_F_CTRL_VQ: u64 = 1 << 17;

pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;

// Virtqueue descriptor flags
const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
const VRING_DESC_F_INDIRECT: u16 = 4;

const MSIX_MAX_VECTORS: usize = 16;

/// Split virtqueue state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VirtQueueState {
    pub size: u16,
    pub max_size: u16,
    pub ready: bool,
    pub desc_addr: u64,
    pub avail_addr: u64,
    pub used_addr: u64,
    pub last_avail_idx: u16,
    pub msix_vector: u16,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct MsixTableEntry {
    pub addr_lo: u32,
    pub addr_hi: u32,
    pub msg_data: u32,
    pub vec_ctrl: u32,
}

fn default_msix_no_vector() -> u16 {
    0xffff
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VirtioPciSnapshot {
    pub dev_index: u8,
    pub bar0_base: u64,
    pub status: u8,
    pub driver_features: u64,
    pub queue_select: u16,
    pub msix_enabled: bool,
    pub msix_func_mask: bool,
    #[serde(default)]
    pub msix_pba: u64,
    #[serde(default = "default_msix_no_vector")]
    pub msix_config_vector: u16,
    #[serde(default)]
    pub config_generation: u8,
    pub msix_table: Vec<MsixTableEntry>,
    pub queues: Vec<VirtQueueState>,
}

/// Device-specific Virtio backend plugged into `VirtioPciDevice`.
pub trait VirtioBackend: Send + Sync {
    fn pci_vendor_id(&self) -> u16 {
        PCI_VENDOR_REDHAT
    }
    fn pci_device_id(&self) -> u16;
    fn pci_class_code(&self) -> u32;
    fn pci_subsystem_vendor_id(&self) -> u16 {
        self.pci_vendor_id()
    }
    fn pci_subsystem_device_id(&self) -> u16 {
        if self.pci_vendor_id() == PCI_VENDOR_APPLE {
            self.pci_device_id()
        } else {
            self.pci_device_id().saturating_sub(0x1040)
        }
    }
    /// Optional Apple vendor capability (`cfg_type = 9`) payload for `virtio-blk`.
    fn apple_vendor_cap(&self) -> Option<[u8; 14]> {
        None
    }
    fn device_features(&self) -> u64;
    fn num_queues(&self) -> usize;
    /// Maximum virtqueue depth advertised in `queue_size` (must be power of two, default 256).
    fn queue_size(&self) -> u16 {
        256
    }
    fn read_config(&self, offset: u64, size: u8) -> u64;
    fn write_config(&self, _offset: u64, _size: u8, _value: u64) {}
    /// Process a single descriptor chain popped from queue `q_idx`.
    /// Returns `Some(bytes_written)` if the chain was consumed and should be pushed to the used ring,
    /// or `None` to leave the descriptor chain pending in the avail ring (used by async RX queues).
    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32>;
    /// Called when the guest sets `DRIVER_OK` (status bit 2).
    fn on_driver_ok(&self, _driver_features: u64) {}
    /// Called when the guest writes `status = 0` to reset the VirtIO device.
    fn on_reset(&self) {}
    /// Called after snapshot restore with the restored `driver_features` before `on_restore_active`.
    fn on_restore_features(&self, _driver_features: u64) {}
    /// Called after snapshot restore when the restored device already had `DRIVER_OK` set.
    fn on_restore_active(&self) {}
}

#[derive(Clone, Copy, Debug)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
}

impl Descriptor {
    pub fn is_write_only(&self) -> bool {
        (self.flags & VRING_DESC_F_WRITE) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::VirtioBackend;

    #[test]
    fn avp_hid_pci_class_code_is_shifted_for_config_reg_08() {
        let hid = crate::avp_hid::AvpHidBridgeBackend::new();
        assert_eq!(hid.pci_class_code(), 0x09_80_00_00);
    }
}
