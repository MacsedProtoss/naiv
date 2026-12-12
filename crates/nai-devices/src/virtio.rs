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

use crate::bus::{GuestMemory, IrqSink, MmioDevice, NetFrameChannel};
use nai_storage::BlockBackend;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;

// PCIe constants
pub const PCI_VENDOR_REDHAT: u16 = 0x1af4;
pub const PCI_VENDOR_APPLE: u16 = 0x106b;

pub const VIRTIO_PCI_DEVICE_NET: u16 = 0x1041;
pub const VIRTIO_PCI_DEVICE_BLK: u16 = 0x1042;
pub const VIRTIO_PCI_DEVICE_APPLE_BLK: u16 = 0x1a00;
pub const VIRTIO_PCI_DEVICE_APPLE_HID: u16 = 0x1a04;
pub const VIRTIO_PCI_DEVICE_RNG: u16 = 0x1044;
pub const VIRTIO_PCI_DEVICE_VSOCK: u16 = 0x1053;
pub const VIRTIO_PCI_DEVICE_FS: u16 = 0x105a;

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

pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
pub const VIRTIO_NET_F_STATUS: u64 = 1 << 16;
/// Explicitly NEVER set in `VirtioNet`: macOS `AppleVirtIONet` breaks if CTRL_VQ is offered.
pub const VIRTIO_NET_F_CTRL_VQ: u64 = 1 << 17;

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
    /// Called when the guest writes `status = 0` to reset the VirtIO device.
    fn on_reset(&self) {}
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

struct VirtioPciInner {
    config_space: [u8; 256],
    bar0_base: u64,
    bar0_probe_lo: bool,
    bar0_probe_hi: bool,
    msix_cap_off: usize,
    msix_enabled: bool,
    msix_func_mask: bool,
    msix_pba: u64,
    msix_table: [MsixTableEntry; MSIX_MAX_VECTORS],
    device_feature_select: u32,
    driver_feature_select: u32,
    driver_features: u64,
    msix_config_vector: u16,
    status: u8,
    config_generation: u8,
    queue_select: u16,
    isr_status: u8,
    queues: Vec<VirtQueueState>,
}

/// Modern Virtio-PCI device with strictly ascending capability layout (including MSI-X)
/// and a single relocatable 64 KiB BAR0 MMIO window:
/// - `0x0000..0x1000`: Common config
/// - `0x1000..0x2000`: ISR status
/// - `0x2000..0x3000`: Queue notify doorbells
/// - `0x3000..0x4000`: Device-specific config
/// - `0x4000..0x5000`: MSI-X table (up to 16 entries x 16 bytes)
/// - `0x5000..0x6000`: MSI-X PBA
pub struct VirtioPciDevice {
    pub dev_index: u8,
    pub bar0_size: u64,
    msix_vectors: usize,
    backend: Arc<dyn VirtioBackend>,
    mem: Arc<dyn GuestMemory>,
    irq: Arc<dyn IrqSink>,
    spi_intid: u32,
    queue_locks: Vec<Mutex<()>>,
    inner: Mutex<VirtioPciInner>,
}

impl VirtioPciDevice {
    pub const BAR0_SIZE: u64 = 0x1_0000; // 64 KiB
    const COMMON_OFF: u32 = 0x0000;
    const ISR_OFF: u32 = 0x1000;
    const NOTIFY_OFF: u32 = 0x2000;
    const DEVICE_OFF: u32 = 0x3000;
    const MSIX_TABLE_OFF: u32 = 0x4000;
    const MSIX_PBA_OFF: u32 = 0x5000;

    pub fn new(
        dev_index: u8,
        bar0_base: u64,
        backend: Arc<dyn VirtioBackend>,
        mem: Arc<dyn GuestMemory>,
        irq: Arc<dyn IrqSink>,
        spi_intid: u32,
    ) -> Self {
        let mut cfg = [0u8; 256];
        // Standard PCI Type 0 header
        cfg[0x00..0x02].copy_from_slice(&backend.pci_vendor_id().to_le_bytes());
        cfg[0x02..0x04].copy_from_slice(&backend.pci_device_id().to_le_bytes());
        // Command: Memory Space + Bus Master
        cfg[0x04..0x06].copy_from_slice(&0x0006u16.to_le_bytes());
        // Status: Capabilities List (bit 4)
        cfg[0x06..0x08].copy_from_slice(&0x0010u16.to_le_bytes());
        // Revision (0x01 for modern virtio) + Prog IF + Subclass + Class
        let class_rev = (backend.pci_class_code() & 0xffff_ff00) | 0x01;
        cfg[0x08..0x0c].copy_from_slice(&class_rev.to_le_bytes());
        // BAR0 (64-bit non-prefetchable MMIO)
        let bar0_lo = ((bar0_base as u32) & !0xf) | 0x4;
        let bar0_hi = (bar0_base >> 32) as u32;
        cfg[0x10..0x14].copy_from_slice(&bar0_lo.to_le_bytes());
        cfg[0x14..0x18].copy_from_slice(&bar0_hi.to_le_bytes());
        // Subsystem Vendor & Device ID
        cfg[0x2c..0x2e].copy_from_slice(&backend.pci_subsystem_vendor_id().to_le_bytes());
        cfg[0x2e..0x30].copy_from_slice(&backend.pci_subsystem_device_id().to_le_bytes());
        // Capabilities pointer at 0x40 — strictly ascending order!
        cfg[0x34] = 0x40;
        // Interrupt Line & Pin (INTA# = 1)
        cfg[0x3c] = (spi_intid.saturating_sub(32)) as u8;
        cfg[0x3d] = 1;

        // Strictly ascending PCI capability chain:
        // 0x40: COMMON_CFG (16B)
        // 0x50: NOTIFY_CFG (20B)
        // 0x64: ISR_CFG    (16B)
        // 0x74: DEVICE_CFG (16B)
        // 0x84: optional Apple vendor cap (14B) -> next 0x94
        // 0x84 or 0x94: MSI-X capability (12B) -> next 0x00
        let has_apple = backend.apple_vendor_cap().is_some();
        let msix_off: usize = if has_apple { 0x94 } else { 0x84 };

        Self::write_virtio_cap(&mut cfg, 0x40, 0x50, 16, 1, 0, Self::COMMON_OFF, 0x1000);
        Self::write_virtio_cap(&mut cfg, 0x50, 0x64, 20, 2, 0, Self::NOTIFY_OFF, 0x1000);
        cfg[0x60..0x64].copy_from_slice(&4u32.to_le_bytes()); // notify_off_multiplier = 4
        Self::write_virtio_cap(&mut cfg, 0x64, 0x74, 16, 3, 0, Self::ISR_OFF, 0x1000);
        Self::write_virtio_cap(
            &mut cfg,
            0x74,
            if has_apple { 0x84 } else { msix_off as u8 },
            16,
            4,
            0,
            Self::DEVICE_OFF,
            0x1000,
        );
        if let Some(mut apple_cap) = backend.apple_vendor_cap() {
            apple_cap[1] = msix_off as u8;
            cfg[0x84..0x84 + 14].copy_from_slice(&apple_cap);
        }

        // MSI-X Capability (Cap ID = 0x11, 12 bytes).
        // Right-size the advertised table to `next_power_of_two(num_queues + 1).clamp(4, MSIX_MAX_VECTORS)`
        // so 5+ VirtIO PCI devices (blk, net, avp-hid, input, vsock) fit comfortably inside the
        // 64-vector vmapple GICv2m MSI pool instead of exhausting it after 4 devices.
        let msix_vectors = (backend.num_queues() + 1)
            .next_power_of_two()
            .clamp(4, MSIX_MAX_VECTORS);
        cfg[msix_off] = 0x11;
        cfg[msix_off + 1] = 0x00; // end of capability list
        let msg_ctrl = (msix_vectors as u16) - 1; // table_size - 1
        cfg[msix_off + 2..msix_off + 4].copy_from_slice(&msg_ctrl.to_le_bytes());
        // Table offset | BIR (BAR0 = 0)
        cfg[msix_off + 4..msix_off + 8].copy_from_slice(&Self::MSIX_TABLE_OFF.to_le_bytes());
        // PBA offset | BIR (BAR0 = 0)
        cfg[msix_off + 8..msix_off + 12].copy_from_slice(&Self::MSIX_PBA_OFF.to_le_bytes());

        let num_queues = backend.num_queues();
        let max_qsize = backend.queue_size();
        let queues = (0..num_queues)
            .map(|_| VirtQueueState {
                size: max_qsize,
                max_size: max_qsize,
                msix_vector: 0xffff,
                ..Default::default()
            })
            .collect();
        let queue_locks = (0..num_queues).map(|_| Mutex::new(())).collect();

        let mut msix_table = [MsixTableEntry::default(); MSIX_MAX_VECTORS];
        for e in &mut msix_table {
            e.vec_ctrl = 1; // Masked by default per PCIe spec
        }

        Self {
            dev_index,
            bar0_size: Self::BAR0_SIZE,
            msix_vectors,
            backend,
            mem,
            irq,
            spi_intid,
            queue_locks,
            inner: Mutex::new(VirtioPciInner {
                config_space: cfg,
                bar0_base,
                bar0_probe_lo: false,
                bar0_probe_hi: false,
                msix_cap_off: msix_off,
                msix_enabled: false,
                msix_func_mask: false,
                msix_pba: 0,
                msix_table,
                device_feature_select: 0,
                driver_feature_select: 0,
                driver_features: 0,
                msix_config_vector: 0xffff,
                status: 0,
                config_generation: 0,
                queue_select: 0,
                isr_status: 0,
                queues,
            }),
        }
    }

    pub fn current_bar0_base(&self) -> u64 {
        self.inner.lock().bar0_base
    }

    pub fn msix_vectors(&self) -> usize {
        self.msix_vectors
    }

    #[allow(clippy::too_many_arguments)]
    fn write_virtio_cap(
        cfg: &mut [u8; 256],
        off: usize,
        next: u8,
        cap_len: u8,
        cfg_type: u8,
        bar: u8,
        bar_offset: u32,
        length: u32,
    ) {
        cfg[off] = 0x09; // PCI_CAP_ID_VNDR
        cfg[off + 1] = next;
        cfg[off + 2] = cap_len;
        cfg[off + 3] = cfg_type;
        cfg[off + 4] = bar;
        cfg[off + 5] = 0;
        cfg[off + 6] = 0;
        cfg[off + 7] = 0;
        cfg[off + 8..off + 12].copy_from_slice(&bar_offset.to_le_bytes());
        cfg[off + 12..off + 16].copy_from_slice(&length.to_le_bytes());
    }

    /// Walk capability list in config space and return offsets (used by unit tests).
    pub fn capability_offsets(&self) -> Vec<u8> {
        let g = self.inner.lock();
        let mut res = Vec::new();
        let mut ptr = g.config_space[0x34];
        while ptr != 0 && res.len() < 32 {
            res.push(ptr);
            ptr = g.config_space[ptr as usize + 1];
        }
        res
    }

    pub fn config_read(&self, reg: u64, size: u8) -> u64 {
        let g = self.inner.lock();
        let off = reg as usize;
        if off >= g.config_space.len() {
            return 0;
        }
        if off == 0x10 && size == 4 && g.bar0_probe_lo {
            let mask = (!(Self::BAR0_SIZE - 1) as u32) | 0x4;
            return mask as u64;
        }
        if off == 0x14 && size == 4 && g.bar0_probe_hi {
            return 0xffff_ffff;
        }
        let mut val = 0u64;
        for i in 0..size as usize {
            if off + i < g.config_space.len() {
                val |= (g.config_space[off + i] as u64) << (i * 8);
            }
        }
        val
    }

    pub fn config_write(&self, reg: u64, size: u8, value: u64) {
        let mut g = self.inner.lock();
        let off = reg as usize;

        // BAR0 low (0x10)
        if off == 0x10 && size == 4 {
            let v32 = value as u32;
            if v32 == 0xffff_ffff || (v32 & !0xf) == 0xffff_fff0 {
                g.bar0_probe_lo = true;
            } else {
                g.bar0_probe_lo = false;
                let aligned = (v32 & !((Self::BAR0_SIZE - 1) as u32)) | 0x4;
                g.config_space[0x10..0x14].copy_from_slice(&aligned.to_le_bytes());
                let hi = g.bar0_base & 0xffff_ffff_0000_0000;
                g.bar0_base = hi | ((aligned & !0xf) as u64);
                tracing::debug!(
                    dev = self.dev_index,
                    bar0 = format_args!("{:#x}", g.bar0_base),
                    "PCI BAR0 relocated"
                );
            }
            return;
        }
        // BAR0 high (0x14)
        if off == 0x14 && size == 4 {
            let v32 = value as u32;
            if v32 == 0xffff_ffff {
                g.bar0_probe_hi = true;
            } else {
                g.bar0_probe_hi = false;
                g.config_space[0x14..0x18].copy_from_slice(&v32.to_le_bytes());
                let lo = g.bar0_base & 0x0000_0000_ffff_ffff;
                g.bar0_base = lo | ((v32 as u64) << 32);
            }
            return;
        }
        // Command register (0x04)
        if off == 0x04 && size >= 2 {
            let cmd = (value as u16) & 0x0407;
            g.config_space[0x04..0x06].copy_from_slice(&cmd.to_le_bytes());
            return;
        }
        // Interrupt line (0x3c)
        if off == 0x3c && size >= 1 {
            g.config_space[0x3c] = value as u8;
            return;
        }
        // MSI-X Message Control (msix_cap_off + 2)
        let msix_ctrl_off = g.msix_cap_off + 2;
        if (off == msix_ctrl_off && size == 2) || (off == g.msix_cap_off && size == 4) {
            let ctrl_val = if off == msix_ctrl_off {
                value as u16
            } else {
                (value >> 16) as u16
            };
            g.msix_enabled = (ctrl_val & (1 << 15)) != 0;
            g.msix_func_mask = (ctrl_val & (1 << 14)) != 0;
            let stored = ((self.msix_vectors as u16) - 1)
                | (if g.msix_enabled { 1 << 15 } else { 0 })
                | (if g.msix_func_mask { 1 << 14 } else { 0 });
            g.config_space[msix_ctrl_off..msix_ctrl_off + 2]
                .copy_from_slice(&stored.to_le_bytes());
            tracing::debug!(
                dev = self.dev_index,
                enabled = g.msix_enabled,
                masked = g.msix_func_mask,
                "PCI MSI-X control updated"
            );
            let mut pending_to_send = Vec::new();
            if g.msix_enabled && !g.msix_func_mask && g.msix_pba != 0 {
                for vec in 0..self.msix_vectors {
                    let bit = 1u64 << vec;
                    if (g.msix_pba & bit) != 0 {
                        let entry = g.msix_table[vec];
                        let addr = ((entry.addr_hi as u64) << 32) | (entry.addr_lo as u64);
                        if (entry.vec_ctrl & 1) == 0 && addr != 0 {
                            g.msix_pba &= !bit;
                            pending_to_send.push((addr, entry.msg_data));
                        }
                    }
                }
            }
            drop(g);
            for (addr, data) in pending_to_send {
                self.irq.send_msi(addr, data);
            }
        }
    }

    fn signal_queue_irq(&self, q_idx: usize) {
        enum IrqAction {
            Msi(u64, u32),
            LegacySpi,
            None,
        }

        let action = {
            let mut g = self.inner.lock();
            if g.msix_enabled {
                let vec = g.queues.get(q_idx).map(|q| q.msix_vector).unwrap_or(0xffff);
                if (vec as usize) < self.msix_vectors {
                    let entry = g.msix_table[vec as usize];
                    let addr = ((entry.addr_hi as u64) << 32) | (entry.addr_lo as u64);
                    if !g.msix_func_mask && (entry.vec_ctrl & 1) == 0 && addr != 0 {
                        g.msix_pba &= !(1u64 << vec);
                        IrqAction::Msi(addr, entry.msg_data)
                    } else {
                        // Record pending bit in PBA so unmasking delivers the deferred MSI.
                        g.msix_pba |= 1u64 << vec;
                        IrqAction::None
                    }
                } else {
                    IrqAction::None
                }
            } else {
                g.isr_status |= 1;
                IrqAction::LegacySpi
            }
        };

        match action {
            IrqAction::Msi(addr, data) => self.irq.send_msi(addr, data),
            IrqAction::LegacySpi => self.irq.set_spi(self.spi_intid, true),
            IrqAction::None => {}
        }
    }

    /// Process all newly available descriptor chains on queue `q_idx`.
    /// Returns the number of chains completed.
    pub fn process_queue(&self, q_idx: usize) -> usize {
        let Some(q_lock) = self.queue_locks.get(q_idx) else {
            return 0;
        };
        let _q_guard = q_lock.lock();
        let mut completed = 0usize;
        loop {
            let (q_size, desc_addr, avail_addr, used_addr, last_avail) = {
                let g = self.inner.lock();
                let Some(q) = g.queues.get(q_idx) else {
                    return completed;
                };
                if !q.ready || q.size == 0 {
                    return completed;
                }
                (q.size, q.desc_addr, q.avail_addr, q.used_addr, q.last_avail_idx)
            };

            let Ok(avail_idx) = self.mem.read_u16(avail_addr + 2) else {
                break;
            };
            if last_avail == avail_idx {
                break;
            }

            let ring_slot = (last_avail % q_size) as u64;
            let Ok(head_desc) = self.mem.read_u16(avail_addr + 4 + ring_slot * 2) else {
                break;
            };

            // Walk descriptor chain (with VirtIO 1.0+ indirect descriptor table expansion)
            let mut chain = Vec::with_capacity(8);
            let mut cur = head_desc;
            let mut ok = true;
            for _ in 0..q_size {
                if cur >= q_size {
                    ok = false;
                    break;
                }
                let d_base = desc_addr + (cur as u64) * 16;
                let (Ok(addr), Ok(len), Ok(flags), Ok(next)) = (
                    self.mem.read_u64(d_base),
                    self.mem.read_u32(d_base + 8),
                    self.mem.read_u16(d_base + 12),
                    self.mem.read_u16(d_base + 14),
                ) else {
                    ok = false;
                    break;
                };
                if (flags & VRING_DESC_F_INDIRECT) != 0 {
                    if len < 16 || (len % 16) != 0 {
                        ok = false;
                        break;
                    }
                    let ind_count = (len / 16).min(4096);
                    let mut ic: u32 = 0;
                    for _ in 0..ind_count {
                        if ic >= ind_count {
                            ok = false;
                            break;
                        }
                        let ind_base = addr + (ic as u64) * 16;
                        let (Ok(i_addr), Ok(i_len), Ok(i_flags), Ok(i_next)) = (
                            self.mem.read_u64(ind_base),
                            self.mem.read_u32(ind_base + 8),
                            self.mem.read_u16(ind_base + 12),
                            self.mem.read_u16(ind_base + 14),
                        ) else {
                            ok = false;
                            break;
                        };
                        if (i_flags & VRING_DESC_F_INDIRECT) != 0 {
                            // Spec forbids nested indirect descriptors.
                            ok = false;
                            break;
                        }
                        chain.push(Descriptor {
                            addr: i_addr,
                            len: i_len,
                            flags: i_flags,
                        });
                        if (i_flags & VRING_DESC_F_NEXT) != 0 {
                            ic = i_next as u32;
                        } else {
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                } else {
                    chain.push(Descriptor { addr, len, flags });
                }
                if (flags & VRING_DESC_F_NEXT) != 0 {
                    cur = next;
                } else {
                    break;
                }
            }
            if !ok || chain.is_empty() {
                break;
            }

            let Some(written) = self.backend.process_chain(q_idx, &chain, self.mem.as_ref()) else {
                // Backend deferred this chain (e.g. empty async RX queue) — leave last_avail untouched!
                break;
            };

            // Push used ring entry
            let Ok(used_idx) = self.mem.read_u16(used_addr + 2) else {
                break;
            };
            let used_slot = (used_idx % q_size) as u64;
            let elem_addr = used_addr + 4 + used_slot * 8;
            let _ = self.mem.write_u32(elem_addr, head_desc as u32);
            let _ = self.mem.write_u32(elem_addr + 4, written);
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            let _ = self.mem.write_u16(used_addr + 2, used_idx.wrapping_add(1));

            {
                let mut g = self.inner.lock();
                if let Some(q) = g.queues.get_mut(q_idx) {
                    q.last_avail_idx = last_avail.wrapping_add(1);
                }
            }
            completed += 1;
        }

        if completed > 0 {
            self.signal_queue_irq(q_idx);
        }
        completed
    }

    /// Pump queue 0 (RX) for async devices like `virtio-net` / `virtio-vsock`.
    pub fn pump_rx(&self) -> usize {
        self.process_queue(0)
    }

    pub fn save_state(&self) -> VirtioPciSnapshot {
        let g = self.inner.lock();
        VirtioPciSnapshot {
            dev_index: self.dev_index,
            bar0_base: g.bar0_base,
            status: g.status,
            driver_features: g.driver_features,
            queue_select: g.queue_select,
            msix_enabled: g.msix_enabled,
            msix_func_mask: g.msix_func_mask,
            msix_pba: g.msix_pba,
            msix_table: g.msix_table.to_vec(),
            queues: g.queues.clone(),
        }
    }

    pub fn restore_state(&self, snap: &VirtioPciSnapshot) {
        let mut g = self.inner.lock();
        if snap.bar0_base != 0 {
            g.bar0_base = snap.bar0_base;
            let bar0_lo = ((snap.bar0_base as u32) & !0xf) | 0x4;
            let bar0_hi = (snap.bar0_base >> 32) as u32;
            g.config_space[0x10..0x14].copy_from_slice(&bar0_lo.to_le_bytes());
            g.config_space[0x14..0x18].copy_from_slice(&bar0_hi.to_le_bytes());
            // Keep PCI Command register consistent (Memory Space + Bus Master enabled)
            g.config_space[0x04] |= 0x06;
        }
        g.status = snap.status;
        g.driver_features = snap.driver_features;
        g.queue_select = snap.queue_select;
        g.msix_enabled = snap.msix_enabled;
        g.msix_func_mask = snap.msix_func_mask;
        g.msix_pba = snap.msix_pba;
        let cap_off = g.msix_cap_off;
        let mut msg_ctrl = u16::from_le_bytes([g.config_space[cap_off + 2], g.config_space[cap_off + 3]]);
        if snap.msix_enabled {
            msg_ctrl |= 0x8000;
        } else {
            msg_ctrl &= !0x8000;
        }
        if snap.msix_func_mask {
            msg_ctrl |= 0x4000;
        } else {
            msg_ctrl &= !0x4000;
        }
        g.config_space[cap_off + 2..cap_off + 4].copy_from_slice(&msg_ctrl.to_le_bytes());
        for (dst, src) in g.msix_table.iter_mut().zip(snap.msix_table.iter()) {
            *dst = *src;
        }
        g.queues = snap.queues.clone();
        let driver_ok = (snap.status & 4) != 0;
        drop(g);
        if driver_ok {
            self.backend.on_restore_active();
        }
    }

    fn read_common_bytes(&self, g: &VirtioPciInner) -> [u8; 64] {
        let mut buf = [0u8; 64];
        let f = self.backend.device_features() | VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC;
        let dev_f = if g.device_feature_select == 0 {
            f as u32
        } else {
            (f >> 32) as u32
        };
        let drv_f = if g.driver_feature_select == 0 {
            g.driver_features as u32
        } else {
            (g.driver_features >> 32) as u32
        };
        let q = g.queues.get(g.queue_select as usize);

        buf[0x00..0x04].copy_from_slice(&g.device_feature_select.to_le_bytes());
        buf[0x04..0x08].copy_from_slice(&dev_f.to_le_bytes());
        buf[0x08..0x0c].copy_from_slice(&g.driver_feature_select.to_le_bytes());
        buf[0x0c..0x10].copy_from_slice(&drv_f.to_le_bytes());
        buf[0x10..0x12].copy_from_slice(&g.msix_config_vector.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&(g.queues.len() as u16).to_le_bytes());
        buf[0x14] = g.status;
        buf[0x15] = g.config_generation;
        buf[0x16..0x18].copy_from_slice(&g.queue_select.to_le_bytes());
        buf[0x18..0x1a].copy_from_slice(&q.map(|x| x.size).unwrap_or(0).to_le_bytes());
        buf[0x1a..0x1c].copy_from_slice(&q.map(|x| x.msix_vector).unwrap_or(0xffff).to_le_bytes());
        buf[0x1c..0x1e].copy_from_slice(&q.map(|x| u16::from(x.ready)).unwrap_or(0).to_le_bytes());
        buf[0x1e..0x20].copy_from_slice(&g.queue_select.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&q.map(|x| x.desc_addr).unwrap_or(0).to_le_bytes());
        buf[0x28..0x30].copy_from_slice(&q.map(|x| x.avail_addr).unwrap_or(0).to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&q.map(|x| x.used_addr).unwrap_or(0).to_le_bytes());
        buf
    }
}

impl MmioDevice for VirtioPciDevice {
    fn name(&self) -> &'static str {
        "virtio-pci-bar0"
    }

    fn read(&self, offset: u64, size: u8) -> u64 {
        if offset < Self::ISR_OFF as u64 {
            let g = self.inner.lock();
            let buf = self.read_common_bytes(&g);
            let off = offset as usize;
            let mut v = 0u64;
            for i in 0..size as usize {
                if off + i < buf.len() {
                    v |= (buf[off + i] as u64) << (i * 8);
                }
            }
            v
        } else if offset < Self::NOTIFY_OFF as u64 {
            let mut g = self.inner.lock();
            let v = g.isr_status as u64;
            g.isr_status = 0;
            drop(g);
            self.irq.set_spi(self.spi_intid, false);
            v
        } else if offset >= Self::DEVICE_OFF as u64 && offset < Self::MSIX_TABLE_OFF as u64 {
            self.backend.read_config(offset - Self::DEVICE_OFF as u64, size)
        } else if offset >= Self::MSIX_TABLE_OFF as u64 && offset < Self::MSIX_PBA_OFF as u64 {
            let rel = (offset - Self::MSIX_TABLE_OFF as u64) as usize;
            let idx = rel / 16;
            let field = rel % 16;
            let g = self.inner.lock();
            if idx >= self.msix_vectors {
                return 0;
            }
            let e = g.msix_table[idx];
            match field {
                0x0 => e.addr_lo as u64,
                0x4 => e.addr_hi as u64,
                0x8 => e.msg_data as u64,
                0xc => e.vec_ctrl as u64,
                _ => 0,
            }
        } else if offset >= Self::MSIX_PBA_OFF as u64 && offset < (Self::MSIX_PBA_OFF as u64 + 0x1000) {
            let rel = offset - Self::MSIX_PBA_OFF as u64;
            let pba = self.inner.lock().msix_pba;
            match rel {
                0 => {
                    if size == 8 {
                        pba
                    } else {
                        pba & 0xffff_ffff
                    }
                }
                4 => (pba >> 32) & 0xffff_ffff,
                _ => 0,
            }
        } else {
            0
        }
    }

    fn write(&self, offset: u64, size: u8, value: u64) {
        if offset < Self::ISR_OFF as u64 {
            let mut did_reset = false;
            let mut became_driver_ok = false;
            {
                let mut g = self.inner.lock();
                let qsel = g.queue_select as usize;
                match offset {
                    0x00 => g.device_feature_select = value as u32,
                    0x08 => g.driver_feature_select = value as u32,
                    0x0c => {
                        if g.driver_feature_select == 0 {
                            g.driver_features =
                                (g.driver_features & 0xffff_ffff_0000_0000) | (value & 0xffff_ffff);
                        } else {
                            g.driver_features = (g.driver_features & 0x0000_0000_ffff_ffff)
                                | ((value & 0xffff_ffff) << 32);
                        }
                    }
                    0x10 => g.msix_config_vector = value as u16,
                    0x14 => {
                        let prev_ok = (g.status & 4) != 0;
                        g.status = value as u8;
                        if size == 4 {
                            g.queue_select = (value >> 16) as u16;
                        }
                        if g.status == 0 {
                            g.isr_status = 0;
                            g.msix_pba = 0;
                            for q in &mut g.queues {
                                q.ready = false;
                                q.size = q.max_size;
                                q.last_avail_idx = 0;
                            }
                            did_reset = true;
                        } else if !prev_ok && (g.status & 4) != 0 {
                            became_driver_ok = true;
                        }
                    }
                    0x16 => g.queue_select = value as u16,
                    0x18 => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            q.size = (value as u16).min(q.max_size);
                            if size == 4 {
                                q.msix_vector = (value >> 16) as u16;
                            }
                        }
                    }
                    0x1a => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            q.msix_vector = value as u16;
                        }
                    }
                    0x1c => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            q.ready = (value & 1) != 0;
                        }
                    }
                    0x20 => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            if size == 8 {
                                q.desc_addr = value;
                            } else {
                                q.desc_addr = (q.desc_addr & 0xffff_ffff_0000_0000) | (value & 0xffff_ffff);
                            }
                        }
                    }
                    0x24 => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            q.desc_addr = (q.desc_addr & 0x0000_0000_ffff_ffff) | ((value & 0xffff_ffff) << 32);
                        }
                    }
                    0x28 => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            if size == 8 {
                                q.avail_addr = value;
                            } else {
                                q.avail_addr = (q.avail_addr & 0xffff_ffff_0000_0000) | (value & 0xffff_ffff);
                            }
                        }
                    }
                    0x2c => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            q.avail_addr = (q.avail_addr & 0x0000_0000_ffff_ffff) | ((value & 0xffff_ffff) << 32);
                        }
                    }
                    0x30 => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            if size == 8 {
                                q.used_addr = value;
                            } else {
                                q.used_addr = (q.used_addr & 0xffff_ffff_0000_0000) | (value & 0xffff_ffff);
                            }
                        }
                    }
                    0x34 => {
                        if let Some(q) = g.queues.get_mut(qsel) {
                            q.used_addr = (q.used_addr & 0x0000_0000_ffff_ffff) | ((value & 0xffff_ffff) << 32);
                        }
                    }
                    _ => {}
                }
            }
            if did_reset {
                self.backend.on_reset();
            } else if became_driver_ok {
                self.process_queue(0);
            }
        } else if offset >= Self::NOTIFY_OFF as u64 && offset < Self::DEVICE_OFF as u64 {
            let q_idx = ((offset - Self::NOTIFY_OFF as u64) / 4) as usize;
            self.process_queue(q_idx);
        } else if offset >= Self::DEVICE_OFF as u64 && offset < Self::MSIX_TABLE_OFF as u64 {
            self.backend
                .write_config(offset - Self::DEVICE_OFF as u64, size, value);
        } else if offset >= Self::MSIX_TABLE_OFF as u64 && offset < Self::MSIX_PBA_OFF as u64 {
            let rel = (offset - Self::MSIX_TABLE_OFF as u64) as usize;
            let idx = rel / 16;
            let field = rel % 16;
            let mut pending_msi = None;
            {
                let mut g = self.inner.lock();
                if idx < self.msix_vectors {
                    let e = &mut g.msix_table[idx];
                    match field {
                        0x0 => {
                            if size == 8 {
                                e.addr_lo = value as u32;
                                e.addr_hi = (value >> 32) as u32;
                            } else {
                                e.addr_lo = value as u32;
                            }
                        }
                        0x4 => e.addr_hi = value as u32,
                        0x8 => e.msg_data = value as u32,
                        0xc => e.vec_ctrl = value as u32,
                        _ => {}
                    }
                    let entry = g.msix_table[idx];
                    let bit = 1u64 << idx;
                    let addr = ((entry.addr_hi as u64) << 32) | (entry.addr_lo as u64);
                    if g.msix_enabled
                        && !g.msix_func_mask
                        && (entry.vec_ctrl & 1) == 0
                        && addr != 0
                        && (g.msix_pba & bit) != 0
                    {
                        g.msix_pba &= !bit;
                        pending_msi = Some((addr, entry.msg_data));
                    }
                }
            }
            if let Some((addr, data)) = pending_msi {
                self.irq.send_msi(addr, data);
            }
        }
    }
}

/// PCIe ECAM configuration space (`0x4000_0000`, 256 MiB).
pub struct PciEcam {
    host_bridge_cfg: [u8; 256],
    devices: Vec<Arc<VirtioPciDevice>>,
}

impl PciEcam {
    pub fn new(devices: Vec<Arc<VirtioPciDevice>>) -> Self {
        let mut hb = [0u8; 256];
        // Generic PCIe Host Bridge (QEMU/RedHat 1b36:0008, class 0x060000)
        hb[0x00..0x02].copy_from_slice(&0x1b36u16.to_le_bytes());
        hb[0x02..0x04].copy_from_slice(&0x0008u16.to_le_bytes());
        hb[0x04..0x06].copy_from_slice(&0x0006u16.to_le_bytes());
        hb[0x08..0x0c].copy_from_slice(&0x0600_0000u32.to_le_bytes());
        Self {
            host_bridge_cfg: hb,
            devices,
        }
    }

    fn read_host_bridge(&self, reg: u64, size: u8) -> u64 {
        let off = reg as usize;
        if off >= self.host_bridge_cfg.len() {
            return 0;
        }
        let mut v = 0u64;
        for i in 0..size as usize {
            if off + i < self.host_bridge_cfg.len() {
                v |= (self.host_bridge_cfg[off + i] as u64) << (i * 8);
            }
        }
        v
    }
}

impl MmioDevice for PciEcam {
    fn name(&self) -> &'static str {
        "pcie-ecam"
    }

    fn read(&self, offset: u64, size: u8) -> u64 {
        let bus = ((offset >> 20) & 0xff) as u8;
        let dev = ((offset >> 15) & 0x1f) as u8;
        let func = ((offset >> 12) & 0x7) as u8;
        let reg = offset & 0xfff;
        if bus == 0 && dev == 0 && func == 0 {
            return self.read_host_bridge(reg, size);
        }
        if bus == 0 && func == 0 {
            if let Some(d) = self.devices.iter().find(|d| d.dev_index == dev) {
                return d.config_read(reg, size);
            }
        }
        // Unpopulated slot -> all 1s
        match size {
            1 => 0xff,
            2 => 0xffff,
            4 => 0xffff_ffff,
            _ => u64::MAX,
        }
    }

    fn write(&self, offset: u64, size: u8, value: u64) {
        let bus = ((offset >> 20) & 0xff) as u8;
        let dev = ((offset >> 15) & 0x1f) as u8;
        let func = ((offset >> 12) & 0x7) as u8;
        let reg = offset & 0xfff;
        if bus == 0 && func == 0 {
            if let Some(d) = self.devices.iter().find(|d| d.dev_index == dev) {
                d.config_write(reg, size, value);
            }
        }
    }
}

/// Dynamic PCIe MMIO window (`0x5000_0000..0x1_0000_0000`).
/// Automatically dispatches to whichever `VirtioPciDevice`'s current programmed BAR0 matches!
pub struct PciMmioWindow {
    window_base: u64,
    devices: Vec<Arc<VirtioPciDevice>>,
}

impl PciMmioWindow {
    pub fn new(window_base: u64, devices: Vec<Arc<VirtioPciDevice>>) -> Self {
        Self {
            window_base,
            devices,
        }
    }

    fn resolve(&self, offset: u64) -> Option<(&Arc<VirtioPciDevice>, u64)> {
        let gpa = self.window_base + offset;
        for d in &self.devices {
            let base = d.current_bar0_base();
            if base != 0 && gpa >= base && gpa < base + d.bar0_size {
                return Some((d, gpa - base));
            }
        }
        None
    }
}

impl MmioDevice for PciMmioWindow {
    fn name(&self) -> &'static str {
        "pcie-mmio-window"
    }

    fn read(&self, offset: u64, size: u8) -> u64 {
        if let Some((dev, rel)) = self.resolve(offset) {
            dev.read(rel, size)
        } else {
            0
        }
    }

    fn write(&self, offset: u64, size: u8, value: u64) {
        if let Some((dev, rel)) = self.resolve(offset) {
            dev.write(rel, size, value);
        }
    }
}

// ============================================================================
// Concrete Virtio Backends
// ============================================================================

/// Apple `vmapple` `virtio-blk` variant tag (`1 = root`, `2 = aux`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppleBlkVariant {
    Root,
    Aux,
}

/// Distinguishes `vmapple-virtio-blk-pci` (Root/Aux boot disks) from standard VirtIO 1.1 data disks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkDeviceKind {
    Apple(AppleBlkVariant),
    Standard { read_only: bool },
}

pub struct VirtioBlkBackend {
    disk: Arc<dyn BlockBackend>,
    kind: BlkDeviceKind,
    serial: String,
}

impl VirtioBlkBackend {
    /// Create an Apple `vmapple-virtio-blk` device (Root or Aux boot volume).
    pub fn new(
        disk: Arc<dyn BlockBackend>,
        variant: AppleBlkVariant,
        serial: impl Into<String>,
    ) -> Self {
        Self {
            disk,
            kind: BlkDeviceKind::Apple(variant),
            serial: serial.into(),
        }
    }

    /// Create a standard VirtIO 1.1 `virtio-blk` data disk (`0x1af4:0x1042`).
    pub fn new_standard(
        disk: Arc<dyn BlockBackend>,
        serial: impl Into<String>,
        read_only: bool,
    ) -> Self {
        let effective_ro = read_only || disk.is_read_only();
        Self {
            disk,
            kind: BlkDeviceKind::Standard {
                read_only: effective_ro,
            },
            serial: serial.into(),
        }
    }

    pub fn is_read_only(&self) -> bool {
        match self.kind {
            BlkDeviceKind::Apple(_) => self.disk.is_read_only(),
            BlkDeviceKind::Standard { read_only } => read_only || self.disk.is_read_only(),
        }
    }

    pub fn serial(&self) -> &str {
        &self.serial
    }
}

impl VirtioBackend for VirtioBlkBackend {
    fn pci_vendor_id(&self) -> u16 {
        match self.kind {
            BlkDeviceKind::Apple(_) => PCI_VENDOR_APPLE,
            BlkDeviceKind::Standard { .. } => PCI_VENDOR_REDHAT,
        }
    }
    fn pci_device_id(&self) -> u16 {
        match self.kind {
            BlkDeviceKind::Apple(_) => VIRTIO_PCI_DEVICE_APPLE_BLK,
            BlkDeviceKind::Standard { .. } => VIRTIO_PCI_DEVICE_BLK,
        }
    }
    fn pci_class_code(&self) -> u32 {
        0x0100_0000 // PCI_CLASS_STORAGE_SCSI (required by AppleVirtIOBlockStorageDevice!)
    }
    fn pci_subsystem_vendor_id(&self) -> u16 {
        match self.kind {
            BlkDeviceKind::Apple(_) => PCI_VENDOR_APPLE,
            BlkDeviceKind::Standard { .. } => PCI_VENDOR_REDHAT,
        }
    }
    fn pci_subsystem_device_id(&self) -> u16 {
        match self.kind {
            BlkDeviceKind::Apple(_) => VIRTIO_BLK_APPLE_SUBSYS_ID,
            BlkDeviceKind::Standard { .. } => 0x0002,
        }
    }
    fn apple_vendor_cap(&self) -> Option<[u8; 14]> {
        let variant = match self.kind {
            BlkDeviceKind::Apple(v) => v,
            BlkDeviceKind::Standard { .. } => return None,
        };
        let mut cap = [0u8; 14];
        cap[0] = 0x09; // PCI_CAP_ID_VNDR
        cap[1] = 0x00; // patched by VirtioPciDevice::new
        cap[2] = 14;
        cap[3] = 0x09; // Apple cfg_type = 9
        cap[4..6].copy_from_slice(&PCI_VENDOR_APPLE.to_le_bytes());
        cap[6] = match variant {
            AppleBlkVariant::Root => 1,
            AppleBlkVariant::Aux => 2,
        };
        Some(cap)
    }
    fn device_features(&self) -> u64 {
        let base = VIRTIO_BLK_F_SIZE_MAX
            | VIRTIO_BLK_F_SEG_MAX
            | VIRTIO_BLK_F_BLK_SIZE
            | VIRTIO_BLK_F_FLUSH;
        match self.kind {
            BlkDeviceKind::Apple(_) => base | VIRTIO_BLK_F_ZONED,
            BlkDeviceKind::Standard { read_only } => {
                if read_only || self.disk.is_read_only() {
                    base | VIRTIO_BLK_F_RO
                } else {
                    base | VIRTIO_BLK_F_DISCARD | VIRTIO_BLK_F_WRITE_ZEROES
                }
            }
        }
    }
    fn num_queues(&self) -> usize {
        1
    }
    fn read_config(&self, offset: u64, size: u8) -> u64 {
        let sectors = self.disk.capacity_bytes() / 512;
        let blk_size = self.disk.sector_size();
        let mut cfg = [0u8; 96];
        cfg[0x00..0x08].copy_from_slice(&sectors.to_le_bytes());
        cfg[0x08..0x0c].copy_from_slice(&(4 * 1024 * 1024u32).to_le_bytes()); // size_max
        cfg[0x0c..0x10].copy_from_slice(&128u32.to_le_bytes()); // seg_max
        cfg[0x14..0x18].copy_from_slice(&blk_size.to_le_bytes());
        match self.kind {
            BlkDeviceKind::Apple(variant) => {
                // CRITICAL (QEMU hw/vmapple/virtio-blk.c):
                // Apple hijacks `virtio_blk_config.max_secure_erase_sectors` at byte offset 0x3C (60)
                // to distinguish Root (1) vs Aux (2) volumes!
                let apple_type: u32 = match variant {
                    AppleBlkVariant::Root => 1,
                    AppleBlkVariant::Aux => 2,
                };
                cfg[0x3c..0x40].copy_from_slice(&apple_type.to_le_bytes());
            }
            BlkDeviceKind::Standard { read_only } => {
                if !read_only && !self.disk.is_read_only() {
                    // Standard VirtIO 1.1 discard + write_zeroes geometry
                    cfg[0x24..0x28].copy_from_slice(&32768u32.to_le_bytes()); // max_discard_sectors (16 MiB)
                    cfg[0x28..0x2c].copy_from_slice(&16u32.to_le_bytes()); // max_discard_seg
                    cfg[0x2c..0x30].copy_from_slice(&8u32.to_le_bytes()); // discard_sector_alignment (4 KiB)
                    cfg[0x30..0x34].copy_from_slice(&32768u32.to_le_bytes()); // max_write_zeroes_sectors
                    cfg[0x34..0x38].copy_from_slice(&16u32.to_le_bytes()); // max_write_zeroes_seg
                    cfg[0x38] = 1; // write_zeroes_may_unmap
                }
            }
        }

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
        _q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        if chain.len() < 2 {
            return Some(0);
        }
        let Ok(req_type) = mem.read_u32(chain[0].addr) else {
            return Some(0);
        };
        let Ok(sector) = mem.read_u64(chain[0].addr + 8) else {
            return Some(0);
        };
        let status_desc = chain[chain.len() - 1];
        let data_descs = &chain[1..chain.len() - 1];
        let mut written = 0u32;
        let ro = self.is_read_only();

        let status: u8 = match req_type {
            0 => {
                // VIRTIO_BLK_T_IN (read)
                let mut byte_off = sector.saturating_mul(512);
                let mut ok = true;
                for d in data_descs {
                    let mut buf = vec![0u8; d.len as usize];
                    if self.disk.read_at(byte_off, &mut buf).is_err()
                        || mem.write_bytes(d.addr, &buf).is_err()
                    {
                        ok = false;
                        break;
                    }
                    byte_off += d.len as u64;
                    written += d.len;
                }
                if ok { 0 } else { 1 }
            }
            1 => {
                // VIRTIO_BLK_T_OUT (write)
                if ro {
                    1 // VIRTIO_BLK_S_IOERR
                } else {
                    let mut byte_off = sector.saturating_mul(512);
                    let mut ok = true;
                    for d in data_descs {
                        let mut buf = vec![0u8; d.len as usize];
                        if mem.read_bytes(d.addr, &mut buf).is_err()
                            || self.disk.write_at(byte_off, &buf).is_err()
                        {
                            ok = false;
                            break;
                        }
                        byte_off += d.len as u64;
                    }
                    if ok { 0 } else { 1 }
                }
            }
            4 => {
                // VIRTIO_BLK_T_FLUSH
                if self.disk.flush().is_ok() { 0 } else { 1 }
            }
            8 => {
                // VIRTIO_BLK_T_GET_ID
                if let Some(d) = data_descs.first() {
                    let id_bytes = self.serial.as_bytes();
                    let n = id_bytes.len().min(d.len as usize).min(20);
                    let _ = mem.write_bytes(d.addr, &id_bytes[..n]);
                    written += n as u32;
                }
                0
            }
            11 | 13 => {
                // VIRTIO_BLK_T_DISCARD (11) / VIRTIO_BLK_T_WRITE_ZEROES (13)
                if ro {
                    1
                } else {
                    let mut ok = true;
                    for d in data_descs {
                        if d.len % 16 != 0 {
                            ok = false;
                            break;
                        }
                        let mut segs = vec![0u8; d.len as usize];
                        if mem.read_bytes(d.addr, &mut segs).is_err() {
                            ok = false;
                            break;
                        }
                        for chunk in segs.chunks_exact(16) {
                            let seg_sector = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                            let num_sectors = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
                            let byte_off = seg_sector.saturating_mul(512);
                            let byte_len = (num_sectors as usize).saturating_mul(512);
                            let res = if req_type == 11 {
                                self.disk.discard(byte_off, byte_len)
                            } else {
                                self.disk.write_zeroes(byte_off, byte_len)
                            };
                            if res.is_err() {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            break;
                        }
                    }
                    if ok { 0 } else { 1 }
                }
            }
            VIRTIO_BLK_T_APPLE_BARRIER => {
                // Apple vmapple barrier command: flush & return OK
                let _ = self.disk.flush();
                0
            }
            _ => 2, // UNSUPP
        };

        let _ = mem.write_bytes(status_desc.addr, &[status]);
        Some(written + 1)
    }
}

/// `virtio-net` backend — strictly omits `VIRTIO_NET_F_CTRL_VQ` for macOS compatibility.
pub struct VirtioNetBackend {
    mac: [u8; 6],
    channel: Arc<dyn NetFrameChannel>,
}

impl VirtioNetBackend {
    pub fn new(mac: [u8; 6], channel: Arc<dyn NetFrameChannel>) -> Self {
        Self { mac, channel }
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
        debug_assert_eq!(features & VIRTIO_NET_F_CTRL_VQ, 0);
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
                tracing::trace!(len = full.len() - NET_HDR_LEN, "virtio-net TX frame from guest");
                self.channel.send_from_guest(&full[NET_HDR_LEN..]);
            }
            Some(0)
        } else {
            // RX: host smoltcp NAT -> guest
            // Return None if no frame is available so guest RX descriptor stays posted!
            let frame = self.channel.recv_for_guest()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::NullIrqSink;

    struct VecMem(Mutex<Vec<u8>>);

    impl GuestMemory for VecMem {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            let g = self.0.lock();
            let off = gpa as usize;
            dst.copy_from_slice(&g[off..off + dst.len()]);
            Ok(())
        }
        fn write_bytes(&self, gpa: u64, src: &[u8]) -> anyhow::Result<()> {
            let mut g = self.0.lock();
            let off = gpa as usize;
            g[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    struct CaptureBackend {
        seen: Mutex<Vec<Vec<(u64, u32, u16)>>>,
    }

    impl VirtioBackend for CaptureBackend {
        fn pci_device_id(&self) -> u16 {
            VIRTIO_PCI_DEVICE_BLK
        }
        fn pci_class_code(&self) -> u32 {
            0x0100_0000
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
            _mem: &dyn GuestMemory,
        ) -> Option<u32> {
            let flat: Vec<_> = chain.iter().map(|d| (d.addr, d.len, d.flags)).collect();
            let total: u32 = chain.iter().map(|d| d.len).sum();
            self.seen.lock().push(flat);
            Some(total)
        }
    }

    #[test]
    fn virtio_indirect_descriptor_chain_expands() {
        let mem = Arc::new(VecMem(Mutex::new(vec![0u8; 64 * 1024])));
        let backend = Arc::new(CaptureBackend {
            seen: Mutex::new(Vec::new()),
        });
        let dev = VirtioPciDevice::new(
            0,
            0x5000_0000,
            backend.clone(),
            mem.clone(),
            Arc::new(NullIrqSink),
            40,
        );

        // Verify VIRTIO_RING_F_INDIRECT_DESC (bit 28) is advertised in feature word 0
        dev.write(0x00, 4, 0);
        let feat0 = dev.read(0x04, 4);
        assert_ne!(
            feat0 & (VIRTIO_RING_F_INDIRECT_DESC as u32 as u64),
            0,
            "VIRTIO_RING_F_INDIRECT_DESC must be offered"
        );

        // Configure queue 0: desc=0x1000, avail=0x2000, used=0x3000, indirect table=0x4000
        let desc_addr = 0x1000u64;
        let avail_addr = 0x2000u64;
        let used_addr = 0x3000u64;
        let ind_addr = 0x4000u64;

        dev.write(0x16, 2, 0); // queue_select = 0
        dev.write(0x18, 2, 16); // queue_size = 16
        dev.write(0x20, 8, desc_addr);
        dev.write(0x28, 8, avail_addr);
        dev.write(0x30, 8, used_addr);
        dev.write(0x1c, 2, 1); // queue_ready = 1

        // Populate 3-entry indirect table at 0x4000
        let write_desc = |base: u64, idx: u64, addr: u64, len: u32, flags: u16, next: u16| {
            let off = base + idx * 16;
            mem.write_bytes(off, &addr.to_le_bytes()).unwrap();
            mem.write_bytes(off + 8, &len.to_le_bytes()).unwrap();
            mem.write_bytes(off + 12, &flags.to_le_bytes()).unwrap();
            mem.write_bytes(off + 14, &next.to_le_bytes()).unwrap();
        };
        write_desc(ind_addr, 0, 0x8000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(ind_addr, 1, 0x9000, 4096, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE, 2);
        write_desc(ind_addr, 2, 0xa000, 1, VRING_DESC_F_WRITE, 0);

        // Main ring slot 5 points to indirect table (3 * 16 = 48 bytes)
        write_desc(desc_addr, 5, ind_addr, 48, VRING_DESC_F_INDIRECT, 0);
        // Avail ring: ring[0] = 5, avail.idx = 1
        mem.write_bytes(avail_addr + 4, &5u16.to_le_bytes()).unwrap();
        mem.write_bytes(avail_addr + 2, &1u16.to_le_bytes()).unwrap();

        assert_eq!(dev.process_queue(0), 1);

        let seen = backend.seen.lock();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            vec![
                (0x8000, 16, VRING_DESC_F_NEXT),
                (0x9000, 4096, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE),
                (0xa000, 1, VRING_DESC_F_WRITE),
            ]
        );
        // Used ring records main head descriptor 5 and written length 4113
        assert_eq!(mem.read_u16(used_addr + 2).unwrap(), 1);
        assert_eq!(mem.read_u32(used_addr + 4).unwrap(), 5);
        assert_eq!(mem.read_u32(used_addr + 8).unwrap(), 16 + 4096 + 1);
    }

    struct RecordingIrqSink {
        msis: Mutex<Vec<(u64, u32)>>,
        spis: Mutex<Vec<(u32, bool)>>,
    }

    impl RecordingIrqSink {
        fn new() -> Self {
            Self {
                msis: Mutex::new(Vec::new()),
                spis: Mutex::new(Vec::new()),
            }
        }
    }

    impl IrqSink for RecordingIrqSink {
        fn set_spi(&self, intid: u32, high: bool) {
            self.spis.lock().push((intid, high));
        }
        fn send_msi(&self, addr: u64, data: u32) {
            self.msis.lock().push((addr, data));
        }
    }

    #[test]
    fn virtio_msix_table_right_sized_and_pba_delivers_on_unmask() {
        let mem = Arc::new(VecMem(Mutex::new(vec![0u8; 64 * 1024])));
        let backend = Arc::new(CaptureBackend {
            seen: Mutex::new(Vec::new()),
        });
        let irq = Arc::new(RecordingIrqSink::new());
        let dev = VirtioPciDevice::new(
            4,
            0x5000_0000,
            backend.clone(),
            mem.clone(),
            irq.clone(),
            68,
        );

        // 1-queue device advertises 4 MSI-X vectors (table_size - 1 == 3), not 16.
        let msix_off = dev.inner.lock().msix_cap_off as u64;
        let msg_ctrl = dev.config_read(msix_off + 2, 2) as u16;
        assert_eq!(msg_ctrl & 0x07ff, 3, "1-queue device should advertise 4 MSI-X vectors");

        // Program vector 1 in MSI-X table, keeping it masked (vec_ctrl = 1).
        let vec_base = VirtioPciDevice::MSIX_TABLE_OFF as u64 + 16;
        dev.write(vec_base + 0x0, 4, 0x1fff_0040);
        dev.write(vec_base + 0x4, 4, 0);
        dev.write(vec_base + 0x8, 4, 0x55);
        dev.write(vec_base + 0xc, 4, 1); // masked

        // Enable MSI-X (bit 15) and bind queue 0 to vector 1.
        dev.config_write(msix_off + 2, 2, 1 << 15);
        let msg_ctrl_after = dev.config_read(msix_off + 2, 2) as u16;
        assert_eq!(msg_ctrl_after & 0x07ff, 3, "table_size - 1 must remain 3 after control write");
        assert_ne!(msg_ctrl_after & (1 << 15), 0);

        dev.write(0x16, 2, 0); // queue_select = 0
        dev.write(0x1a, 2, 1); // queue_msix_vector = 1

        // Signal while vector 1 is masked -> latched in PBA bit 1, not delivered yet.
        dev.signal_queue_irq(0);
        assert!(irq.msis.lock().is_empty());
        assert!(irq.spis.lock().is_empty());
        assert_eq!(dev.read(VirtioPciDevice::MSIX_PBA_OFF as u64, 4), 1 << 1);

        // Unmask vector 1 -> PBA clears and MSI fires immediately.
        dev.write(vec_base + 0xc, 4, 0);
        assert_eq!(dev.read(VirtioPciDevice::MSIX_PBA_OFF as u64, 4), 0);
        assert_eq!(*irq.msis.lock(), vec![(0x1fff_0040, 0x55)]);

        // Function-level mask (bit 14): signal latches in PBA, clearing bit 14 flushes it.
        dev.config_write(msix_off + 2, 2, (1 << 15) | (1 << 14));
        dev.signal_queue_irq(0);
        assert_eq!(irq.msis.lock().len(), 1);
        assert_eq!(dev.read(VirtioPciDevice::MSIX_PBA_OFF as u64, 4), 1 << 1);

        dev.config_write(msix_off + 2, 2, 1 << 15);
        assert_eq!(dev.read(VirtioPciDevice::MSIX_PBA_OFF as u64, 4), 0);
        assert_eq!(irq.msis.lock().len(), 2);
    }

    #[test]
    fn avp_hid_pci_class_code_is_shifted_for_config_reg_08() {
        let hid = crate::avp_hid::AvpHidBridgeBackend::new();
        assert_eq!(hid.pci_class_code(), 0x09_80_00_00);
    }
}
