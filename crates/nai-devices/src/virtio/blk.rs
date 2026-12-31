use super::{
    Descriptor, VirtioBackend, PCI_VENDOR_APPLE, PCI_VENDOR_REDHAT, VIRTIO_BLK_APPLE_SUBSYS_ID,
    VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO,
    VIRTIO_BLK_F_SEG_MAX, VIRTIO_BLK_F_SIZE_MAX, VIRTIO_BLK_F_WRITE_ZEROES, VIRTIO_BLK_F_ZONED,
    VIRTIO_BLK_T_APPLE_BARRIER, VIRTIO_PCI_DEVICE_APPLE_BLK, VIRTIO_PCI_DEVICE_BLK,
};
use crate::bus::GuestMemory;
use nai_storage::BlockBackend;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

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
    io_ops: AtomicU64,
    discard_ops: AtomicU64,
    discard_bytes: AtomicU64,
    write_zeroes_ops: AtomicU64,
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
            io_ops: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
            write_zeroes_ops: AtomicU64::new(0),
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
            io_ops: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            discard_bytes: AtomicU64::new(0),
            write_zeroes_ops: AtomicU64::new(0),
        }
    }

    pub fn io_ops(&self) -> u64 {
        self.io_ops.load(Ordering::Relaxed)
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
            BlkDeviceKind::Apple(AppleBlkVariant::Root) => {
                if self.disk.is_read_only() {
                    base | VIRTIO_BLK_F_ZONED | VIRTIO_BLK_F_RO
                } else {
                    base | VIRTIO_BLK_F_ZONED | VIRTIO_BLK_F_DISCARD | VIRTIO_BLK_F_WRITE_ZEROES
                }
            }
            BlkDeviceKind::Apple(AppleBlkVariant::Aux) => base | VIRTIO_BLK_F_ZONED,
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
                if variant == AppleBlkVariant::Root && !self.disk.is_read_only() {
                    // Standard VirtIO 1.1 discard + write_zeroes geometry (0x24..0x39).
                    // Does not overlap Apple's hijacked `apple_type` field at 0x3c..0x40.
                    cfg[0x24..0x28].copy_from_slice(&32768u32.to_le_bytes()); // max_discard_sectors (16 MiB)
                    cfg[0x28..0x2c].copy_from_slice(&16u32.to_le_bytes()); // max_discard_seg
                    cfg[0x2c..0x30].copy_from_slice(&8u32.to_le_bytes()); // discard_sector_alignment (4 KiB)
                    cfg[0x30..0x34].copy_from_slice(&32768u32.to_le_bytes()); // max_write_zeroes_sectors
                    cfg[0x34..0x38].copy_from_slice(&16u32.to_le_bytes()); // max_write_zeroes_seg
                    cfg[0x38] = 1; // write_zeroes_may_unmap
                }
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
                self.io_ops.fetch_add(1, Ordering::Relaxed);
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
                if ok {
                    0
                } else {
                    1
                }
            }
            1 => {
                // VIRTIO_BLK_T_OUT (write)
                self.io_ops.fetch_add(1, Ordering::Relaxed);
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
                    if ok {
                        0
                    } else {
                        1
                    }
                }
            }
            4 => {
                // VIRTIO_BLK_T_FLUSH
                if self.disk.flush().is_ok() {
                    0
                } else {
                    1
                }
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
                        for chunk in segs.as_chunks::<16>().0 {
                            let seg_sector = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                            let num_sectors = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
                            let byte_off = seg_sector.saturating_mul(512);
                            let byte_len = (num_sectors as usize).saturating_mul(512);
                            let res = if req_type == 11 {
                                let r = self.disk.discard(byte_off, byte_len);
                                if r.is_ok() {
                                    let ops = self.discard_ops.fetch_add(1, Ordering::Relaxed) + 1;
                                    let total = self
                                        .discard_bytes
                                        .fetch_add(byte_len as u64, Ordering::Relaxed)
                                        + byte_len as u64;
                                    if ops == 1 {
                                        tracing::info!(
                                            serial = %self.serial,
                                            kind = ?self.kind,
                                            discard_bytes = total,
                                            "virtio-blk DISCARD negotiated and active"
                                        );
                                    } else if ops.is_multiple_of(4096) {
                                        tracing::debug!(
                                            serial = %self.serial,
                                            kind = ?self.kind,
                                            discard_ops = ops,
                                            discard_bytes = total,
                                            "virtio-blk DISCARD progress"
                                        );
                                    }
                                }
                                r
                            } else {
                                let r = self.disk.write_zeroes(byte_off, byte_len);
                                if r.is_ok() {
                                    let ops =
                                        self.write_zeroes_ops.fetch_add(1, Ordering::Relaxed) + 1;
                                    if ops == 1 || ops.is_multiple_of(256) {
                                        tracing::info!(
                                            serial = %self.serial,
                                            kind = ?self.kind,
                                            write_zeroes_ops = ops,
                                            "virtio-blk WRITE_ZEROES processed"
                                        );
                                    }
                                }
                                r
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
                    if ok {
                        0
                    } else {
                        1
                    }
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
