//! Apple `vmapple` firmware block interface (`bdif`, `0x3000_0000`, 2 MiB).
//!
//! Bit-exact implementation of QEMU `hw/vmapple/bdif.c` / Ambrosia `bdif.rs`:
//! - `root` window: offset `0x0_0000` (`+0x0_0408` = `REG_CMD`)
//! - `aux`  window: offset `0x1_0000` (`+0x1_0408` = `REG_CMD`)
//!
//! On write of GPA `req_gpa` to `REG_CMD`:
//! ```text
//! struct VblkReqCmd { addr: u64, len: u32, flags: u32 } // 16 bytes
//! struct VblkReq    { sector: VblkReqCmd, data: VblkReqCmd, retval: VblkReqCmd } // 48 bytes
//! struct VblkSector { pad: u32, pad2: u32, sector: u32, pad3: u32 }
//! ```
//! `data.flags == 0x0003_0001` -> READ; `0x0003_0000` -> WRITE; `retval` byte = `0` OK / `1` ERR.

use crate::bus::{GuestMemory, MmioDevice};
use nai_storage::BlockBackend;
use std::sync::Arc;

pub const BDIF_ROOT_OFFSET: u64 = 0x0_0000;
pub const BDIF_AUX_OFFSET: u64 = 0x1_0000;
pub const BDIF_REG_CMD: u64 = 0x0408;
pub const BDIF_MAX_TRANSFER: usize = 128 * 1024 * 1024;

const VBLK_DATA_FLAGS_READ: u32 = 0x0003_0001;
const VBLK_DATA_FLAGS_WRITE: u32 = 0x0001_0001;
const VBLK_RET_SUCC: u8 = 0;
const VBLK_RET_FAIL: u8 = 1;

pub struct BdifDevice {
    mem: Arc<dyn GuestMemory>,
    root_disk: Arc<dyn BlockBackend>,
    aux_disk: Option<Arc<dyn BlockBackend>>,
}

impl BdifDevice {
    pub fn new(
        mem: Arc<dyn GuestMemory>,
        root_disk: Arc<dyn BlockBackend>,
        aux_disk: Option<Arc<dyn BlockBackend>>,
    ) -> Self {
        Self {
            mem,
            root_disk,
            aux_disk,
        }
    }

    fn execute_vblk(&self, disk: &dyn BlockBackend, req_gpa: u64) {
        // Read VblkReq { sector_cmd (+0x00), data_cmd (+0x10), retval_cmd (+0x20) }
        let Ok(sector_addr) = self.mem.read_u64(req_gpa) else {
            tracing::warn!(req_gpa = format_args!("{req_gpa:#x}"), "bdif: bad req_gpa");
            return;
        };
        let Ok(data_addr) = self.mem.read_u64(req_gpa + 0x10) else {
            return;
        };
        let Ok(data_len) = self.mem.read_u32(req_gpa + 0x18) else {
            return;
        };
        let Ok(data_flags) = self.mem.read_u32(req_gpa + 0x1c) else {
            return;
        };
        let Ok(retval_addr) = self.mem.read_u64(req_gpa + 0x20) else {
            return;
        };

        let mut ret = VBLK_RET_FAIL;

        if let Ok(sector) = self.mem.read_u32(sector_addr + 8) {
            let len = data_len as usize;
            if len <= BDIF_MAX_TRANSFER {
                let byte_off = (sector as u64).saturating_mul(512);
                match data_flags {
                    VBLK_DATA_FLAGS_READ => {
                        let mut buf = vec![0u8; len];
                        match disk.read_at(byte_off, &mut buf) {
                            Ok(()) => {
                                if self.mem.write_bytes(data_addr, &buf).is_ok() {
                                    ret = VBLK_RET_SUCC;
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    sector,
                                    len,
                                    "bdif: read_at failed"
                                );
                            }
                        }
                    }
                    VBLK_DATA_FLAGS_WRITE => {
                        let mut buf = vec![0u8; len];
                        if self.mem.read_bytes(data_addr, &mut buf).is_ok() {
                            match disk.write_at(byte_off, &buf) {
                                Ok(()) => ret = VBLK_RET_SUCC,
                                Err(e) => {
                                    tracing::warn!(
                                        error = %e,
                                        sector,
                                        len,
                                        "bdif: write_at failed"
                                    );
                                }
                            }
                        }
                    }
                    other => {
                        tracing::warn!(
                            flags = format_args!("{other:#x}"),
                            sector,
                            len,
                            "bdif: unsupported data flags"
                        );
                    }
                }
            } else {
                tracing::warn!(len, "bdif: request exceeds 128 MiB limit");
            }
        }

        let _ = self.mem.write_bytes(retval_addr, &[ret]);
    }
}

impl MmioDevice for BdifDevice {
    fn name(&self) -> &'static str {
        "vmapple-bdif"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        let devid = offset & 0xf_0000;
        let reg = offset & 0xffff;
        match reg {
            0x0000 => 1,
            0x0004 => 2,
            0x0008 => 0x0420,
            0x0010 => 1,
            0x0400 => 1,
            0x0420 => match devid {
                BDIF_ROOT_OFFSET => 0x0800_0000,
                BDIF_AUX_OFFSET => 0x0001_0000,
                _ => 0,
            },
            0x0434 => 0,
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        let devid = offset & 0xf_0000;
        let reg = offset & 0xffff;
        if reg == BDIF_REG_CMD {
            match devid {
                BDIF_ROOT_OFFSET => self.execute_vblk(self.root_disk.as_ref(), value),
                BDIF_AUX_OFFSET => {
                    if let Some(ref aux) = self.aux_disk {
                        self.execute_vblk(aux.as_ref(), value);
                    } else {
                        tracing::warn!("bdif: aux command issued with no aux disk attached");
                    }
                }
                _ => {}
            }
        }
    }
}
