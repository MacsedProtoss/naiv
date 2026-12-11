//! ARM64 `ISV=0` MMIO instruction decoder and Guest EL1 Stage-1 page-table walker.
//!
//! macOS guests routinely issue pre/post-indexed stores (e.g. `str w9, [x8, #128]!`),
//! load/store pairs (`ldp`/`stp`), and SIMD/FP MMIO accesses where Hypervisor.framework
//! delivers a Data Abort with `ISV=0`. This module translates the faulting guest `PC`
//! via EL1 page tables, fetches the 32-bit instruction, and decodes the exact memory
//! transfer(s) and base-register writeback.

use crate::error::{HvfError, HvfResult};

/// Memory access trait used by the EL1 page-table walker and instruction fetcher.
pub trait GuestPhysReader {
    fn read_u32(&self, gpa: u64) -> Option<u32>;
    fn read_u64(&self, gpa: u64) -> Option<u64>;
}

/// EL1 translation regime snapshot needed to walk guest Stage-1 page tables.
#[derive(Clone, Copy, Debug, Default)]
pub struct El1TranslationRegs {
    pub sctlr_el1: u64,
    pub ttbr0_el1: u64,
    pub ttbr1_el1: u64,
    pub tcr_el1: u64,
}

impl El1TranslationRegs {
    /// Translate a guest virtual address (VA) to guest physical address (IPA/GPA).
    /// When `SCTLR_EL1.M == 0`, returns `Ok(va)` directly (MMU off).
    pub fn translate_va<R: GuestPhysReader>(&self, va: u64, mem: &R) -> HvfResult<u64> {
        if (self.sctlr_el1 & 1) == 0 {
            return Ok(va);
        }

        // Select TTBR0 (lower) vs TTBR1 (upper) based on bit 55 (TBI-safe).
        let is_upper = ((va >> 55) & 1) != 0;
        let (ttbr, tsz, granule_bytes) = if !is_upper {
            let t0sz = (self.tcr_el1 & 0x3f) as u32;
            let tg0 = (self.tcr_el1 >> 14) & 0x3;
            let granule = match tg0 {
                0b00 => 4096u64,
                0b10 => 16384u64,
                0b01 => 65536u64,
                _ => {
                    return Err(HvfError::TranslationFault {
                        va,
                        reason: "invalid TCR_EL1.TG0",
                    })
                }
            };
            (self.ttbr0_el1, t0sz, granule)
        } else {
            let t1sz = ((self.tcr_el1 >> 16) & 0x3f) as u32;
            let tg1 = (self.tcr_el1 >> 30) & 0x3;
            let granule = match tg1 {
                0b10 => 4096u64,
                0b01 => 16384u64,
                0b11 => 65536u64,
                _ => {
                    return Err(HvfError::TranslationFault {
                        va,
                        reason: "invalid TCR_EL1.TG1",
                    })
                }
            };
            (self.ttbr1_el1, t1sz, granule)
        };

        let page_bits = granule_bytes.trailing_zeros(); // 12, 14, or 16
        let stride = page_bits - 3; // 9, 11, or 13 bits per level
        let ia_bits = 64u32.saturating_sub(tsz);
        if ia_bits <= page_bits || ia_bits > 52 {
            return Err(HvfError::TranslationFault {
                va,
                reason: "unsupported TxSZ input address width",
            });
        }

        // Compute starting lookup level (ARMv8-A D5.2.6)
        let resolved_bits = ia_bits - page_bits;
        let levels = resolved_bits.div_ceil(stride);
        if levels == 0 || levels > 4 {
            return Err(HvfError::TranslationFault {
                va,
                reason: "invalid page table level count",
            });
        }
        let start_level = 4 - levels; // 0..=3

        // Mask out ASID [63:48] and low alignment bits of TTBR base
        let mut table_base = ttbr & 0x0000_ffff_ffff_f000;
        let oa_mask: u64 = 0x0000_ffff_ffff_f000 & !(granule_bytes - 1);

        for level in start_level..=3 {
            let shift = page_bits + (3 - level) * stride;
            let index_bits = if level == start_level {
                ia_bits - shift
            } else {
                stride
            };
            let index_mask = (1u64 << index_bits) - 1;
            let idx = (va >> shift) & index_mask;
            let desc_addr = table_base + idx * 8;
            let desc = mem.read_u64(desc_addr).ok_or(HvfError::TranslationFault {
                va,
                reason: "page table descriptor GPA out of range",
            })?;

            let desc_type = desc & 0b11;
            if desc_type == 0 || (level < 3 && desc_type == 0b10) {
                return Err(HvfError::TranslationFault {
                    va,
                    reason: "invalid translation descriptor",
                });
            }

            if level < 3 && desc_type == 0b11 {
                // Table descriptor -> descend to next level
                table_base = desc & oa_mask;
                continue;
            }

            if (level < 3 && desc_type == 0b01) || (level == 3 && desc_type == 0b11) {
                // Block descriptor (level < 3) or Page descriptor (level == 3)
                let block_size = 1u64 << shift;
                let block_mask = block_size - 1;
                let output_base = desc & 0x0000_ffff_ffff_f000 & !block_mask;
                return Ok(output_base | (va & block_mask));
            }

            return Err(HvfError::TranslationFault {
                va,
                reason: "invalid leaf descriptor at level 3",
            });
        }

        Err(HvfError::TranslationFault {
            va,
            reason: "walk terminated without leaf",
        })
    }
}

/// Register kind targeted by a decoded MMIO instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioRegKind {
    /// General-purpose register `X0..X30` or `XZR` (31).
    Gpr(u8),
    /// SIMD/FP register `V0..V31` (accessing low `size` bytes).
    Simd(u8),
}

/// A single register-to-MMIO or MMIO-to-register transfer inside an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioOp {
    pub is_write: bool,
    pub reg: MmioRegKind,
    /// Offset relative to the faulting IPA (`0` for first element; `size` for second element of LDP/STP).
    pub addr_delta: i64,
    /// Transfer width in bytes: 1, 2, 4, 8, or 16.
    pub size: u8,
    pub sign_extend: bool,
    /// When sign-extending a load: true -> sign-extend to 64 bits (`X`), false -> 32 bits (`W`).
    pub sign_extend_64: bool,
}

/// Optional base-register writeback performed by pre-index or post-index addressing modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writeback {
    /// Base register (`0..=30`, or `31` meaning `SP`).
    pub rn: u8,
    pub signed_offset: i64,
}

/// Decoded result of an ARM64 load/store instruction for `ISV=0` emulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedMmioInsn {
    pub ops: Vec<MmioOp>,
    pub writeback: Option<Writeback>,
}

#[inline]
fn sign_extend_bits(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val as i64) << shift) >> shift
}

/// Decode an ARM64 load/store instruction word into one or two MMIO operations + optional writeback.
pub fn decode_arm64_mmio(insn: u32, pc: u64) -> HvfResult<DecodedMmioInsn> {
    // 1. Load/Store Register Pair (LDP / STP / LDPSW, GPR and SIMD/FP)
    // Encoding: [29:27] == 0b101, bit 25 == 0
    if ((insn >> 27) & 0x7) == 0b101 && ((insn >> 25) & 1) == 0 {
        let opc = (insn >> 30) & 0x3;
        let is_simd = ((insn >> 26) & 1) != 0;
        let mode = (insn >> 23) & 0x3; // 01=post-idx, 10=signed offset, 11=pre-idx, 00=LDNP/STNP
        let is_load = ((insn >> 22) & 1) != 0;
        let imm7 = sign_extend_bits((insn >> 15) & 0x7f, 7);
        let rt2 = ((insn >> 10) & 0x1f) as u8;
        let rn = ((insn >> 5) & 0x1f) as u8;
        let rt = (insn & 0x1f) as u8;

        let (size, sign_extend) = if !is_simd {
            match opc {
                0b00 => (4u8, false),
                0b01 => (4u8, true), // LDPSW
                0b10 => (8u8, false),
                _ => return Err(HvfError::UnsupportedMmioInsn { insn, pc }),
            }
        } else {
            match opc {
                0b00 => (4u8, false),  // S
                0b01 => (8u8, false),  // D
                0b10 => (16u8, false), // Q
                _ => return Err(HvfError::UnsupportedMmioInsn { insn, pc }),
            }
        };

        let byte_offset = imm7 * (size as i64);
        let writeback = match mode {
            0b01 | 0b11 => Some(Writeback {
                rn,
                signed_offset: byte_offset,
            }),
            0b00 | 0b10 => None,
            _ => unreachable!(),
        };

        let make_reg = |r: u8| {
            if is_simd {
                MmioRegKind::Simd(r)
            } else {
                MmioRegKind::Gpr(r)
            }
        };

        return Ok(DecodedMmioInsn {
            ops: vec![
                MmioOp {
                    is_write: !is_load,
                    reg: make_reg(rt),
                    addr_delta: 0,
                    size,
                    sign_extend,
                    sign_extend_64: sign_extend,
                },
                MmioOp {
                    is_write: !is_load,
                    reg: make_reg(rt2),
                    addr_delta: size as i64,
                    size,
                    sign_extend,
                    sign_extend_64: sign_extend,
                },
            ],
            writeback,
        });
    }

    // 2. Single Load/Store Register (unsigned offset, unscaled, post-index, pre-index, register offset)
    // Encoding: [29:27] == 0b111
    if ((insn >> 27) & 0x7) == 0b111 {
        let size_field = (insn >> 30) & 0x3;
        let is_simd = ((insn >> 26) & 1) != 0;
        let bit25 = (insn >> 25) & 1;
        let bit24 = (insn >> 24) & 1;
        let opc = (insn >> 22) & 0x3;
        let rn = ((insn >> 5) & 0x1f) as u8;
        let rt = (insn & 0x1f) as u8;

        if bit25 != 0 {
            return Err(HvfError::UnsupportedMmioInsn { insn, pc });
        }

        let (is_write, size, sign_extend, sign_extend_64) = if !is_simd {
            let bytes = 1u8 << size_field;
            match (size_field, opc) {
                (_, 0b00) => (true, bytes, false, false),       // STR/STRB/STRH
                (_, 0b01) => (false, bytes, false, false),      // LDR/LDRB/LDRH
                (0..=2, 0b10) => (false, bytes, true, true),    // LDRSB/LDRSH/LDRSW -> X
                (0..=1, 0b11) => (false, bytes, true, false),   // LDRSB/LDRSH -> W
                _ => return Err(HvfError::UnsupportedMmioInsn { insn, pc }),
            }
        } else {
            // SIMD/FP single load/store: size=00 & opc[1]=1 => 128-bit Q register
            let is_load = (opc & 1) != 0;
            let bytes = if size_field == 0 && (opc & 2) != 0 {
                16u8
            } else if (opc & 2) == 0 {
                1u8 << size_field
            } else {
                return Err(HvfError::UnsupportedMmioInsn { insn, pc });
            };
            (!is_load, bytes, false, false)
        };

        let writeback = if bit24 == 1 {
            // Unsigned immediate offset — no writeback
            None
        } else {
            let bit21 = (insn >> 21) & 1;
            let low2 = (insn >> 10) & 0x3;
            if bit21 == 0 {
                let imm9 = sign_extend_bits((insn >> 12) & 0x1ff, 9);
                match low2 {
                    0b00 => None, // LDUR / STUR (unscaled)
                    0b01 | 0b11 => Some(Writeback {
                        rn,
                        signed_offset: imm9,
                    }), // post-index (01) / pre-index (11)
                    _ => return Err(HvfError::UnsupportedMmioInsn { insn, pc }),
                }
            } else if low2 == 0b10 {
                // Register offset (LDR/STR Xt, [Xn, Xm, ...]) — no writeback
                None
            } else {
                return Err(HvfError::UnsupportedMmioInsn { insn, pc });
            }
        };

        let reg = if is_simd {
            MmioRegKind::Simd(rt)
        } else {
            MmioRegKind::Gpr(rt)
        };

        return Ok(DecodedMmioInsn {
            ops: vec![MmioOp {
                is_write,
                reg,
                addr_delta: 0,
                size,
                sign_extend,
                sign_extend_64,
            }],
            writeback,
        });
    }

    Err(HvfError::UnsupportedMmioInsn { insn, pc })
}
