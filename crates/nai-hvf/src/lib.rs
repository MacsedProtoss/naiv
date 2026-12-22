//! `nai-hvf`: Apple Silicon Hypervisor.framework abstraction, ARM64 `ISV=0` decoder,
//! EL1 page-table walker, and PSCI handler with PAC key inheritance.

pub mod decode;
pub mod error;
pub mod ffi;
pub mod psci;
pub mod vm;

pub use decode::{
    decode_arm64_mmio, DecodedMmioInsn, El1TranslationRegs, GuestPhysReader, MmioOp, MmioRegKind,
    Writeback,
};
pub use error::{HvfError, HvfResult};
pub use psci::{handle_psci, PsciAction};
pub use vm::{
    GicConfig, HvfVcpu, HvfVm, PacKeys, SyndromeDataAbort, VcpuState, EC_DATA_ABORT_LOWER,
    EC_HVC64, EC_SMC64, EC_SYSREG, EC_WFX,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MapMem(HashMap<u64, u64>);

    impl GuestPhysReader for MapMem {
        fn read_u32(&self, gpa: u64) -> Option<u32> {
            let aligned = gpa & !7;
            let val = *self.0.get(&aligned)?;
            if (gpa & 4) == 0 {
                Some(val as u32)
            } else {
                Some((val >> 32) as u32)
            }
        }
        fn read_u64(&self, gpa: u64) -> Option<u64> {
            self.0.get(&gpa).copied()
        }
    }

    #[test]
    fn decode_pre_indexed_str_w9_x8_128() {
        // `str w9, [x8, #128]!` -> 0xb808_0d09
        let insn: u32 = 0xb808_0d09;
        let decoded = decode_arm64_mmio(insn, 0x1000).expect("decode str pre-index");
        assert_eq!(decoded.ops.len(), 1);
        assert!(decoded.ops[0].is_write);
        assert_eq!(decoded.ops[0].reg, MmioRegKind::Gpr(9));
        assert_eq!(decoded.ops[0].size, 4);
        assert_eq!(
            decoded.writeback,
            Some(Writeback {
                rn: 8,
                signed_offset: 128
            })
        );
    }

    #[test]
    fn decode_post_indexed_ldr_x3_x4_neg16() {
        // `ldr x3, [x4], #-16` -> size=11, V=0, opc=01, imm9=-16 (0x1f0), post=01, Rn=4, Rt=3
        // 0xf85f_0483
        let insn: u32 = 0xf85f_0483;
        let decoded = decode_arm64_mmio(insn, 0x2000).expect("decode ldr post-index");
        assert_eq!(decoded.ops.len(), 1);
        assert!(!decoded.ops[0].is_write);
        assert_eq!(decoded.ops[0].reg, MmioRegKind::Gpr(3));
        assert_eq!(decoded.ops[0].size, 8);
        assert_eq!(
            decoded.writeback,
            Some(Writeback {
                rn: 4,
                signed_offset: -16
            })
        );
    }

    #[test]
    fn decode_stp_pre_indexed_64bit() {
        // `stp x1, x2, [x3, #16]!` -> opc=10, 101, V=0, mode=11(pre), L=0, imm7=2, Rt2=2, Rn=3, Rt=1
        // 0xa981_0861
        let insn: u32 = 0xa981_0861;
        let decoded = decode_arm64_mmio(insn, 0x3000).expect("decode stp pre-index");
        assert_eq!(decoded.ops.len(), 2);
        assert_eq!(decoded.ops[0].reg, MmioRegKind::Gpr(1));
        assert_eq!(decoded.ops[0].addr_delta, 0);
        assert_eq!(decoded.ops[0].size, 8);
        assert!(decoded.ops[0].is_write);
        assert_eq!(decoded.ops[1].reg, MmioRegKind::Gpr(2));
        assert_eq!(decoded.ops[1].addr_delta, 8);
        assert_eq!(decoded.ops[1].size, 8);
        assert_eq!(
            decoded.writeback,
            Some(Writeback {
                rn: 3,
                signed_offset: 16
            })
        );
    }

    #[test]
    fn decode_simd_q_store() {
        // `str q5, [x6]` -> size=00, 111, V=1, 01, opc=10, imm12=0, Rn=6, Rt=5
        // 0x3d80_00c5
        let insn: u32 = 0x3d80_00c5;
        let decoded = decode_arm64_mmio(insn, 0x4000).expect("decode str q5");
        assert_eq!(decoded.ops.len(), 1);
        assert!(decoded.ops[0].is_write);
        assert_eq!(decoded.ops[0].reg, MmioRegKind::Simd(5));
        assert_eq!(decoded.ops[0].size, 16);
        assert_eq!(decoded.writeback, None);
    }

    #[test]
    fn walk_el1_16k_page_tables() {
        // Apple Silicon macOS standard: 16 KiB granule (TG0 = 0b10), T0SZ = 17 (47-bit VA -> 3 levels: L1, L2, L3)
        // VA = 0x0000_0000_4000_8123
        // page_bits = 14, stride = 11:
        //   L1 index = (VA >> 36) & 0x7ff = 0
        //   L2 index = (VA >> 25) & 0x7ff = 0x20
        //   L3 index = (VA >> 14) & 0x7ff = 0x02
        //   offset   = VA & 0x3fff = 0x0123
        let l1_base: u64 = 0x1_0000_0000;
        let l2_base: u64 = 0x1_0001_0000;
        let l3_base: u64 = 0x1_0002_0000;
        let target_page: u64 = 0x1_1234_4000;

        let mut mem = MapMem(HashMap::new());
        mem.0.insert(l1_base, l2_base | 0b11);
        mem.0.insert(l2_base + 0x20 * 8, l3_base | 0b11);
        mem.0.insert(l3_base + 0x02 * 8, target_page | 0b11);

        let regs = El1TranslationRegs {
            sctlr_el1: 1, // MMU enabled
            ttbr0_el1: l1_base,
            ttbr1_el1: 0,
            tcr_el1: 17 | (0b10 << 14), // T0SZ=17, TG0=16KiB
        };

        let va = 0x0000_0000_4000_8123;
        let gpa = regs.translate_va(va, &mem).expect("translate 16K VA");
        assert_eq!(gpa, target_page | 0x0123);
    }

    #[test]
    fn psci_cpu_on_propagates_pac_keys() {
        let pac = PacKeys([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let act = handle_psci(
            psci::PSCI_CPU_ON_64 as u64,
            1,
            0x1_0000_4000,
            0xdeadbeef,
            pac,
        );
        assert_eq!(
            act,
            PsciAction::CpuOn {
                target_mpidr: 1,
                entry_point: 0x1_0000_4000,
                context_id: 0xdeadbeef,
                caller_pac_keys: pac,
            }
        );
    }
}
