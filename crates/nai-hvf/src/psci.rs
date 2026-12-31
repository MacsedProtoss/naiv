//! PSCI 1.0/1.1 hypercall handler with mandatory Apple Silicon PAC key inheritance.

use crate::vm::PacKeys;

pub const PSCI_VERSION: u32 = 0x8400_0000;
pub const PSCI_CPU_SUSPEND_32: u32 = 0x8400_0001;
pub const PSCI_CPU_SUSPEND_64: u32 = 0xc400_0001;
pub const PSCI_CPU_OFF: u32 = 0x8400_0002;
pub const PSCI_CPU_ON_32: u32 = 0x8400_0003;
pub const PSCI_CPU_ON_64: u32 = 0xc400_0003;
pub const PSCI_AFFINITY_INFO_32: u32 = 0x8400_0004;
pub const PSCI_AFFINITY_INFO_64: u32 = 0xc400_0004;
pub const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
pub const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
pub const PSCI_FEATURES: u32 = 0x8400_000a;
pub const SMCCC_VERSION: u32 = 0x8000_0000;

/// PSCI return codes (signed 64-bit values placed in X0).
pub const PSCI_RET_SUCCESS: u64 = 0;
pub const PSCI_RET_NOT_SUPPORTED: u64 = (-1i64) as u64;
pub const PSCI_RET_INVALID_PARAMS: u64 = (-2i64) as u64;
pub const PSCI_RET_DENIED: u64 = (-3i64) as u64;
pub const PSCI_RET_ALREADY_ON: u64 = (-4i64) as u64;

/// PSCI version 1.1 (`(1 << 16) | 1`).
pub const PSCI_VERSION_1_1: u64 = 0x0001_0001;
pub const SMCCC_VERSION_1_1: u64 = 0x0001_0001;

/// Action requested by a guest PSCI `HVC`/`SMC` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PsciAction {
    /// Return a value immediately in X0.
    Reply(u64),
    /// Power on a secondary vCPU, inheriting the caller's 5 PAC keys (`AP*KEY_EL1`).
    CpuOn {
        target_mpidr: u64,
        entry_point: u64,
        context_id: u64,
        caller_pac_keys: PacKeys,
    },
    /// Power off the calling vCPU.
    CpuOff,
    /// Query affinity state of `target_mpidr` (0=ON, 1=OFF).
    AffinityInfo { target_mpidr: u64 },
    /// Halt and shut down the VM cleanly.
    SystemOff,
    /// Reboot / reset the VM.
    SystemReset,
}

/// Decode a PSCI/SMCCC function call from `X0..=X3` and caller PAC keys.
pub fn handle_psci(x0: u64, x1: u64, x2: u64, x3: u64, caller_pac_keys: PacKeys) -> PsciAction {
    match x0 as u32 {
        SMCCC_VERSION => PsciAction::Reply(SMCCC_VERSION_1_1),
        PSCI_VERSION => PsciAction::Reply(PSCI_VERSION_1_1),
        PSCI_FEATURES => {
            let feat_id = x1 as u32;
            let supported = matches!(
                feat_id,
                PSCI_VERSION
                    | PSCI_CPU_SUSPEND_32
                    | PSCI_CPU_SUSPEND_64
                    | PSCI_CPU_OFF
                    | PSCI_CPU_ON_32
                    | PSCI_CPU_ON_64
                    | PSCI_AFFINITY_INFO_32
                    | PSCI_AFFINITY_INFO_64
                    | PSCI_SYSTEM_OFF
                    | PSCI_SYSTEM_RESET
                    | PSCI_FEATURES
            );
            PsciAction::Reply(if supported {
                PSCI_RET_SUCCESS
            } else {
                PSCI_RET_NOT_SUPPORTED
            })
        }
        PSCI_CPU_SUSPEND_32 | PSCI_CPU_SUSPEND_64 => PsciAction::Reply(PSCI_RET_SUCCESS),
        PSCI_CPU_ON_32 | PSCI_CPU_ON_64 => PsciAction::CpuOn {
            target_mpidr: x1,
            entry_point: x2,
            context_id: x3,
            caller_pac_keys,
        },
        PSCI_CPU_OFF => PsciAction::CpuOff,
        PSCI_AFFINITY_INFO_32 | PSCI_AFFINITY_INFO_64 => {
            PsciAction::AffinityInfo { target_mpidr: x1 }
        }
        PSCI_SYSTEM_OFF => PsciAction::SystemOff,
        PSCI_SYSTEM_RESET => PsciAction::SystemReset,
        _ => PsciAction::Reply(PSCI_RET_NOT_SUPPORTED),
    }
}
