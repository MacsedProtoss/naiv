use thiserror::Error;

/// Apple Hypervisor.framework return status codes (`arm64/hv/hv_kern_types.h`).
pub const HV_SUCCESS: i32 = 0;
pub const HV_ERROR: i32 = 0xfae9_4001u32 as i32;
pub const HV_BUSY: i32 = 0xfae9_4002u32 as i32;
pub const HV_BAD_ARGUMENT: i32 = 0xfae9_4003u32 as i32;
pub const HV_ILLEGAL_GUEST_STATE: i32 = 0xfae9_4004u32 as i32;
pub const HV_NO_RESOURCES: i32 = 0xfae9_4005u32 as i32;
pub const HV_NO_DEVICE: i32 = 0xfae9_4006u32 as i32;
pub const HV_DENIED: i32 = 0xfae9_4007u32 as i32;
pub const HV_EXISTS: i32 = 0xfae9_4008u32 as i32;
pub const HV_UNSUPPORTED: i32 = 0xfae9_400fu32 as i32;

#[derive(Debug, Error)]
pub enum HvfError {
    #[error("HVF call `{op}` failed: {kind} (0x{raw:08x})")]
    Framework {
        op: &'static str,
        kind: &'static str,
        raw: u32,
    },
    #[error("EL1 page-table walk fault for VA 0x{va:016x}: {reason}")]
    TranslationFault { va: u64, reason: &'static str },
    #[error("unsupported ARM64 MMIO instruction 0x{insn:08x} at PC 0x{pc:016x}")]
    UnsupportedMmioInsn { insn: u32, pc: u64 },
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

pub type HvfResult<T> = Result<T, HvfError>;

pub fn check_hv(op: &'static str, code: i32) -> HvfResult<()> {
    if code == HV_SUCCESS {
        return Ok(());
    }
    let kind = match code {
        HV_ERROR => "HV_ERROR",
        HV_BUSY => "HV_BUSY",
        HV_BAD_ARGUMENT => "HV_BAD_ARGUMENT",
        HV_ILLEGAL_GUEST_STATE => "HV_ILLEGAL_GUEST_STATE",
        HV_NO_RESOURCES => "HV_NO_RESOURCES",
        HV_NO_DEVICE => "HV_NO_DEVICE",
        HV_DENIED => "HV_DENIED (missing com.apple.security.hypervisor entitlement?)",
        HV_EXISTS => "HV_EXISTS",
        HV_UNSUPPORTED => "HV_UNSUPPORTED",
        _ => "HV_UNKNOWN",
    };
    Err(HvfError::Framework {
        op,
        kind,
        raw: code as u32,
    })
}
