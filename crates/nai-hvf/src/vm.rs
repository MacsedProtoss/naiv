//! Safe wrappers around Apple Hypervisor.framework VM, GICv3, and vCPU APIs.

use crate::error::{check_hv, HvfError, HvfResult};
use crate::ffi::{self, *};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::ptr;

/// Saved state for a single vCPU, suitable for deterministic snapshot & COW fork restore.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VcpuState {
    pub index: u32,
    /// X0..=X30 (31 GPRs).
    pub gprs: [u64; 31],
    pub pc: u64,
    pub cpsr: u64,
    pub fpcr: u64,
    pub fpsr: u64,
    /// Q0..=Q31 (32 128-bit SIMD/FP registers).
    pub simd_q: Vec<[u8; 16]>,
    /// `(hv_sys_reg_t, value)` pairs.
    pub sys_regs: Vec<(u16, u64)>,
    /// Per-vCPU `(hv_gic_icc_reg_t, value)` pairs.
    pub gic_icc_regs: Vec<(u16, u64)>,
    pub vtimer_offset: u64,
    pub vtimer_masked: bool,
    pub powered_on: bool,
}

/// Captured Pointer Authentication keys (5 keys = 10 64-bit halves).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacKeys(pub [u64; 10]);

/// Configuration for HVF native GICv3.
#[derive(Clone, Copy, Debug)]
pub struct GicConfig {
    pub distributor_base: u64,
    pub redistributor_base: u64,
    pub msi_region_base: Option<u64>,
    pub msi_intid_base: u32,
    pub msi_intid_count: u32,
}

/// Process-singleton Hypervisor.framework VM handle.
pub struct HvfVm {
    has_gic: bool,
}

impl HvfVm {
    pub fn max_vcpu_count() -> HvfResult<u32> {
        let mut count = 0u32;
        let rc = unsafe { hv_vm_get_max_vcpu_count(&mut count) };
        check_hv("hv_vm_get_max_vcpu_count", rc)?;
        Ok(count)
    }

    pub fn create() -> HvfResult<Self> {
        let rc = unsafe { hv_vm_create(ptr::null_mut()) };
        check_hv("hv_vm_create", rc)?;
        Ok(Self { has_gic: false })
    }

    /// Initialize native Apple Silicon GICv3. Must be called before creating any vCPUs.
    pub fn init_gic(&mut self, cfg: GicConfig) -> HvfResult<()> {
        let gic_cfg = unsafe { hv_gic_config_create() };
        if gic_cfg.is_null() {
            return Err(HvfError::InvalidArgument(
                "hv_gic_config_create returned null".into(),
            ));
        }
        let res = (|| {
            check_hv(
                "hv_gic_config_set_distributor_base",
                unsafe { hv_gic_config_set_distributor_base(gic_cfg, cfg.distributor_base) },
            )?;
            check_hv(
                "hv_gic_config_set_redistributor_base",
                unsafe { hv_gic_config_set_redistributor_base(gic_cfg, cfg.redistributor_base) },
            )?;
            if let Some(msi_base) = cfg.msi_region_base {
                check_hv(
                    "hv_gic_config_set_msi_region_base",
                    unsafe { hv_gic_config_set_msi_region_base(gic_cfg, msi_base) },
                )?;
                check_hv(
                    "hv_gic_config_set_msi_interrupt_range",
                    unsafe {
                        hv_gic_config_set_msi_interrupt_range(
                            gic_cfg,
                            cfg.msi_intid_base,
                            cfg.msi_intid_count,
                        )
                    },
                )?;
            }
            check_hv("hv_gic_create", unsafe { hv_gic_create(gic_cfg) })?;
            Ok(())
        })();
        unsafe { os_release(gic_cfg) };
        res?;
        self.has_gic = true;
        Ok(())
    }

    pub fn has_gic(&self) -> bool {
        self.has_gic
    }

    /// Map host virtual memory into guest physical address space.
    ///
    /// # Safety
    /// `hva` must point to a valid, page-aligned allocation of at least `size` bytes
    /// that outlives the mapping.
    pub unsafe fn map_memory(
        &self,
        hva: *mut c_void,
        ipa: u64,
        size: usize,
        flags: hv_memory_flags_t,
    ) -> HvfResult<()> {
        let rc = hv_vm_map(hva, ipa, size, flags);
        check_hv("hv_vm_map", rc)
    }

    pub fn unmap_memory(&self, ipa: u64, size: usize) -> HvfResult<()> {
        let rc = unsafe { hv_vm_unmap(ipa, size) };
        check_hv("hv_vm_unmap", rc)
    }

    pub fn protect_memory(&self, ipa: u64, size: usize, flags: hv_memory_flags_t) -> HvfResult<()> {
        let rc = unsafe { hv_vm_protect(ipa, size, flags) };
        check_hv("hv_vm_protect", rc)
    }

    pub fn set_spi(&self, intid: u32, level: bool) -> HvfResult<()> {
        let rc = unsafe { hv_gic_set_spi(intid, level) };
        check_hv("hv_gic_set_spi", rc)
    }

    pub fn send_msi(&self, address: u64, intid: u32) -> HvfResult<()> {
        let rc = unsafe { hv_gic_send_msi(address, intid) };
        check_hv("hv_gic_send_msi", rc)
    }

    /// Capture opaque HVF GIC distributor/redistributor state while all vCPUs are stopped.
    pub fn save_gic_state(&self) -> HvfResult<Vec<u8>> {
        if !self.has_gic {
            return Ok(Vec::new());
        }
        let state = unsafe { hv_gic_state_create() };
        if state.is_null() {
            return Err(HvfError::InvalidArgument(
                "hv_gic_state_create returned null".into(),
            ));
        }
        let res = (|| {
            let mut size = 0usize;
            check_hv("hv_gic_state_get_size", unsafe {
                hv_gic_state_get_size(state, &mut size)
            })?;
            let mut buf = vec![0u8; size];
            check_hv("hv_gic_state_get_data", unsafe {
                hv_gic_state_get_data(state, buf.as_mut_ptr() as *mut c_void)
            })?;
            Ok(buf)
        })();
        unsafe { os_release(state) };
        res
    }

    /// Restore opaque HVF GIC distributor/redistributor state after all vCPUs are created
    /// and before any vCPU runs.
    pub fn restore_gic_state(&self, data: &[u8]) -> HvfResult<()> {
        if !self.has_gic || data.is_empty() {
            return Ok(());
        }
        let rc = unsafe { hv_gic_set_state(data.as_ptr() as *const c_void, data.len()) };
        check_hv("hv_gic_set_state", rc)
    }

    pub fn reset_gic(&self) -> HvfResult<()> {
        if !self.has_gic {
            return Ok(());
        }
        check_hv("hv_gic_reset", unsafe { hv_gic_reset() })
    }

    /// Force an asynchronous exit of the given vCPU handles from any thread.
    pub fn kick_vcpus(handles: &[hv_vcpu_t]) -> HvfResult<()> {
        if handles.is_empty() {
            return Ok(());
        }
        let rc = unsafe { hv_vcpus_exit(handles.as_ptr(), handles.len() as u32) };
        check_hv("hv_vcpus_exit", rc)
    }
}

impl Drop for HvfVm {
    fn drop(&mut self) {
        let _ = unsafe { hv_vm_destroy() };
    }
}

/// Thread-affine Hypervisor.framework vCPU handle.
pub struct HvfVcpu {
    index: u32,
    handle: hv_vcpu_t,
    exit_ptr: *const hv_vcpu_exit_t,
    has_gic: bool,
}

impl HvfVcpu {
    pub fn create(index: u32, has_gic: bool) -> HvfResult<Self> {
        let mut handle: hv_vcpu_t = 0;
        let mut exit_ptr: *const hv_vcpu_exit_t = ptr::null();
        let rc = unsafe { hv_vcpu_create(&mut handle, &mut exit_ptr, ptr::null_mut()) };
        check_hv("hv_vcpu_create", rc)?;
        Ok(Self {
            index,
            handle,
            exit_ptr,
            has_gic,
        })
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn raw_handle(&self) -> hv_vcpu_t {
        self.handle
    }

    pub fn run(&self) -> HvfResult<hv_vcpu_exit_t> {
        let rc = unsafe { hv_vcpu_run(self.handle) };
        check_hv("hv_vcpu_run", rc)?;
        Ok(unsafe { *self.exit_ptr })
    }

    pub fn get_reg(&self, reg: u32) -> HvfResult<u64> {
        let mut val = 0u64;
        check_hv("hv_vcpu_get_reg", unsafe {
            hv_vcpu_get_reg(self.handle, reg, &mut val)
        })?;
        Ok(val)
    }

    pub fn set_reg(&self, reg: u32, value: u64) -> HvfResult<()> {
        check_hv("hv_vcpu_set_reg", unsafe {
            hv_vcpu_set_reg(self.handle, reg, value)
        })
    }

    pub fn get_x(&self, reg_idx: u8) -> HvfResult<u64> {
        if reg_idx == 31 {
            return Ok(0);
        }
        self.get_reg(HV_REG_X0 + reg_idx as u32)
    }

    pub fn set_x(&self, reg_idx: u8, value: u64) -> HvfResult<()> {
        if reg_idx == 31 {
            return Ok(());
        }
        self.set_reg(HV_REG_X0 + reg_idx as u32, value)
    }

    pub fn get_pc(&self) -> HvfResult<u64> {
        self.get_reg(HV_REG_PC)
    }

    pub fn set_pc(&self, pc: u64) -> HvfResult<()> {
        self.set_reg(HV_REG_PC, pc)
    }

    pub fn advance_pc(&self, bytes: u64) -> HvfResult<()> {
        let pc = self.get_pc()?;
        self.set_pc(pc.wrapping_add(bytes))
    }

    pub fn get_simd_q(&self, reg_idx: u8) -> HvfResult<[u8; 16]> {
        let mut val = hv_simd_fp_uchar16_t::default();
        check_hv("hv_vcpu_get_simd_fp_reg", unsafe {
            hv_vcpu_get_simd_fp_reg(self.handle, reg_idx as u32, &mut val)
        })?;
        Ok(val.0)
    }

    pub fn set_simd_q(&self, reg_idx: u8, bytes: [u8; 16]) -> HvfResult<()> {
        check_hv("hv_vcpu_set_simd_fp_reg", unsafe {
            hv_vcpu_set_simd_fp_reg(self.handle, reg_idx as u32, hv_simd_fp_uchar16_t(bytes))
        })
    }

    pub fn get_sys_reg(&self, reg: u16) -> HvfResult<u64> {
        let mut val = 0u64;
        check_hv("hv_vcpu_get_sys_reg", unsafe {
            hv_vcpu_get_sys_reg(self.handle, reg, &mut val)
        })?;
        Ok(val)
    }

    pub fn set_sys_reg(&self, reg: u16, value: u64) -> HvfResult<()> {
        check_hv("hv_vcpu_set_sys_reg", unsafe {
            hv_vcpu_set_sys_reg(self.handle, reg, value)
        })
    }

    pub fn get_pac_keys(&self) -> HvfResult<PacKeys> {
        let mut keys = [0u64; 10];
        for (i, &reg) in PAC_KEY_SYS_REGS.iter().enumerate() {
            keys[i] = self.get_sys_reg(reg)?;
        }
        Ok(PacKeys(keys))
    }

    pub fn set_pac_keys(&self, keys: &PacKeys) -> HvfResult<()> {
        for (i, &reg) in PAC_KEY_SYS_REGS.iter().enumerate() {
            self.set_sys_reg(reg, keys.0[i])?;
        }
        Ok(())
    }

    pub fn get_vtimer_offset(&self) -> HvfResult<u64> {
        let mut offset = 0u64;
        check_hv("hv_vcpu_get_vtimer_offset", unsafe {
            hv_vcpu_get_vtimer_offset(self.handle, &mut offset)
        })?;
        Ok(offset)
    }

    pub fn set_vtimer_offset(&self, offset: u64) -> HvfResult<()> {
        check_hv("hv_vcpu_set_vtimer_offset", unsafe {
            hv_vcpu_set_vtimer_offset(self.handle, offset)
        })
    }

    pub fn get_vtimer_mask(&self) -> HvfResult<bool> {
        let mut masked = false;
        check_hv("hv_vcpu_get_vtimer_mask", unsafe {
            hv_vcpu_get_vtimer_mask(self.handle, &mut masked)
        })?;
        Ok(masked)
    }

    pub fn set_vtimer_mask(&self, masked: bool) -> HvfResult<()> {
        check_hv("hv_vcpu_set_vtimer_mask", unsafe {
            hv_vcpu_set_vtimer_mask(self.handle, masked)
        })
    }

    /// Capture complete architectural state for snapshot/COW fork.
    pub fn save_state(&self, powered_on: bool) -> HvfResult<VcpuState> {
        let mut gprs = [0u64; 31];
        for (i, slot) in gprs.iter_mut().enumerate() {
            *slot = self.get_reg(HV_REG_X0 + i as u32)?;
        }
        let pc = self.get_reg(HV_REG_PC)?;
        let cpsr = self.get_reg(HV_REG_CPSR)?;
        let fpcr = self.get_reg(HV_REG_FPCR)?;
        let fpsr = self.get_reg(HV_REG_FPSR)?;

        let mut simd_q = Vec::with_capacity(32);
        for q in 0..32u8 {
            simd_q.push(self.get_simd_q(q)?);
        }

        let mut sys_regs = Vec::with_capacity(SNAPSHOT_SYS_REGS.len());
        for &reg in SNAPSHOT_SYS_REGS {
            if let Ok(val) = self.get_sys_reg(reg) {
                sys_regs.push((reg, val));
            }
        }

        let mut gic_icc_regs = Vec::new();
        if self.has_gic {
            for &reg in SNAPSHOT_GIC_ICC_REGS {
                let mut val = 0u64;
                let rc = unsafe { hv_gic_get_icc_reg(self.handle, reg, &mut val) };
                if rc == crate::error::HV_SUCCESS {
                    gic_icc_regs.push((reg, val));
                }
            }
        }

        let vtimer_offset = self.get_vtimer_offset()?;
        let vtimer_masked = self.get_vtimer_mask()?;

        Ok(VcpuState {
            index: self.index,
            gprs,
            pc,
            cpsr,
            fpcr,
            fpsr,
            simd_q,
            sys_regs,
            gic_icc_regs,
            vtimer_offset,
            vtimer_masked,
            powered_on,
        })
    }

    /// Restore complete architectural state captured by `save_state`.
    pub fn restore_state(&self, state: &VcpuState) -> HvfResult<()> {
        for (i, &val) in state.gprs.iter().enumerate() {
            self.set_reg(HV_REG_X0 + i as u32, val)?;
        }
        self.set_reg(HV_REG_PC, state.pc)?;
        self.set_reg(HV_REG_CPSR, state.cpsr)?;
        self.set_reg(HV_REG_FPCR, state.fpcr)?;
        self.set_reg(HV_REG_FPSR, state.fpsr)?;

        for (q, &bytes) in state.simd_q.iter().enumerate() {
            self.set_simd_q(q as u8, bytes)?;
        }
        for &(reg, val) in &state.sys_regs {
            // Skip read-only ID/MPIDR mismatches gracefully if rejected by HVF
            let _ = self.set_sys_reg(reg, val);
        }
        if self.has_gic {
            for &(reg, val) in &state.gic_icc_regs {
                let _ = unsafe { hv_gic_set_icc_reg(self.handle, reg, val) };
            }
        }
        self.set_vtimer_offset(state.vtimer_offset)?;
        self.set_vtimer_mask(state.vtimer_masked)?;
        Ok(())
    }
}

impl Drop for HvfVcpu {
    fn drop(&mut self) {
        let _ = unsafe { hv_vcpu_destroy(self.handle) };
    }
}

/// Extract Exception Class (EC) from ESR_EL2 syndrome (`bits [31:26]`).
#[inline]
pub fn syndrome_ec(syndrome: u64) -> u32 {
    ((syndrome >> 26) & 0x3f) as u32
}

/// Common ARM64 ESR_EL2 Exception Classes.
pub const EC_WFX: u32 = 0x01;
pub const EC_HVC64: u32 = 0x16;
pub const EC_SMC64: u32 = 0x17;
pub const EC_SYSREG: u32 = 0x18;
pub const EC_DATA_ABORT_LOWER: u32 = 0x24;

/// Decoded syndrome for `EC_DATA_ABORT_LOWER` when `ISV == 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyndromeDataAbort {
    pub isv: bool,
    pub access_size: u8,
    pub sign_extend: bool,
    pub srt: u8,
    pub sf: bool,
    pub is_write: bool,
}

impl SyndromeDataAbort {
    pub fn parse(syndrome: u64) -> Self {
        let isv = ((syndrome >> 24) & 1) != 0;
        let sas = ((syndrome >> 22) & 3) as u8;
        let sse = ((syndrome >> 21) & 1) != 0;
        let srt = ((syndrome >> 16) & 0x1f) as u8;
        let sf = ((syndrome >> 15) & 1) != 0;
        let wnr = ((syndrome >> 6) & 1) != 0;
        Self {
            isv,
            access_size: 1u8 << sas,
            sign_extend: sse,
            srt,
            sf,
            is_write: wnr,
        }
    }
}

pub fn link_check_symbol() -> usize {
    ffi::HV_REG_PC as usize
}
