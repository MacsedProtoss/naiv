//! Guest physical memory composite, HVF IRQ sink, and multi-vCPU live pause/resume barrier.

use anyhow::{Context, Result};
use nai_devices::{GuestMemory, IrqSink};
use nai_hvf::ffi::{hv_vcpu_t, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE};
use nai_hvf::{GuestPhysReader, HvfVcpu, HvfVm, PacKeys, VcpuState};
use nai_protocol::{CONFIG_BLOCK_BASE, CONFIG_BLOCK_SIZE, FIRMWARE_BASE, FIRMWARE_SIZE};
use nai_snapshot::{CanonicalMemory, DiscardFastOutcome};
use parking_lot::{Condvar, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// HVF GICv3 IRQ sink wired directly into `HvfVm`.
pub(crate) struct HvfIrqSink {
    pub(crate) vm: Arc<HvfVm>,
}

impl IrqSink for HvfIrqSink {
    fn set_spi(&self, intid: u32, level: bool) {
        let _ = self.vm.set_spi(intid, level);
    }

    fn send_msi(&self, address: u64, intid: u32) {
        let _ = self.vm.send_msi(address, intid);
    }
}

/// Composite guest memory supporting RAM (`0x1_0000_0000+`), Firmware (`0x0010_0000`), and Config Block (`0x0040_0000`).
pub struct MachineMemory {
    pub ram: CanonicalMemory,
    pub firmware: CanonicalMemory,
    pub config_block: CanonicalMemory,
    stage2_remap_lock: Mutex<()>,
}

impl MachineMemory {
    pub fn new(ram: CanonicalMemory) -> Result<Self> {
        let firmware = CanonicalMemory::allocate(FIRMWARE_BASE, FIRMWARE_SIZE)?;
        let config_block = CanonicalMemory::allocate(CONFIG_BLOCK_BASE, CONFIG_BLOCK_SIZE)?;
        Ok(Self {
            ram,
            firmware,
            config_block,
            stage2_remap_lock: Mutex::new(()),
        })
    }

    /// Reclaim a 16 KiB-aligned guest RAM range back to host macOS.
    ///
    /// - Fast path (anonymous `VM_MEMORY_MALLOC` pages): `MADV_FREE_REUSABLE` immediately
    ///   drops `phys_footprint` without touching HVF Stage-2 mappings.
    /// - File-backed COW path (forked snapshot layers where `MADV_FREE_REUSABLE` fails):
    ///   unmaps the Stage-2 sub-range, overwrites the HVA with fresh unfaulted anonymous
    ///   `VM_MEMORY_MALLOC` zero pages (`VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE`), and remaps
    ///   Stage-2 — matching Firecracker's `MAP_FIXED | MAP_ANONYMOUS` reclaim strategy while
    ///   keeping Apple Silicon HVF Stage-2 PTEs 100% coherent.
    pub fn discard_guest_range(&self, vm: &HvfVm, gpa: u64, len: u64) -> Option<u64> {
        match self.ram.discard_guest_range_fast(gpa, len) {
            DiscardFastOutcome::Reclaimed(n) => Some(n),
            DiscardFastOutcome::Ignored => None,
            DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, hva } => {
                let _guard = self.stage2_remap_lock.lock();
                let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
                if vm.unmap_memory(gpa, len as usize).is_ok() {
                    let ow_res = self.ram.overwrite_guest_range_with_anon(gpa, len);
                    let map_res = unsafe {
                        vm.map_memory(hva as *mut std::ffi::c_void, gpa, len as usize, rwx)
                    };
                    if let Err(err) = map_res {
                        tracing::error!(
                            gpa,
                            len,
                            %err,
                            "failed to remap HVF Stage-2 range after anonymous overwrite"
                        );
                        return None;
                    }
                    if ow_res.is_ok() {
                        return Some(len);
                    }
                }
                self.ram.discard_guest_range_madv_free(gpa, len)
            }
        }
    }

    pub fn map_into_vm(&self, vm: &HvfVm) -> Result<()> {
        let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        unsafe {
            vm.map_memory(
                self.ram.hva_ptr() as *mut std::ffi::c_void,
                self.ram.guest_base(),
                self.ram.size() as usize,
                rwx,
            )?;
            // CRITICAL: Ambrosia stores its `.bss`, `static mut L1/L2`, `SLOT`, and stack
            // inside `[0x0010_0000, 0x0020_0000)` so Firmware MUST be mapped RWX!
            vm.map_memory(
                self.firmware.hva_ptr() as *mut std::ffi::c_void,
                self.firmware.guest_base(),
                self.firmware.size() as usize,
                rwx,
            )?;
            vm.map_memory(
                self.config_block.hva_ptr() as *mut std::ffi::c_void,
                self.config_block.guest_base(),
                self.config_block.size() as usize,
                HV_MEMORY_READ | HV_MEMORY_WRITE,
            )?;
        }
        Ok(())
    }

    fn region_for(&self, gpa: u64) -> Option<&CanonicalMemory> {
        if gpa >= self.ram.guest_base() && gpa < self.ram.guest_base() + self.ram.size() {
            Some(&self.ram)
        } else if gpa >= self.firmware.guest_base()
            && gpa < self.firmware.guest_base() + self.firmware.size()
        {
            Some(&self.firmware)
        } else if gpa >= self.config_block.guest_base()
            && gpa < self.config_block.guest_base() + self.config_block.size()
        {
            Some(&self.config_block)
        } else {
            None
        }
    }
}

impl GuestMemory for MachineMemory {
    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()> {
        let region = self
            .region_for(gpa)
            .with_context(|| format!("GPA {gpa:#x} outside mapped guest memory"))?;
        region.read_bytes(gpa, dst)
    }

    fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()> {
        let region = self
            .region_for(gpa)
            .with_context(|| format!("GPA {gpa:#x} outside mapped guest memory"))?;
        region.write_bytes(gpa, src)
    }

    fn translate_hva(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let region = self.region_for(gpa)?;
        region.translate_hva(gpa, len)
    }
}

impl GuestPhysReader for MachineMemory {
    fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut buf = [0u8; 4];
        GuestMemory::read_bytes(self, gpa, &mut buf).ok()?;
        Some(u32::from_le_bytes(buf))
    }

    fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        GuestMemory::read_bytes(self, gpa, &mut buf).ok()?;
        Some(u64::from_le_bytes(buf))
    }
}

/// Secondary vCPU wake-up state driven by `PSCI CPU_ON`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SecondaryStart {
    pub(crate) entry_point: u64,
    pub(crate) context_id: u64,
    pub(crate) pac_keys: PacKeys,
}

struct PauseBarrier {
    pause_requested: bool,
    paused_count: usize,
    total_vcpus: usize,
}

/// Thread-safe handle allowing the control socket to pause all vCPUs, snapshot live, and resume or stop.
pub struct LiveControl {
    pause_mu: Mutex<PauseBarrier>,
    pause_cv: Condvar,
    vcpu_handles: Mutex<Vec<Option<hv_vcpu_t>>>,
    shutdown_flag: Arc<AtomicBool>,
}

impl LiveControl {
    pub(crate) fn new(total_vcpus: usize, shutdown_flag: Arc<AtomicBool>) -> Self {
        Self {
            pause_mu: Mutex::new(PauseBarrier {
                pause_requested: false,
                paused_count: 0,
                total_vcpus,
            }),
            pause_cv: Condvar::new(),
            vcpu_handles: Mutex::new(vec![None; total_vcpus]),
            shutdown_flag,
        }
    }

    pub(crate) fn register_handle(&self, idx: usize, handle: hv_vcpu_t) {
        let mut hs = self.vcpu_handles.lock();
        if idx < hs.len() {
            hs[idx] = Some(handle);
        }
    }

    fn kick_all(&self) {
        let hs: Vec<hv_vcpu_t> = self
            .vcpu_handles
            .lock()
            .iter()
            .filter_map(|&h| h)
            .collect();
        let _ = HvfVm::kick_vcpus(&hs);
    }

    /// Synchronously pause all vCPUs at a clean barrier (and save their live `VcpuState`s).
    pub fn pause_all(&self) {
        let mut g = self.pause_mu.lock();
        g.pause_requested = true;
        drop(g);
        self.kick_all();

        let mut g = self.pause_mu.lock();
        while g.paused_count < g.total_vcpus && !self.shutdown_flag.load(Ordering::Relaxed) {
            self.pause_cv.wait_for(&mut g, Duration::from_millis(50));
            if g.paused_count < g.total_vcpus {
                drop(g);
                self.kick_all();
                g = self.pause_mu.lock();
            }
        }
    }

    /// Release all paused vCPUs to continue execution.
    pub fn resume_all(&self) {
        let mut g = self.pause_mu.lock();
        g.pause_requested = false;
        self.pause_cv.notify_all();
    }

    /// Request graceful VM shutdown and kick all vCPUs out of `hv_vcpu_run`.
    pub fn request_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        {
            let mut g = self.pause_mu.lock();
            g.pause_requested = false;
            self.pause_cv.notify_all();
        }
        self.kick_all();
    }

    pub(crate) fn check_pause_point(
        &self,
        vcpu: &HvfVcpu,
        states: &Mutex<Vec<Option<VcpuState>>>,
        powered_on: bool,
    ) {
        let g = self.pause_mu.lock();
        if !g.pause_requested {
            return;
        }
        // Snapshot this vCPU's live register state before blocking on the barrier
        drop(g);
        if let Ok(st) = vcpu.save_state(powered_on) {
            let mut s = states.lock();
            if (vcpu.index() as usize) < s.len() {
                s[vcpu.index() as usize] = Some(st);
            }
        }
        let mut g = self.pause_mu.lock();
        g.paused_count += 1;
        self.pause_cv.notify_all();
        while g.pause_requested && !self.shutdown_flag.load(Ordering::Relaxed) {
            self.pause_cv.wait(&mut g);
        }
        g.paused_count = g.paused_count.saturating_sub(1);
    }
}
