//! Guest physical memory composite, HVF IRQ sink, and multi-vCPU live pause/resume barrier.

use anyhow::{Context, Result};
use nai_devices::{GuestMemory, IrqSink, MemoryDiscardSink};
use nai_hvf::ffi::{hv_vcpu_t, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE};
use nai_hvf::{GuestPhysReader, HvfVcpu, HvfVm, PacKeys, VcpuState};
use nai_snapshot::{
    CanonicalMemory, DiscardFastOutcome, GuestFreeBitmap, COW_CHUNK_BYTES, PAGE_SIZE,
};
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

/// Host physical memory discard/reuse sink connecting `VirtioBalloonBackend` to `MachineMemory`.
pub(crate) struct HvfMemoryDiscardSink {
    pub(crate) memory: Arc<MachineMemory>,
    pub(crate) vm: Arc<HvfVm>,
}

impl MemoryDiscardSink for HvfMemoryDiscardSink {
    fn discard_guest_batch(&self, ranges: &mut Vec<(u64, u64)>) -> u64 {
        self.memory.discard_guest_batch(&self.vm, ranges)
    }

    fn reuse_guest_pages(&self, gpas_16k: &[u64]) {
        self.memory.ram.reuse_guest_pages_madv_reuse(gpas_16k);
    }
}

/// Minimum contiguous file-backed COW range length eligible for `VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE`
/// when the range does not finish off the remaining COW pages of a `COW_CHUNK_BYTES` (64 KiB) chunk.
///
/// Matches `COW_CHUNK_BYTES` (64 KiB) so every full-chunk free immediately destroys its shadow
/// `vm_object` (`ref_count -> 0`), while smaller `< 64 KiB` tails that clear the last remaining
/// COW bits of a chunk are ALSO overwritten (coalescing `-1` VMA instead of splitting).
pub const MIN_COW_OVERWRITE_BYTES: u64 = COW_CHUNK_BYTES;

/// Sort and coalesce adjacent or overlapping 16 KiB-aligned guest physical `(gpa, len)` ranges.
///
/// Drops empty, unaligned, or overflowing entries in place.
pub fn coalesce_guest_ranges(ranges: &mut Vec<(u64, u64)>) {
    let page_mask = PAGE_SIZE - 1;
    ranges.retain(|&(gpa, len)| {
        len > 0
            && (gpa & page_mask) == 0
            && (len & page_mask) == 0
            && gpa.checked_add(len).is_some()
    });
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(gpa, len)| (gpa, len));
    let mut write_idx = 0usize;
    for read_idx in 1..ranges.len() {
        let (cur_gpa, cur_len) = ranges[write_idx];
        let cur_end = cur_gpa + cur_len;
        let (next_gpa, next_len) = ranges[read_idx];
        let next_end = next_gpa + next_len;
        if next_gpa <= cur_end {
            let merged_end = cur_end.max(next_end);
            ranges[write_idx].1 = merged_end - cur_gpa;
        } else {
            write_idx += 1;
            ranges[write_idx] = (next_gpa, next_len);
        }
    }
    ranges.truncate(write_idx + 1);
}

/// File-backed DAX mapping at the address selected by the machine.
pub struct DaxMapping {
    _file: std::fs::File,
    path: std::path::PathBuf,
    ptr: *mut std::ffi::c_void,
    gpa: u64,
    size: u64,
}

unsafe impl Send for DaxMapping {}
unsafe impl Sync for DaxMapping {}

impl DaxMapping {
    pub fn open(path: &std::path::Path, gpa: u64) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path)
            .with_context(|| format!("open NAIOS_DAX_FILE {}", path.display()))?;
        let raw_len = file.metadata()?.len();
        let size = (raw_len / PAGE_SIZE) * PAGE_SIZE;
        anyhow::ensure!(
            size > 0,
            "NAIOS_DAX_FILE {} is smaller than 16 KiB",
            path.display()
        );
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            anyhow::bail!(
                "mmap(MAP_PRIVATE) NAIOS_DAX_FILE {} failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        unsafe {
            let _ = libc::madvise(ptr, size as usize, libc::MADV_RANDOM);
        }
        tracing::info!(path = %path.display(), gpa, size, "opened NAIOS_DAX_FILE");
        Ok(Self {
            _file: file,
            path: path.to_path_buf(),
            ptr,
            gpa,
            size,
        })
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn gpa(&self) -> u64 {
        self.gpa
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

impl Drop for DaxMapping {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr, self.size as usize);
        }
    }
}

/// Guest DRAM and board-specific mappings outside the snapshot RAM range.
pub struct MachineMemory {
    pub ram: CanonicalMemory,
    regions: Vec<(CanonicalMemory, bool)>,
    pub dax: Option<DaxMapping>,
    guest_free_bitmap: Mutex<Option<GuestFreeBitmap>>,
    stage2_remap_lock: Mutex<()>,
    /// Whether file-backed COW segments may be replaced with fresh anonymous `vm_object`s
    /// via `VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE`. Disabled when `ParavirtualizedGraphics`
    /// runs with `enableProcessIsolation = YES`, because remote `ParavirtualizedGraphicsGPUTask`
    /// XPC workers hold `xpc_shmem` mappings of the original `vm_object`s and would lose
    /// coherency if the VMM swapped the underlying VMA to a new `vm_object`.
    allow_cow_overwrite: AtomicBool,
}

impl MachineMemory {
    pub fn new(ram: CanonicalMemory) -> Result<Self> {
        Self::new_with_options(ram, None, 0, &[])
    }

    pub(crate) fn new_with_options(
        ram: CanonicalMemory,
        dax_file: Option<&std::path::Path>,
        dax_gpa: u64,
        mappings: &[(u64, u64, bool)],
    ) -> Result<Self> {
        let mut regions = Vec::new();
        for &(base, size, executable) in mappings {
            regions.push((CanonicalMemory::allocate(base, size)?, executable));
        }
        if dax_file.is_some() {
            anyhow::ensure!(ram.guest_base() + ram.size() <= dax_gpa, "RAM overlaps DAX");
        }
        let dax = match dax_file {
            Some(path) => Some(DaxMapping::open(path, dax_gpa)?),
            None => None,
        };
        Ok(Self {
            ram,
            regions,
            dax,
            guest_free_bitmap: Mutex::new(None),
            stage2_remap_lock: Mutex::new(()),
            allow_cow_overwrite: AtomicBool::new(true),
        })
    }

    pub fn set_guest_free_bitmap(&self, fb: GuestFreeBitmap) {
        tracing::info!(
            bitmap_gpa = fb.bitmap_gpa,
            bitmap_bytes = fb.bitmap_bytes,
            first_pnum = fb.first_pnum,
            "registered guest XNU _vm_pages_free_masks bitmap"
        );
        *self.guest_free_bitmap.lock() = Some(fb);
    }

    pub fn guest_free_bitmap(&self) -> Option<GuestFreeBitmap> {
        *self.guest_free_bitmap.lock()
    }

    pub fn set_allow_cow_overwrite(&self, allow: bool) {
        self.allow_cow_overwrite.store(allow, Ordering::Release);
    }

    pub fn allow_cow_overwrite(&self) -> bool {
        self.allow_cow_overwrite.load(Ordering::Acquire)
    }

    /// Reclaim a 16 KiB-aligned guest RAM range back to host macOS.
    ///
    /// Splits mixed ranges along `cow_bitmap` boundaries so:
    /// - Pure anonymous segments (sparse holes + already-overwritten regions) go straight to
    ///   per-page `MADV_FREE_REUSABLE` down to 16 KiB with zero Stage-2 unmap or lock overhead.
    /// - File-backed COW segments use `hv_vm_unmap` -> `VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE`
    ///   -> `hv_vm_map` whenever `seg_len >= MIN_COW_OVERWRITE_BYTES` OR the segment clears
    ///   the last remaining COW bits of a 64 KiB chunk (dropping its shadow `vm_object`
    ///   `ref_count` to 0 and coalescing `-1` VMA).
    pub fn discard_guest_range(&self, vm: &HvfVm, gpa: u64, len: u64) -> Option<u64> {
        let range_end = gpa.checked_add(len)?;
        let mut cursor = gpa;
        let mut total_reclaimed = 0u64;

        while let Some((seg_end, is_cow)) = self.ram.next_cow_segment(cursor, range_end) {
            let seg_len = seg_end - cursor;
            if !is_cow {
                if let DiscardFastOutcome::Reclaimed(n) =
                    self.ram.discard_guest_range_fast(cursor, seg_len)
                {
                    total_reclaimed = total_reclaimed.saturating_add(n);
                }
            } else if !self.allow_cow_overwrite.load(Ordering::Acquire) {
                if let Some(n) = self.ram.discard_guest_range_madv_free(cursor, seg_len) {
                    total_reclaimed = total_reclaimed.saturating_add(n);
                }
            } else {
                let (completes_any, _) = self.ram.cow_segment_completes_chunk(cursor, seg_len);
                if seg_len < MIN_COW_OVERWRITE_BYTES && !completes_any {
                    if let Some(n) = self.ram.discard_guest_range_madv_free(cursor, seg_len) {
                        total_reclaimed = total_reclaimed.saturating_add(n);
                    }
                } else {
                    match self.ram.discard_guest_range_fast(cursor, seg_len) {
                        DiscardFastOutcome::Reclaimed(n) => {
                            total_reclaimed = total_reclaimed.saturating_add(n);
                        }
                        DiscardFastOutcome::Ignored => {}
                        DiscardFastOutcome::NeedsAnonOverwrite {
                            gpa: ow_gpa,
                            len: ow_len,
                            hva,
                        } => {
                            let _guard = self.stage2_remap_lock.lock();
                            let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
                            let mut overwrote = false;
                            if vm.unmap_memory(ow_gpa, ow_len as usize).is_ok() {
                                let ow_res =
                                    self.ram.overwrite_guest_range_with_anon(ow_gpa, ow_len);
                                let map_res = unsafe {
                                    vm.map_memory(
                                        hva as *mut std::ffi::c_void,
                                        ow_gpa,
                                        ow_len as usize,
                                        rwx,
                                    )
                                };
                                if let Err(err) = map_res {
                                    tracing::error!(
                                        gpa = ow_gpa,
                                        len = ow_len,
                                        %err,
                                        "failed to remap HVF Stage-2 range after anonymous overwrite"
                                    );
                                    return None;
                                }
                                if ow_res.is_ok() {
                                    total_reclaimed = total_reclaimed.saturating_add(ow_len);
                                    overwrote = true;
                                }
                            }
                            if !overwrote {
                                if let Some(n) =
                                    self.ram.discard_guest_range_madv_free(ow_gpa, ow_len)
                                {
                                    total_reclaimed = total_reclaimed.saturating_add(n);
                                }
                            }
                        }
                    }
                }
            }
            cursor = seg_end;
        }

        (total_reclaimed > 0).then_some(total_reclaimed)
    }

    /// Coalesce a batch of guest `(gpa, len)` ranges before reclaiming them so contiguous
    /// frees hit `FIXED | OVERWRITE` as a single larger VMA split and fewer Stage-2 remaps.
    pub fn discard_guest_batch(&self, vm: &HvfVm, ranges: &mut Vec<(u64, u64)>) -> u64 {
        coalesce_guest_ranges(ranges);
        let mut total = 0u64;
        for &(gpa, len) in ranges.iter() {
            if let Some(reclaimed) = self.discard_guest_range(vm, gpa, len) {
                total = total.saturating_add(reclaimed);
            }
        }
        total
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
            for (region, executable) in &self.regions {
                vm.map_memory(
                    region.hva_ptr() as *mut std::ffi::c_void,
                    region.guest_base(),
                    region.size() as usize,
                    if *executable {
                        rwx
                    } else {
                        HV_MEMORY_READ | HV_MEMORY_WRITE
                    },
                )?;
            }
            if let Some(ref dax) = self.dax {
                vm.map_memory(dax.ptr, dax.gpa, dax.size as usize, rwx)?;
                tracing::info!(
                    gpa = dax.gpa,
                    size = dax.size,
                    "mapped NAIOS_DAX_FILE into HVF Stage-2 (MAP_PRIVATE + RWX)"
                );
            }
        }
        Ok(())
    }

    fn region_for(&self, gpa: u64) -> Option<&CanonicalMemory> {
        if gpa >= self.ram.guest_base() && gpa < self.ram.guest_base() + self.ram.size() {
            Some(&self.ram)
        } else {
            self.regions
                .iter()
                .map(|(region, _)| region)
                .find(|region| {
                    gpa >= region.guest_base() && gpa < region.guest_base() + region.size()
                })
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
    guest_reset: AtomicBool,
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
            guest_reset: AtomicBool::new(false),
        }
    }

    pub(crate) fn register_handle(&self, idx: usize, handle: hv_vcpu_t) {
        let mut hs = self.vcpu_handles.lock();
        if idx < hs.len() {
            hs[idx] = Some(handle);
        }
    }

    fn kick_all(&self) {
        let hs: Vec<hv_vcpu_t> = self.vcpu_handles.lock().iter().filter_map(|&h| h).collect();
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
        while g.paused_count != 0 {
            self.pause_cv.wait(&mut g);
        }
    }

    /// Return `true` when vCPUs are currently paused (either for live snapshot or user `pause`).
    pub fn is_paused(&self) -> bool {
        self.pause_mu.lock().pause_requested
    }

    pub(crate) fn request_guest_reset(&self) {
        self.guest_reset.store(true, Ordering::Release);
        self.request_shutdown();
    }

    /// Read after the vCPU threads have joined, including a reset on a secondary.
    pub fn guest_reset_requested(&self) -> bool {
        self.guest_reset.load(Ordering::Acquire)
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
        // Always replace the previous generation, even on a failed register read.
        let state = vcpu
            .save_state(powered_on)
            .inspect_err(|e| tracing::error!(cpu=vcpu.index(), %e, "vCPU capture failed"))
            .ok();
        states.lock()[vcpu.index() as usize] = state;
        let mut g = self.pause_mu.lock();
        g.paused_count += 1;
        self.pause_cv.notify_all();
        while g.pause_requested && !self.shutdown_flag.load(Ordering::Relaxed) {
            self.pause_cv.wait(&mut g);
        }
        g.paused_count -= 1;
        self.pause_cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_reset_survives_shutdown_from_another_vcpu() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let control = LiveControl::new(2, shutdown.clone());
        assert!(!control.guest_reset_requested());
        control.request_guest_reset();
        assert!(shutdown.load(Ordering::Acquire));
        control.request_shutdown();
        assert!(control.guest_reset_requested());

        let control = LiveControl::new(2, Arc::new(AtomicBool::new(false)));
        control.request_shutdown();
        assert!(!control.guest_reset_requested());
    }

    #[test]
    fn coalesce_merges_adjacent_overlapping_and_filters_invalid() {
        let p = PAGE_SIZE;
        let base = 0x1_0000_0000u64;
        let mut ranges = vec![
            (base + 3 * p, p),
            (base + p, p),
            (base + 2 * p, p),
            (base + p, 2 * p), // overlapping duplicate
            (base + 10 * p, p),
            (base + 11 * p, 7 * p), // merges to 8 * p == 128 KiB
            (base + 4096, p),       // unaligned gpa -> dropped
            (base + 20 * p, 0),     // zero len -> dropped
            (u64::MAX - p + 1, p),  // overflow -> dropped
        ];
        coalesce_guest_ranges(&mut ranges);
        assert_eq!(ranges, vec![(base + p, 3 * p), (base + 10 * p, 8 * p),]);
        assert!(ranges[0].1 < MIN_COW_OVERWRITE_BYTES);
        assert!(ranges[1].1 >= MIN_COW_OVERWRITE_BYTES);
    }

    #[test]
    fn allow_cow_overwrite_defaults_true_and_toggles() {
        let ram = CanonicalMemory::allocate(0x1_0000_0000, PAGE_SIZE * 4).expect("alloc ram");
        let mem = MachineMemory::new(ram).expect("new MachineMemory");
        assert!(mem.allow_cow_overwrite());
        mem.set_allow_cow_overwrite(false);
        assert!(!mem.allow_cow_overwrite());
        mem.set_allow_cow_overwrite(true);
        assert!(mem.allow_cow_overwrite());
    }
}
