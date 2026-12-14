//! macOS Mach VM COW memory composition (`MAP_PRIVATE` + `mach_vm_remap(copy=TRUE)`)
//! and incremental `!EXTERNAL` dirty page export via `mach_vm_page_range_query`.

use crate::ranges::{RamRange, RamRangeTable, PAGE_SIZE};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::GuestMemory;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "macos")]
mod mach_ffi {
    pub type KernReturn = libc::c_int;
    pub type VmMap = libc::c_uint;
    pub type MachVmAddress = u64;
    pub type MachVmSize = u64;
    pub type MachVmOffset = u64;
    pub type VmProt = libc::c_int;
    pub type VmInherit = libc::c_uint;

    pub const KERN_SUCCESS: KernReturn = 0;
    pub const VM_FLAGS_FIXED: libc::c_int = 0x0000_0000;
    pub const VM_FLAGS_ANYWHERE: libc::c_int = 0x0000_0001;
    pub const VM_FLAGS_OVERWRITE: libc::c_int = 0x0000_4000;
    pub const VM_INHERIT_NONE: VmInherit = 2;

    // Exact constants from <mach/vm_statistics.h>
    pub const VM_PAGE_QUERY_PAGE_PRESENT: i32 = 0x0001;
    pub const VM_PAGE_QUERY_PAGE_DIRTY: i32 = 0x0008;
    pub const VM_PAGE_QUERY_PAGE_PAGED_OUT: i32 = 0x0010;
    pub const VM_PAGE_QUERY_PAGE_COPIED: i32 = 0x0020;
    pub const VM_PAGE_QUERY_PAGE_EXTERNAL: i32 = 0x0080;
    pub const VM_PAGE_QUERY_PAGE_REUSABLE: i32 = 0x0800;

    extern "C" {
        pub fn mach_task_self() -> VmMap;

        pub fn mach_vm_allocate(
            target: VmMap,
            address: *mut MachVmAddress,
            size: MachVmSize,
            flags: libc::c_int,
        ) -> KernReturn;

        pub fn mach_vm_deallocate(
            target: VmMap,
            address: MachVmAddress,
            size: MachVmSize,
        ) -> KernReturn;

        pub fn mach_vm_remap(
            target_task: VmMap,
            target_address: *mut MachVmAddress,
            size: MachVmSize,
            mask: MachVmOffset,
            flags: libc::c_int,
            src_task: VmMap,
            src_address: MachVmAddress,
            copy: libc::c_int,
            cur_protection: *mut VmProt,
            max_protection: *mut VmProt,
            inheritance: VmInherit,
        ) -> KernReturn;

        pub fn mach_vm_page_range_query(
            target_map: VmMap,
            address: MachVmOffset,
            size: MachVmSize,
            dispositions: MachVmAddress,
            dispositions_count: *mut MachVmSize,
        ) -> KernReturn;
    }
}

/// A read-only `MAP_PRIVATE` mapping of a snapshot RAM file (`ram.base` or `ram.delta`).
struct MmapLayer {
    ptr: *mut libc::c_void,
    len: usize,
    _file: File,
}

unsafe impl Send for MmapLayer {}
unsafe impl Sync for MmapLayer {}

impl MmapLayer {
    fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open ram layer {}", path.display()))?;
        let len = file.metadata()?.len() as usize;
        ensure!(len > 0 && len % (PAGE_SIZE as usize) == 0, "ram layer size invalid: {len}");
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap MAP_PRIVATE failed for {}", path.display()));
        }
        Ok(Self {
            ptr,
            len,
            _file: file,
        })
    }

    fn base_addr(&self) -> u64 {
        self.ptr as u64
    }
}

impl Drop for MmapLayer {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }
}

/// Layer descriptor ordered from oldest (base) to newest (topmost delta).
#[derive(Clone, Debug)]
pub struct MemoryLayerSpec {
    pub data_path: std::path::PathBuf,
    /// Sparse `VMACRNG1` range table overlaying `data_path` (`ram.ranges`).
    pub ranges_path: std::path::PathBuf,
}

/// Contiguous canonical HVA guest RAM region mapped as a single `hv_vm_map` slot.
/// Supports zero-copy multi-layer COW stacking via `mach_vm_remap(copy = TRUE)`
/// and incremental dirty-page export via `mach_vm_page_range_query`.
pub struct CanonicalMemory {
    guest_base: u64,
    hva_base: u64,
    size: u64,
    /// Backing layer mappings retained for diagnostic visibility; once remapped with
    /// `copy = TRUE`, Mach VM holds independent COW references to the underlying pager objects.
    _layers: Vec<MmapLayer>,
    /// 1-bit-per-16KiB-page bitmap of ranges backed by file-mapped COW snapshot layers
    /// (`mach_vm_remap(..., copy = TRUE)`). Empty for freshly allocated anonymous RAM.
    ///
    /// On macOS XNU (`osfmk/vm/vm_map.c:vm_map_reusable_pages`), `madvise(MADV_FREE_REUSABLE)`
    /// silently returns `0` as a no-op when `vm_object_no_shadowing(object)` is false.
    /// Tracking COW pages in this 32 KiB bitmap (for 4 GiB RAM) lets `discard_guest_range_fast`
    /// route file-backed COW ranges to `VM_FLAGS_OVERWRITE` in O(1) with zero extra syscalls.
    cow_bitmap: Vec<AtomicU64>,
}

unsafe impl Send for CanonicalMemory {}
unsafe impl Sync for CanonicalMemory {}

impl CanonicalMemory {
    fn set_cow_bits(&self, offset: u64, len: u64) {
        if self.cow_bitmap.is_empty() {
            return;
        }
        let start_pg = (offset / PAGE_SIZE) as usize;
        let end_pg = ((offset + len) / PAGE_SIZE) as usize;
        let mut pg = start_pg;
        while pg < end_pg {
            let word = pg / 64;
            let bit = pg % 64;
            let run = (end_pg - pg).min(64 - bit);
            let mask = if run == 64 {
                u64::MAX
            } else {
                ((1u64 << run) - 1) << bit
            };
            self.cow_bitmap[word].fetch_or(mask, Ordering::Relaxed);
            pg += run;
        }
    }

    fn clear_cow_bits(&self, offset: u64, len: u64) {
        if self.cow_bitmap.is_empty() {
            return;
        }
        let start_pg = (offset / PAGE_SIZE) as usize;
        let end_pg = ((offset + len) / PAGE_SIZE) as usize;
        let mut pg = start_pg;
        while pg < end_pg {
            let word = pg / 64;
            let bit = pg % 64;
            let run = (end_pg - pg).min(64 - bit);
            let mask = if run == 64 {
                u64::MAX
            } else {
                ((1u64 << run) - 1) << bit
            };
            self.cow_bitmap[word].fetch_and(!mask, Ordering::Relaxed);
            pg += run;
        }
    }

    fn has_any_cow_bit(&self, offset: u64, len: u64) -> bool {
        if self.cow_bitmap.is_empty() {
            return false;
        }
        let start_pg = (offset / PAGE_SIZE) as usize;
        let end_pg = ((offset + len) / PAGE_SIZE) as usize;
        let mut pg = start_pg;
        while pg < end_pg {
            let word = pg / 64;
            let bit = pg % 64;
            let run = (end_pg - pg).min(64 - bit);
            let mask = if run == 64 {
                u64::MAX
            } else {
                ((1u64 << run) - 1) << bit
            };
            if (self.cow_bitmap[word].load(Ordering::Relaxed) & mask) != 0 {
                return true;
            }
            pg += run;
        }
        false
    }

    /// Allocate fresh zero-filled canonical guest RAM of `size` bytes (16 KiB aligned).
    pub fn allocate(guest_base: u64, size: u64) -> Result<Self> {
        ensure!(size > 0 && size % PAGE_SIZE == 0, "RAM size must be 16 KiB aligned");
        #[cfg(target_os = "macos")]
        {
            let mut addr: mach_ffi::MachVmAddress = 0;
            // Tag with VM_MEMORY_MALLOC (1 << 24) so madvise(MADV_FREE_REUSABLE) immediately
            // drops physical footprint on macOS without breaking hv_vm_map stage-2 mappings.
            let alloc_flags = mach_ffi::VM_FLAGS_ANYWHERE | (1 << 24);
            let kr = unsafe {
                mach_ffi::mach_vm_allocate(
                    mach_ffi::mach_task_self(),
                    &mut addr,
                    size,
                    alloc_flags,
                )
            };
            if kr != mach_ffi::KERN_SUCCESS {
                bail!("mach_vm_allocate({size}) failed with kern_return={kr}");
            }
            Ok(Self {
                guest_base,
                hva_base: addr,
                size,
                _layers: Vec::new(),
                cow_bitmap: Vec::new(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (guest_base, size);
            bail!("CanonicalMemory requires macOS");
        }
    }

    /// Compose canonical guest RAM from an ordered stack of snapshot layers (oldest -> newest).
    ///
    /// Fast path (APFS native sparse `ram.base`): when `specs[0]` is a single full-RAM range
    /// covering `[0, ram_size)`, map `specs[0].data_path` directly with ONE `mmap(MAP_PRIVATE)`
    /// call (1 VMA instead of 100k+ fragmented `mach_vm_remap` VMAs, avoiding ~450 MiB/VM of
    /// host kernel wired VMA metadata and multi-second restore latency).
    ///
    /// Delta layers (`specs[1..]`) and legacy packed-sparse bases overlay via `mach_vm_remap`.
    ///
    /// TODO: Support OverlayBD-backed memory snapshots (e.g. via macOS FSKit v3
    /// `FSVolumeDataCacheHandler` or Hypervisor Stage-2 lazy pager) for distributed
    /// remote demand-paging.
    pub fn compose_from_layers(
        guest_base: u64,
        ram_size: u64,
        specs: &[MemoryLayerSpec],
    ) -> Result<Self> {
        ensure!(
            specs.len() <= nai_protocol::MAX_SNAPSHOT_LAYERS,
            "snapshot chain depth {} exceeds max {}",
            specs.len(),
            nai_protocol::MAX_SNAPSHOT_LAYERS
        );
        #[cfg(target_os = "macos")]
        {
            if let Some(first) = specs.first() {
                let first_table = RamRangeTable::read_from_file(&first.ranges_path)?;
                ensure!(
                    first_table.ram_size == ram_size,
                    "range table ram_size {} != expected {}",
                    first_table.ram_size,
                    ram_size
                );
                let is_full_single_mmap = first_table.ranges.len() == 1
                    && first_table.ranges[0].guest_offset == 0
                    && first_table.ranges[0].file_offset == 0
                    && first_table.ranges[0].len == ram_size;

                if is_full_single_mmap {
                    let file = File::open(&first.data_path).with_context(|| {
                        format!("open full sparse base {}", first.data_path.display())
                    })?;
                    let file_len = file.metadata()?.len();
                    ensure!(
                        file_len >= ram_size,
                        "full sparse base {} length {} < ram_size {}",
                        first.data_path.display(),
                        file_len,
                        ram_size
                    );
                    let ptr = unsafe {
                        libc::mmap(
                            ptr::null_mut(),
                            ram_size as usize,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE,
                            file.as_raw_fd(),
                            0,
                        )
                    };
                    if ptr == libc::MAP_FAILED {
                        bail!(
                            "mmap(MAP_PRIVATE, len=0x{ram_size:x}) failed for {}: {}",
                            first.data_path.display(),
                            std::io::Error::last_os_error()
                        );
                    }
                    let num_words = ((ram_size / PAGE_SIZE) as usize).div_ceil(64);
                    let mem = Self {
                        guest_base,
                        hva_base: ptr as u64,
                        size: ram_size,
                        _layers: Vec::new(),
                        cow_bitmap: (0..num_words).map(|_| AtomicU64::new(u64::MAX)).collect(),
                    };
                    if specs.len() > 1 {
                        let task = unsafe { mach_ffi::mach_task_self() };
                        let mut mem = mem;
                        for spec in &specs[1..] {
                            let table = RamRangeTable::read_from_file(&spec.ranges_path)?;
                            ensure!(
                                table.ram_size == ram_size,
                                "range table ram_size {} != expected {}",
                                table.ram_size,
                                ram_size
                            );
                            if table.ranges.is_empty() {
                                continue;
                            }
                            let layer = MmapLayer::open(&spec.data_path)?;
                            for r in &table.ranges {
                                ensure!(
                                    r.file_offset + r.len <= layer.len as u64,
                                    "range exceeds ram layer file length"
                                );
                                Self::remap_range(
                                    task,
                                    mem.hva_base + r.guest_offset,
                                    layer.base_addr() + r.file_offset,
                                    r.len,
                                )?;
                                mem.set_cow_bits(r.guest_offset, r.len);
                            }
                            mem._layers.push(layer);
                        }
                        return Ok(mem);
                    }
                    return Ok(mem);
                }
            }
        }

        let mut mem = Self::allocate(guest_base, ram_size)?;
        if !specs.is_empty() {
            let num_words = ((ram_size / PAGE_SIZE) as usize).div_ceil(64);
            mem.cow_bitmap = (0..num_words).map(|_| AtomicU64::new(0)).collect();
        }
        #[cfg(target_os = "macos")]
        {
            let task = unsafe { mach_ffi::mach_task_self() };
            for spec in specs {
                let table = RamRangeTable::read_from_file(&spec.ranges_path)?;
                ensure!(
                    table.ram_size == ram_size,
                    "range table ram_size {} != expected {}",
                    table.ram_size,
                    ram_size
                );
                if table.ranges.is_empty() {
                    continue;
                }
                let layer = MmapLayer::open(&spec.data_path)?;
                for r in &table.ranges {
                    ensure!(
                        r.file_offset + r.len <= layer.len as u64,
                        "range exceeds ram layer file length"
                    );
                    Self::remap_range(
                        task,
                        mem.hva_base + r.guest_offset,
                        layer.base_addr() + r.file_offset,
                        r.len,
                    )?;
                    mem.set_cow_bits(r.guest_offset, r.len);
                }
                mem._layers.push(layer);
            }
        }
        Ok(mem)
    }

    #[cfg(target_os = "macos")]
    fn remap_range(
        task: mach_ffi::VmMap,
        dst_hva: u64,
        src_hva: u64,
        len: u64,
    ) -> Result<()> {
        let mut target = dst_hva;
        let mut cur_prot: mach_ffi::VmProt = 0;
        let mut max_prot: mach_ffi::VmProt = 0;
        let kr = unsafe {
            mach_ffi::mach_vm_remap(
                task,
                &mut target,
                len,
                0,
                mach_ffi::VM_FLAGS_FIXED | mach_ffi::VM_FLAGS_OVERWRITE,
                task,
                src_hva,
                1, // copy = TRUE (COW!)
                &mut cur_prot,
                &mut max_prot,
                mach_ffi::VM_INHERIT_NONE,
            )
        };
        if kr != mach_ffi::KERN_SUCCESS {
            bail!(
                "mach_vm_remap(dst=0x{dst_hva:x}, src=0x{src_hva:x}, len=0x{len:x}) failed: kr={kr}"
            );
        }
        Ok(())
    }

    pub fn guest_base(&self) -> u64 {
        self.guest_base
    }

    pub fn hva_ptr(&self) -> *mut u8 {
        self.hva_base as *mut u8
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// Outcome of [`CanonicalMemory::discard_guest_range_fast`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscardFastOutcome {
    /// Reclaimed directly via `MADV_FREE_REUSABLE` (anonymous `VM_MEMORY_MALLOC` pages).
    Reclaimed(u64),
    /// Range includes file-backed COW snapshot pages (`MADV_FREE_REUSABLE` rejected it).
    /// Callers with an active HVF Stage-2 mapping should unmap `[gpa, gpa + len)`,
    /// call [`CanonicalMemory::overwrite_guest_range_with_anon`], and remap `[gpa, gpa + len)`.
    NeedsAnonOverwrite { gpa: u64, len: u64, hva: u64 },
    /// Unaligned, empty, or out-of-bounds range.
    Ignored,
}

impl CanonicalMemory {
    /// Fast-path guest page discard using `MADV_FREE_REUSABLE`.
    ///
    /// Returns [`DiscardFastOutcome::NeedsAnonOverwrite`] when the range covers
    /// file-backed COW snapshot pages where macOS rejects `MADV_FREE_REUSABLE`.
    pub fn discard_guest_range_fast(&self, gpa: u64, len: u64) -> DiscardFastOutcome {
        if len == 0 || (gpa & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
            return DiscardFastOutcome::Ignored;
        }
        let Some(offset) = gpa.checked_sub(self.guest_base) else {
            return DiscardFastOutcome::Ignored;
        };
        let Some(end) = offset.checked_add(len) else {
            return DiscardFastOutcome::Ignored;
        };
        if end > self.size {
            return DiscardFastOutcome::Ignored;
        }
        #[cfg(target_os = "macos")]
        {
            let hva = self.hva_base + offset;
            if self.has_any_cow_bit(offset, len) {
                // Only split the single MAP_PRIVATE VMA via `overwrite_guest_range_with_anon`
                // if at least one page in [hva, hva + len) is actually a private COW-broken
                // page consuming phys_footprint. Untouched APFS sparse holes and clean shared
                // `ram.base` pages (`EXTERNAL`) consume 0 private footprint — skipping them
                // prevents `free_page_report` from shattering the 1-VMA base into 400k+ VMAs.
                let num_pages = (len / PAGE_SIZE) as usize;
                let mut stack_buf = [0i32; 64];
                let mut heap_buf = Vec::new();
                let disps: &mut [i32] = if num_pages <= stack_buf.len() {
                    &mut stack_buf[..num_pages]
                } else {
                    heap_buf.resize(num_pages, 0);
                    &mut heap_buf
                };
                let mut count = num_pages as mach_ffi::MachVmSize;
                let kr = unsafe {
                    mach_ffi::mach_vm_page_range_query(
                        mach_ffi::mach_task_self(),
                        hva,
                        len,
                        disps.as_mut_ptr() as u64,
                        &mut count,
                    )
                };
                if kr == mach_ffi::KERN_SUCCESS {
                    let has_private_cow = disps[..count as usize].iter().any(|&d| {
                        let is_external = (d & mach_ffi::VM_PAGE_QUERY_PAGE_EXTERNAL) != 0;
                        let is_active = (d
                            & (mach_ffi::VM_PAGE_QUERY_PAGE_PRESENT
                                | mach_ffi::VM_PAGE_QUERY_PAGE_DIRTY
                                | mach_ffi::VM_PAGE_QUERY_PAGE_PAGED_OUT
                                | mach_ffi::VM_PAGE_QUERY_PAGE_COPIED))
                            != 0;
                        is_active && !is_external
                    });
                    if !has_private_cow {
                        return DiscardFastOutcome::Ignored;
                    }
                }
                return DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, hva };
            }
            let rc = unsafe {
                libc::madvise(hva as *mut libc::c_void, len as usize, libc::MADV_FREE_REUSABLE)
            };
            if rc == 0 {
                DiscardFastOutcome::Reclaimed(len)
            } else {
                DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, hva }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = offset;
            DiscardFastOutcome::Ignored
        }
    }

    /// Replace a validated 16 KiB-aligned guest range with fresh unfaulted anonymous
    /// `VM_MEMORY_MALLOC` zero pages (`VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE`), matching
    /// Firecracker's `mmap(MAP_FIXED | MAP_ANONYMOUS | MAP_PRIVATE)` strategy for
    /// snapshot-backed COW pages.
    ///
    /// Immediately drops file-backed COW `phys_footprint` to 0 and converts the range
    /// permanently into `VM_MEMORY_MALLOC` so future frees succeed via `MADV_FREE_REUSABLE`.
    ///
    /// # Safety / HVF Coherence
    /// On macOS Apple Silicon, `Hypervisor.framework` does NOT auto-invalidate Stage-2
    /// PTEs on `VM_FLAGS_OVERWRITE`. Callers MUST `hv_vm_unmap(gpa, len)` before calling
    /// this and `hv_vm_map(hva, gpa, len, rwx)` afterwards.
    pub fn overwrite_guest_range_with_anon(&self, gpa: u64, len: u64) -> Result<()> {
        ensure!(
            len > 0 && (gpa & (PAGE_SIZE - 1)) == 0 && (len & (PAGE_SIZE - 1)) == 0,
            "overwrite_guest_range_with_anon requires 16 KiB alignment"
        );
        let offset = gpa
            .checked_sub(self.guest_base)
            .context("gpa below guest_base")?;
        ensure!(
            offset.checked_add(len).is_some_and(|end| end <= self.size),
            "overwrite_guest_range_with_anon out of bounds"
        );
        #[cfg(target_os = "macos")]
        {
            let mut target = self.hva_base + offset;
            let kr = unsafe {
                mach_ffi::mach_vm_allocate(
                    mach_ffi::mach_task_self(),
                    &mut target,
                    len,
                    mach_ffi::VM_FLAGS_FIXED | mach_ffi::VM_FLAGS_OVERWRITE | (1 << 24),
                )
            };
            if kr != mach_ffi::KERN_SUCCESS {
                bail!(
                    "mach_vm_allocate(FIXED|OVERWRITE, hva=0x{target:x}, len=0x{len:x}) failed: kr={kr}"
                );
            }
            self.clear_cow_bits(offset, len);
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = offset;
            bail!("overwrite_guest_range_with_anon requires macOS");
        }
    }

    /// Fallback `MADV_FREE` reclaim (does not require Stage-2 remap).
    pub fn discard_guest_range_madv_free(&self, gpa: u64, len: u64) -> Option<u64> {
        if len == 0 || (gpa & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
            return None;
        }
        let offset = gpa.checked_sub(self.guest_base)?;
        if offset.checked_add(len)? > self.size {
            return None;
        }
        #[cfg(target_os = "macos")]
        {
            let hva = (self.hva_base + offset) as *mut libc::c_void;
            let rc = unsafe { libc::madvise(hva, len as usize, libc::MADV_FREE) };
            (rc == 0).then_some(len)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = offset;
            None
        }
    }

    /// Reclaim a 16 KiB-aligned guest physical memory range back to host macOS
    /// (non-HVF / fallback helper using `MADV_FREE_REUSABLE` then `MADV_FREE`).
    pub fn discard_guest_range(&self, gpa: u64, len: u64) -> Option<u64> {
        match self.discard_guest_range_fast(gpa, len) {
            DiscardFastOutcome::Reclaimed(n) => Some(n),
            DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, .. } => {
                self.discard_guest_range_madv_free(gpa, len)
            }
            DiscardFastOutcome::Ignored => None,
        }
    }

    /// Safely read a little-endian `(u64, u64)` descriptor pair from guest RAM.
    pub fn read_u64_pair(&self, gpa: u64) -> Option<(u64, u64)> {
        let offset = gpa.checked_sub(self.guest_base)?;
        if offset.checked_add(16)? > self.size {
            return None;
        }
        let mut buf = [0u8; 16];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self.hva_base + offset) as *const u8,
                buf.as_mut_ptr(),
                16,
            );
        }
        let a = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let b = u64::from_le_bytes(buf[8..16].try_into().ok()?);
        Some((a, b))
    }

    /// Export a sparse base RAM snapshot (`ram.base` + `ram.ranges`), skipping unfaulted
    /// zero pages and clean `MADV_FREE_REUSABLE` pages.
    ///
    /// When restored via [`CanonicalMemory::compose_from_layers`], all omitted ranges stay
    /// native `VM_MEMORY_MALLOC` anonymous zero pages instead of file-backed COW mappings,
    /// dramatically shrinking `ram.base` on disk and letting forked VMs reclaim newly
    /// allocated guest RAM immediately via `MADV_FREE_REUSABLE`.
    pub fn export_sparse_base(
        &self,
        base_path: &Path,
        ranges_path: &Path,
    ) -> Result<RamRangeTable> {
        self.export_sparse_ranges(base_path, ranges_path, true)
    }

    /// Query every 16 KiB page via `mach_vm_page_range_query` and export ALL pages that are
    /// resident/dirty/paged-out/copied and NOT clean external file-backed pages (`!EXTERNAL`).
    ///
    /// This captures anonymous COW-broken pages, compressed/swapped-out anonymous pages,
    /// and freshly faulted guest pages while skipping unmodified read-only parent pages
    /// and clean `MADV_FREE_REUSABLE` pages.
    pub fn export_dirty_delta(
        &self,
        delta_path: &Path,
        ranges_path: &Path,
    ) -> Result<RamRangeTable> {
        self.export_sparse_ranges(delta_path, ranges_path, false)
    }

    fn export_sparse_ranges(
        &self,
        data_path: &Path,
        ranges_path: &Path,
        include_external: bool,
    ) -> Result<RamRangeTable> {
        #[cfg(target_os = "macos")]
        {
            let total_pages = (self.size / PAGE_SIZE) as usize;
            let mut dispositions = vec![0i32; total_pages];
            let task = unsafe { mach_ffi::mach_task_self() };

            // Query in chunks of 16384 pages (256 MiB) to keep MIG buffers bounded
            const CHUNK_PAGES: usize = 16384;
            let mut page_idx = 0usize;
            while page_idx < total_pages {
                let n = (total_pages - page_idx).min(CHUNK_PAGES);
                let mut count = n as mach_ffi::MachVmSize;
                let addr = self.hva_base + (page_idx as u64) * PAGE_SIZE;
                let kr = unsafe {
                    mach_ffi::mach_vm_page_range_query(
                        task,
                        addr,
                        (n as u64) * PAGE_SIZE,
                        dispositions[page_idx..page_idx + n].as_mut_ptr() as u64,
                        &mut count,
                    )
                };
                if kr != mach_ffi::KERN_SUCCESS {
                    bail!("mach_vm_page_range_query failed at page {page_idx}: kr={kr}");
                }
                page_idx += n;
            }

            // Collect disposition bitmask histogram for observability
            let mut hist = std::collections::BTreeMap::<i32, usize>::new();
            for &d in &dispositions {
                *hist.entry(d).or_insert(0) += 1;
            }

            let should_export = |d: i32| -> bool {
                let is_external = (d & mach_ffi::VM_PAGE_QUERY_PAGE_EXTERNAL) != 0;
                let is_reusable_clean = (d & mach_ffi::VM_PAGE_QUERY_PAGE_REUSABLE) != 0
                    && (d & mach_ffi::VM_PAGE_QUERY_PAGE_DIRTY) == 0;
                if is_reusable_clean {
                    return false;
                }
                let is_active = (d
                    & (mach_ffi::VM_PAGE_QUERY_PAGE_PRESENT
                        | mach_ffi::VM_PAGE_QUERY_PAGE_DIRTY
                        | mach_ffi::VM_PAGE_QUERY_PAGE_PAGED_OUT
                        | mach_ffi::VM_PAGE_QUERY_PAGE_COPIED))
                    != 0;
                if include_external {
                    is_active || is_external
                } else {
                    is_active && !is_external
                }
            };

            // Coalesce contiguous exported pages into RamRanges
            let mut ranges = Vec::new();
            let mut file_offset = 0u64;
            let mut exported_pages = 0usize;
            let mut i = 0usize;
            while i < total_pages {
                if should_export(dispositions[i]) {
                    let start = i;
                    i += 1;
                    while i < total_pages && should_export(dispositions[i]) {
                        i += 1;
                    }
                    let count = i - start;
                    exported_pages += count;
                    let len = (count as u64) * PAGE_SIZE;
                    ranges.push(RamRange {
                        guest_offset: (start as u64) * PAGE_SIZE,
                        file_offset,
                        len,
                    });
                    file_offset += len;
                } else {
                    i += 1;
                }
            }
            let hist_str: Vec<String> = hist
                .into_iter()
                .map(|(k, v)| format!("0x{k:04x}:{v}"))
                .collect();
            tracing::info!(
                mode = if include_external { "sparse_base" } else { "dirty_delta" },
                total_pages,
                exported_pages,
                ranges = ranges.len(),
                histogram = %hist_str.join(","),
                "export_sparse_ranges page disposition summary"
            );

            let mut out_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(data_path)?;

            let emitted_ranges = if include_external {
                // APFS native sparse file: logical length = self.size, only active ranges
                // are written at their exact `guest_offset`. Unwritten holes consume zero
                // disk blocks on APFS and read back as zero pages, allowing `compose_from_layers`
                // to map the entire base with ONE `mmap(MAP_PRIVATE)` (1 VMA!).
                out_file.set_len(self.size)?;
                for r in &ranges {
                    let src = unsafe {
                        std::slice::from_raw_parts(
                            (self.hva_base + r.guest_offset) as *const u8,
                            r.len as usize,
                        )
                    };
                    out_file.write_all_at(src, r.guest_offset)?;
                }
                vec![RamRange {
                    guest_offset: 0,
                    file_offset: 0,
                    len: self.size,
                }]
            } else {
                for r in &ranges {
                    let src = unsafe {
                        std::slice::from_raw_parts(
                            (self.hva_base + r.guest_offset) as *const u8,
                            r.len as usize,
                        )
                    };
                    out_file.write_all(src)?;
                }
                ranges
            };
            out_file.sync_all()?;

            let table = RamRangeTable::new(self.size, emitted_ranges)?;
            table.write_to_file(ranges_path)?;
            Ok(table)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (data_path, ranges_path, include_external);
            bail!("export_sparse_ranges requires macOS");
        }
    }

    fn translate_slice(&self, gpa: u64, len: usize) -> Result<*mut u8> {
        let off = gpa
            .checked_sub(self.guest_base)
            .with_context(|| format!("GPA 0x{gpa:x} below RAM base 0x{:x}", self.guest_base))?;
        ensure!(
            off.checked_add(len as u64).is_some_and(|e| e <= self.size),
            "GPA 0x{gpa:x}..+0x{len:x} out of RAM bounds"
        );
        Ok((self.hva_base + off) as *mut u8)
    }
}

impl GuestMemory for CanonicalMemory {
    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()> {
        let ptr = self.translate_slice(gpa, dst.len())?;
        unsafe {
            ptr::copy_nonoverlapping(ptr as *const u8, dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    }

    fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()> {
        let ptr = self.translate_slice(gpa, src.len())?;
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len());
        }
        Ok(())
    }

    fn translate_hva(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        self.translate_slice(gpa, len).ok()
    }
}

impl Drop for CanonicalMemory {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if self.hva_base != 0 && self.size > 0 {
            unsafe {
                mach_ffi::mach_vm_deallocate(
                    mach_ffi::mach_task_self(),
                    self.hva_base,
                    self.size,
                );
            }
        }
    }
}
