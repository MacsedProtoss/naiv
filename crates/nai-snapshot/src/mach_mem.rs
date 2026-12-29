//! macOS Mach VM COW memory composition (`MAP_PRIVATE` + `mach_vm_remap(copy=TRUE)`)
//! and incremental `!EXTERNAL` dirty page export via `mach_vm_page_range_query`.

use crate::ranges::{RamRange, RamRangeTable, PAGE_SIZE};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::GuestMemory;
use serde::{Deserialize, Serialize};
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

/// A `MAP_PRIVATE` mapping of a snapshot RAM file (`ram.base` or `ram.delta`).
/// Once `mmap` succeeds, XNU retains the underlying vnode pager reference independently,
/// so the file descriptor is closed immediately instead of keeping 1 FD per snapshot layer.
struct MmapLayer {
    ptr: *mut libc::c_void,
    len: usize,
}

unsafe impl Send for MmapLayer {}
unsafe impl Sync for MmapLayer {}

impl MmapLayer {
    fn from_file(file: File, file_len: u64) -> Result<Self> {
        let len = usize::try_from(file_len).context("ram layer size exceeds usize")?;
        ensure!(
            len > 0 && file_len.is_multiple_of(PAGE_SIZE),
            "ram layer size invalid: {file_len}"
        );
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
        drop(file);
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap MAP_PRIVATE ({len} bytes) failed"));
        }
        Ok(Self { ptr, len })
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

struct ValidatedLayer {
    file: Option<File>,
    file_len: u64,
    table: RamRangeTable,
}

/// Controls how snapshot RAM ranges are remapped into a VM's canonical arena.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CowMappingStrategy {
    /// Split remaps on [`COW_CHUNK_BYTES`] (64 KiB) boundaries and skip APFS holes on
    /// full sparse bases so fine-grained guest free-page discard can release shadow
    /// `vm_object` pages without pinning a monolithic object.
    #[default]
    Chunked,
    /// Remap each recorded [`RamRange`] as a single contiguous `mach_vm_remap(copy=TRUE)`
    /// entry without 64 KiB splitting, minimizing kernel `vm_map_entry` fragmentation
    /// for guests that do not use fine-grained discard.
    Contiguous,
}

/// Options for composing guest memory from a snapshot chain.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ComposeOptions {
    pub cow_mapping: CowMappingStrategy,
}

/// Layer descriptor ordered from oldest (base) to newest (topmost delta).
#[derive(Clone, Debug)]
pub struct MemoryLayerSpec {
    pub data_path: std::path::PathBuf,
    /// Sparse `VMACRNG1` range table overlaying `data_path` (`ram.ranges`).
    pub ranges_path: std::path::PathBuf,
}

/// Descriptor of Guest XNU's physically contiguous `_vm_pages_free_masks` bitmap
/// registered via `HVC #0x4e42` op 5 (`NAIOS_HVC_REGISTER_FREE_MASKS`).
///
/// Bit `(pnum - first_pnum)` is `1` iff page `pnum` is currently idle on Guest XNU's
/// `VM_MEMORY_CLASS_REGULAR` free queue (and `0` for all live/wired/boot/allocated pages).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestFreeBitmap {
    pub bitmap_gpa: u64,
    pub bitmap_bytes: u64,
    pub first_pnum: u64,
}

impl GuestFreeBitmap {
    #[inline]
    pub fn is_page_free(&self, pnum: u64, raw: &[u8]) -> bool {
        if pnum < self.first_pnum {
            return false;
        }
        let bit_idx = (pnum - self.first_pnum) as usize;
        let byte_idx = bit_idx >> 3;
        if byte_idx >= raw.len() {
            return false;
        }
        ((raw[byte_idx] >> (bit_idx & 7)) & 1) != 0
    }
}

/// Alignment/chunk size for file-backed COW snapshot mappings (`MAP_PRIVATE` / `mach_vm_remap`).
///
/// On macOS XNU, `VM_FLAGS_OVERWRITE` on a sub-range of a `MAP_PRIVATE` VMA only decrements
/// the shadow `vm_object`'s `ref_count` (`vm_map_delete_handle_entry` -> `vm_object_deallocate`);
/// it does NOT free `vm_page_t`s or compressor slots in the overwritten range until the LAST
/// surviving VMA referencing that shadow object is unmapped (`ref_count == 0`).
///
/// Splitting snapshot `SEEK_DATA` extents along 64 KiB grid boundaries (4 x 16 KiB pages = 1
/// nibble in `cow_bitmap`) isolates every shadow `vm_object` to at most 64 KiB while leaving
/// APFS `SEEK_HOLE` regions as pure anonymous `VM_MEMORY_MALLOC` pages from `t = 0`.
pub const COW_CHUNK_BYTES: u64 = 64 * 1024;
const COW_CHUNK_PAGES: usize = (COW_CHUNK_BYTES / PAGE_SIZE) as usize;

/// Contiguous canonical HVA guest RAM region mapped as a single `hv_vm_map` slot.
/// Supports zero-copy multi-layer COW stacking via chunked `MAP_PRIVATE` / `mach_vm_remap(copy = TRUE)`
/// and incremental dirty-page export via `mach_vm_page_range_query`.
pub struct CanonicalMemory {
    guest_base: u64,
    hva_base: u64,
    size: u64,
    /// Backing layer mappings retained for diagnostic visibility; once remapped with
    /// `copy = TRUE`, Mach VM holds independent COW references to the underlying pager objects.
    _layers: Vec<MmapLayer>,
    /// 1-bit-per-16KiB-page bitmap of ranges backed by file-mapped COW snapshot layers
    /// (`MAP_PRIVATE` / `mach_vm_remap(..., copy = TRUE)`). Empty for freshly allocated
    /// anonymous RAM; APFS sparse holes stay `0` (pure anonymous `VM_MEMORY_MALLOC`).
    ///
    /// On macOS XNU (`osfmk/vm/vm_map.c:vm_map_reusable_pages`), `madvise(MADV_FREE_REUSABLE)`
    /// silently returns `0` as a no-op when `vm_object_no_shadowing(object)` is false.
    /// Tracking COW pages in this bitmap lets discard paths route pure-anon runs straight to
    /// `MADV_FREE_REUSABLE` and file-backed COW runs to `VM_FLAGS_OVERWRITE` in O(1).
    cow_bitmap: Vec<AtomicU64>,
    /// 1-bit-per-`COW_CHUNK_BYTES` (64 KiB) bitmap recording chunks that have been partially
    /// overwritten via `overwrite_guest_range_with_anon`. When a later guest free clears the
    /// final remaining `cow_bitmap` bits of a partial chunk, we force an overwrite even if
    /// those tail pages are clean or `< MIN_COW_OVERWRITE_BYTES`, dropping the chunk's shadow
    /// `vm_object` `ref_count` to 0 so XNU immediately reclaims all orphaned dirty/compressed
    /// pages in that chunk and coalesces the VMA back into anonymous memory.
    chunk_partial: Vec<AtomicU64>,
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

    fn chunk_cow_nibble(&self, chunk_idx: usize) -> u8 {
        if self.cow_bitmap.is_empty() {
            return 0;
        }
        let word = chunk_idx / (64 / COW_CHUNK_PAGES);
        let shift = (chunk_idx % (64 / COW_CHUNK_PAGES)) * COW_CHUNK_PAGES;
        ((self.cow_bitmap[word].load(Ordering::Relaxed) >> shift) & 0xF) as u8
    }

    fn is_chunk_partial(&self, chunk_idx: usize) -> bool {
        if self.chunk_partial.is_empty() {
            return false;
        }
        ((self.chunk_partial[chunk_idx / 64].load(Ordering::Relaxed) >> (chunk_idx % 64)) & 1) != 0
    }

    fn set_chunk_partial(&self, chunk_idx: usize, partial: bool) {
        if self.chunk_partial.is_empty() {
            return;
        }
        let word = chunk_idx / 64;
        let bit = 1u64 << (chunk_idx % 64);
        if partial {
            self.chunk_partial[word].fetch_or(bit, Ordering::Relaxed);
        } else {
            self.chunk_partial[word].fetch_and(!bit, Ordering::Relaxed);
        }
    }

    /// Inspect whether clearing `[offset, offset + len)` empties the last remaining COW bits
    /// of any `COW_CHUNK_BYTES` chunk.
    ///
    /// Returns `(completes_any, completes_partial)`:
    /// - `completes_any`: at least one chunk transitions to 0 surviving COW pages (dropping
    ///   its shadow `vm_object` `ref_count` to 0 and coalescing `-1` VMA).
    /// - `completes_partial`: at least one such completed chunk was previously partially
    ///   overwritten, so it holds orphaned dirty/compressed shadow pages that MUST be freed
    ///   by overwriting this final tail even if the tail itself is clean.
    pub fn cow_segment_completes_chunk(&self, gpa: u64, len: u64) -> (bool, bool) {
        if self.cow_bitmap.is_empty() || len == 0 {
            return (false, false);
        }
        let Some(offset) = gpa.checked_sub(self.guest_base) else {
            return (false, false);
        };
        let Some(end) = offset.checked_add(len) else {
            return (false, false);
        };
        if end > self.size {
            return (false, false);
        }
        let first_chunk = (offset / COW_CHUNK_BYTES) as usize;
        let last_chunk = ((end - 1) / COW_CHUNK_BYTES) as usize;
        let mut completes_any = false;
        let mut completes_partial = false;
        for c in first_chunk..=last_chunk {
            let chunk_start = (c as u64) * COW_CHUNK_BYTES;
            let clear_start_pg = ((offset.max(chunk_start) - chunk_start) / PAGE_SIZE) as u32;
            let clear_end_pg =
                ((end.min(chunk_start + COW_CHUNK_BYTES) - chunk_start) / PAGE_SIZE) as u32;
            let clear_nibble =
                (((1u32 << (clear_end_pg - clear_start_pg)) - 1) << clear_start_pg) as u8;
            let cur_nibble = self.chunk_cow_nibble(c);
            if cur_nibble != 0 && (cur_nibble & !clear_nibble) == 0 {
                completes_any = true;
                if self.is_chunk_partial(c) {
                    completes_partial = true;
                    break;
                }
            }
        }
        (completes_any, completes_partial)
    }

    /// Return the next maximal contiguous sub-range `[gpa, seg_end)` within `[gpa, range_end)`
    /// whose pages share the same `cow_bitmap` state (`is_cow`).
    ///
    /// Both `gpa` and `range_end` must be 16 KiB-aligned and inside guest RAM.
    pub fn next_cow_segment(&self, gpa: u64, range_end: u64) -> Option<(u64, bool)> {
        if gpa >= range_end || (gpa & (PAGE_SIZE - 1)) != 0 || (range_end & (PAGE_SIZE - 1)) != 0 {
            return None;
        }
        let start_off = gpa.checked_sub(self.guest_base)?;
        let end_off = range_end.checked_sub(self.guest_base)?;
        if end_off > self.size {
            return None;
        }
        if self.cow_bitmap.is_empty() {
            return Some((range_end, false));
        }
        let start_pg = (start_off / PAGE_SIZE) as usize;
        let end_pg = (end_off / PAGE_SIZE) as usize;
        let first_word = self.cow_bitmap[start_pg / 64].load(Ordering::Relaxed);
        let is_cow = ((first_word >> (start_pg % 64)) & 1) != 0;

        let mut pg = start_pg;
        while pg < end_pg {
            let word_idx = pg / 64;
            let bit = pg % 64;
            let avail = (end_pg - pg).min(64 - bit);
            let raw = self.cow_bitmap[word_idx].load(Ordering::Relaxed) >> bit;
            // Count consecutive bits matching `is_cow` starting from bit 0 of `raw`.
            let diff_bits = if is_cow { !raw } else { raw };
            let run = (diff_bits.trailing_zeros() as usize).min(avail);
            pg += run;
            if run < avail {
                break;
            }
        }
        Some((self.guest_base + (pg as u64) * PAGE_SIZE, is_cow))
    }

    /// Walk APFS `SEEK_DATA` / `SEEK_HOLE` extents of `fd` within `[0, ram_size)`, returning
    /// sorted, merged 16 KiB-aligned data runs. Falls back to `[(0, ram_size)]` if the
    /// filesystem does not support `SEEK_DATA`.
    #[cfg(target_os = "macos")]
    fn collect_sparse_data_runs(fd: libc::c_int, ram_size: u64) -> Vec<(u64, u64)> {
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut pos = 0u64;
        while pos < ram_size {
            let d = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
            if d < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::ENXIO {
                    break;
                }
                // Filesystem does not support SEEK_DATA; fall back to chunked full-file mapping.
                return vec![(0, ram_size)];
            }
            let d_u64 = d as u64;
            if d_u64 >= ram_size {
                break;
            }
            let h = unsafe { libc::lseek(fd, d, libc::SEEK_HOLE) };
            let end = if h < 0 || (h as u64) > ram_size {
                ram_size
            } else {
                h as u64
            };
            // APFS sparse blocks can be 4 KiB; round each data extent out to 16 KiB pages.
            let aligned_start = d_u64 & !(PAGE_SIZE - 1);
            let aligned_end = (end.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1)).min(ram_size);
            if aligned_end > aligned_start {
                if let Some(last) = runs.last_mut() {
                    if aligned_start <= last.1 {
                        last.1 = last.1.max(aligned_end);
                    } else {
                        runs.push((aligned_start, aligned_end));
                    }
                } else {
                    runs.push((aligned_start, aligned_end));
                }
            }
            pos = end.max(pos.saturating_add(1));
        }
        runs
    }

    /// Allocate fresh zero-filled canonical guest RAM of `size` bytes (16 KiB aligned).
    pub fn allocate(guest_base: u64, size: u64) -> Result<Self> {
        ensure!(
            size > 0 && size.is_multiple_of(PAGE_SIZE),
            "RAM size must be 16 KiB aligned"
        );
        #[cfg(target_os = "macos")]
        {
            let mut addr: mach_ffi::MachVmAddress = 0;
            // Tag with VM_MEMORY_MALLOC (1 << 24) so madvise(MADV_FREE_REUSABLE) immediately
            // drops physical footprint on macOS without breaking hv_vm_map stage-2 mappings.
            let alloc_flags = mach_ffi::VM_FLAGS_ANYWHERE | (1 << 24);
            let kr = unsafe {
                mach_ffi::mach_vm_allocate(mach_ffi::mach_task_self(), &mut addr, size, alloc_flags)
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
                chunk_partial: Vec::new(),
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
    /// Fast path (APFS native sparse `ram.base`): allocates a contiguous `VM_MEMORY_MALLOC`
    /// anonymous arena, walks `SEEK_DATA`/`SEEK_HOLE` extents of `specs[0].data_path`, and
    /// maps ONLY non-hole data extents in independent `COW_CHUNK_BYTES` (64 KiB) grid-aligned
    /// `mmap(MAP_PRIVATE | MAP_FIXED)` slices. Sparse holes remain pure anonymous
    /// `VM_MEMORY_MALLOC` pages from `t = 0` (`cow_bitmap == 0`), and every file-backed COW
    /// shadow `vm_object` is isolated to at most 64 KiB so `VM_FLAGS_OVERWRITE` immediately
    /// releases shadow `vm_page_t`s and compressor slots instead of leaking them into a
    /// monolithic 5 GiB shadow object.
    ///
    /// Delta layers (`specs[1..]`) and legacy packed-sparse bases overlay via grid-chunked
    /// `mach_vm_remap(..., copy = TRUE)`.
    ///
    /// TODO: Support OverlayBD-backed memory snapshots (e.g. via macOS FSKit v3
    /// `FSVolumeDataCacheHandler` or Hypervisor Stage-2 lazy pager) for distributed
    /// remote demand-paging.
    pub fn compose_from_layers(
        guest_base: u64,
        ram_size: u64,
        specs: &[MemoryLayerSpec],
    ) -> Result<Self> {
        Self::compose_from_layers_with_options(
            guest_base,
            ram_size,
            specs,
            ComposeOptions::default(),
        )
    }

    /// Validate all range tables and backing RAM files in `specs` one layer at a time
    /// without allocating a Mach VM arena or retaining multi-layer range tables in memory.
    pub fn validate_layers(ram_size: u64, specs: &[MemoryLayerSpec]) -> Result<()> {
        ensure!(
            specs.len() <= nai_protocol::MAX_SNAPSHOT_LAYERS,
            "snapshot chain depth {} exceeds max {}",
            specs.len(),
            nai_protocol::MAX_SNAPSHOT_LAYERS
        );
        for spec in specs {
            let _ = Self::validate_layer(ram_size, spec)?;
        }
        Ok(())
    }

    pub fn compose_from_layers_with_options(
        guest_base: u64,
        ram_size: u64,
        specs: &[MemoryLayerSpec],
        options: ComposeOptions,
    ) -> Result<Self> {
        #[cfg(not(target_os = "macos"))]
        let _ = options;
        ensure!(
            specs.len() <= nai_protocol::MAX_SNAPSHOT_LAYERS,
            "snapshot chain depth {} exceeds max {}",
            specs.len(),
            nai_protocol::MAX_SNAPSHOT_LAYERS
        );
        let mut first_unmasked = 0usize;
        for idx in (1..specs.len()).rev() {
            if RamRangeTable::probe_full_ram_file(&specs[idx].ranges_path, ram_size)? {
                first_unmasked = idx;
                break;
            }
        }
        for spec in &specs[..first_unmasked] {
            let _ = Self::validate_layer(ram_size, spec)?;
        }

        let mut mem = Self::allocate(guest_base, ram_size)?;
        if !specs.is_empty() {
            let num_words = ((ram_size / PAGE_SIZE) as usize).div_ceil(64);
            let num_chunk_words =
                ((ram_size as usize).div_ceil(COW_CHUNK_BYTES as usize)).div_ceil(64);
            mem.cow_bitmap = (0..num_words).map(|_| AtomicU64::new(0)).collect();
            mem.chunk_partial = (0..num_chunk_words).map(|_| AtomicU64::new(0)).collect();
        }
        #[cfg(target_os = "macos")]
        if !specs.is_empty() {
            let task = unsafe { mach_ffi::mach_task_self() };
            for (idx, spec) in specs.iter().enumerate().skip(first_unmasked) {
                let layer = Self::validate_layer(ram_size, spec)?;
                let Some(file) = layer.file else {
                    continue;
                };
                if idx == 0
                    && options.cow_mapping == CowMappingStrategy::Chunked
                    && matches!(
                        &layer.table.ranges[..],
                        [r] if r.guest_offset == 0 && r.file_offset == 0 && r.len == ram_size
                    )
                {
                    let t0 = std::time::Instant::now();
                    let data_runs = Self::collect_sparse_data_runs(file.as_raw_fd(), ram_size);
                    let base_layer = MmapLayer::from_file(file, layer.file_len)?;
                    let mut cow_chunks = 0usize;
                    let mut mapped_bytes = 0u64;
                    for &(run_start, run_end) in &data_runs {
                        let run_len = run_end - run_start;
                        let first_chunk = run_start / COW_CHUNK_BYTES;
                        let last_chunk = (run_end - 1) / COW_CHUNK_BYTES;
                        Self::remap_range_chunked(
                            task,
                            mem.hva_base,
                            run_start,
                            base_layer.base_addr() + run_start,
                            run_len,
                        )?;
                        mem.set_cow_bits(run_start, run_len);
                        cow_chunks += (last_chunk - first_chunk + 1) as usize;
                        mapped_bytes += run_len;
                    }
                    drop(base_layer);
                    tracing::info!(
                        ram_mib = ram_size / (1024 * 1024),
                        data_runs = data_runs.len(),
                        cow_chunks,
                        chunk_kib = COW_CHUNK_BYTES / 1024,
                        data_mib = mapped_bytes / (1024 * 1024),
                        holes_anon_mib = (ram_size.saturating_sub(mapped_bytes)) / (1024 * 1024),
                        elapsed_ms = t0.elapsed().as_millis() as u64,
                        "composed hole-aware chunked COW snapshot base"
                    );
                    continue;
                }

                let mmap = MmapLayer::from_file(file, layer.file_len)?;
                for r in &layer.table.ranges {
                    match options.cow_mapping {
                        CowMappingStrategy::Chunked => Self::remap_range_chunked(
                            task,
                            mem.hva_base,
                            r.guest_offset,
                            mmap.base_addr() + r.file_offset,
                            r.len,
                        )?,
                        CowMappingStrategy::Contiguous => Self::remap_range(
                            task,
                            mem.hva_base + r.guest_offset,
                            mmap.base_addr() + r.file_offset,
                            r.len,
                        )?,
                    }
                    mem.set_cow_bits(r.guest_offset, r.len);
                }
                if options.cow_mapping == CowMappingStrategy::Chunked {
                    mem._layers.push(mmap);
                }
            }
        }
        Ok(mem)
    }

    fn validate_layer(ram_size: u64, spec: &MemoryLayerSpec) -> Result<ValidatedLayer> {
        let table = RamRangeTable::read_from_file(&spec.ranges_path)?;
        ensure!(
            table.ram_size == ram_size,
            "range table ram_size {} != expected {}",
            table.ram_size,
            ram_size
        );
        if table.ranges.is_empty() {
            return Ok(ValidatedLayer {
                file: None,
                file_len: 0,
                table,
            });
        }
        let file = File::open(&spec.data_path)
            .with_context(|| format!("open ram layer {}", spec.data_path.display()))?;
        let file_len = file.metadata()?.len();
        ensure!(
            file_len > 0 && file_len.is_multiple_of(PAGE_SIZE),
            "ram layer size invalid: {file_len}"
        );
        for r in &table.ranges {
            ensure!(
                r.file_offset
                    .checked_add(r.len)
                    .is_some_and(|end| end <= file_len),
                "range exceeds ram layer file length"
            );
        }
        Ok(ValidatedLayer {
            file: Some(file),
            file_len,
            table,
        })
    }

    #[cfg(target_os = "macos")]
    fn remap_range_chunked(
        task: mach_ffi::VmMap,
        arena_hva: u64,
        guest_offset: u64,
        src_hva: u64,
        len: u64,
    ) -> Result<()> {
        let end = guest_offset + len;
        let mut cur = guest_offset;
        while cur < end {
            let grid_next = (cur & !(COW_CHUNK_BYTES - 1)) + COW_CHUNK_BYTES;
            let nxt = grid_next.min(end);
            let slice_len = nxt - cur;
            Self::remap_range(
                task,
                arena_hva + cur,
                src_hva + (cur - guest_offset),
                slice_len,
            )?;
            cur = nxt;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn remap_range(task: mach_ffi::VmMap, dst_hva: u64, src_hva: u64, len: u64) -> Result<()> {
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
                // If overwriting [gpa, gpa + len) completes the last remaining pages of a
                // previously partially-overwritten 64 KiB COW chunk, force NeedsAnonOverwrite
                // even when these final tail pages are clean EXTERNAL pages: deleting the last
                // VMA slice drops that chunk's shadow `vm_object` ref_count to 0, releasing all
                // orphaned dirty/compressed pages in the chunk and coalescing -1 VMA.
                let (_, completes_partial) = self.cow_segment_completes_chunk(gpa, len);
                if completes_partial {
                    return DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, hva };
                }
                // Otherwise only overwrite if at least one page in [hva, hva + len) is
                // actually a private COW-broken page consuming phys_footprint. Clean shared
                // `ram.base` pages (`EXTERNAL`) consume 0 private footprint — skipping them
                // preserves cross-VM page-cache sharing and avoids unnecessary Stage-2 remaps.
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
            // Work around an Apple Silicon XNU bug in `vm_object_deactivate_pages()`
            // (`osfmk/vm/vm_object.c`): whenever `size > PAGE_SIZE`, XNU takes the
            // `__ARM_RANGE_TLBI__` bulk path `pmap_clear_refmod_range_options()` ->
            // `phys_attribute_clear_twig_internal()`, which walks ONLY the host
            // Stage-1 pmap and unconditionally returns `true` (clearing
            // `DEACTIVATE_CLEAR_REFMOD`). Guest pages faulted exclusively via HVF
            // Stage-2 have no Stage-1 PTE, so any `len >= 32 KiB` `madvise` call
            // silently leaves `PP_ATTR_MODIFIED = 1`, Stage-2 PTEs RW, and
            // `phys_footprint` undebited (`0x080d` instead of `0x0801`).
            // Calling `madvise` per `PAGE_SIZE` (16 KiB) takes the per-page PV-list
            // path `pmap_clear_refmod_options()` -> `arm_force_fast_fault()`, which
            // walks BOTH Stage-1 and HVF Stage-2 mappings cleanly without splitting VMAs.
            let mut cursor = hva;
            let end_hva = hva + len;
            while cursor < end_hva {
                let rc = unsafe {
                    libc::madvise(
                        cursor as *mut libc::c_void,
                        PAGE_SIZE as usize,
                        libc::MADV_FREE_REUSABLE,
                    )
                };
                if rc != 0 {
                    return DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, hva };
                }
                cursor += PAGE_SIZE;
            }
            DiscardFastOutcome::Reclaimed(len)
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
            if !self.chunk_partial.is_empty() {
                let first_chunk = (offset / COW_CHUNK_BYTES) as usize;
                let last_chunk = ((offset + len - 1) / COW_CHUNK_BYTES) as usize;
                for c in first_chunk..=last_chunk {
                    let remaining = self.chunk_cow_nibble(c);
                    self.set_chunk_partial(c, remaining != 0);
                }
            }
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
            // Per-page `madvise` avoids the same Apple Silicon XNU `size > PAGE_SIZE`
            // Stage-1-only `phys_attribute_clear_twig_internal()` bug for HVF Stage-2 pages.
            let mut cursor = self.hva_base + offset;
            let end_hva = cursor + len;
            while cursor < end_hva {
                let rc = unsafe {
                    libc::madvise(
                        cursor as *mut libc::c_void,
                        PAGE_SIZE as usize,
                        libc::MADV_FREE,
                    )
                };
                if rc != 0 {
                    return None;
                }
                cursor += PAGE_SIZE;
            }
            Some(len)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = offset;
            None
        }
    }

    /// Mark previously `MADV_FREE_REUSABLE` anonymous 16 KiB guest pages back in use via
    /// `MADV_FREE_REUSE` (paired with `virtio-balloon` `deflateq` completion).
    pub fn reuse_guest_pages_madv_reuse(&self, gpas_16k: &[u64]) {
        #[cfg(target_os = "macos")]
        {
            for &gpa in gpas_16k {
                if (gpa & (PAGE_SIZE - 1)) != 0 {
                    continue;
                }
                let Some(offset) = gpa.checked_sub(self.guest_base) else {
                    continue;
                };
                if offset
                    .checked_add(PAGE_SIZE)
                    .is_none_or(|end| end > self.size)
                {
                    continue;
                }
                if self.has_any_cow_bit(offset, PAGE_SIZE) {
                    continue;
                }
                let hva = self.hva_base + offset;
                unsafe {
                    let _ = libc::madvise(
                        hva as *mut libc::c_void,
                        PAGE_SIZE as usize,
                        libc::MADV_FREE_REUSE,
                    );
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = gpas_16k;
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
        self.export_sparse_ranges(base_path, ranges_path, true, None)
    }

    pub fn export_sparse_base_with_free_bitmap(
        &self,
        base_path: &Path,
        ranges_path: &Path,
        free_bitmap: Option<&GuestFreeBitmap>,
    ) -> Result<RamRangeTable> {
        self.export_sparse_ranges(base_path, ranges_path, true, free_bitmap)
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
        self.export_sparse_ranges(delta_path, ranges_path, false, None)
    }

    pub fn export_dirty_delta_with_free_bitmap(
        &self,
        delta_path: &Path,
        ranges_path: &Path,
        free_bitmap: Option<&GuestFreeBitmap>,
    ) -> Result<RamRangeTable> {
        self.export_sparse_ranges(delta_path, ranges_path, false, free_bitmap)
    }

    fn export_sparse_ranges(
        &self,
        data_path: &Path,
        ranges_path: &Path,
        include_external: bool,
        free_bitmap: Option<&GuestFreeBitmap>,
    ) -> Result<RamRangeTable> {
        #[cfg(target_os = "macos")]
        {
            let total_pages = (self.size / PAGE_SIZE) as usize;
            let mut dispositions = vec![0i32; total_pages];
            let task = unsafe { mach_ffi::mach_task_self() };
            let free_bm_raw: Option<(GuestFreeBitmap, Vec<u8>)> = free_bitmap.and_then(|fb| {
                if fb.bitmap_bytes == 0 || fb.bitmap_bytes > 2 * 1024 * 1024 {
                    return None;
                }
                let mut buf = vec![0u8; fb.bitmap_bytes as usize];
                self.read_bytes(fb.bitmap_gpa, &mut buf).ok()?;
                Some((*fb, buf))
            });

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
            let mut guest_free_skipped = 0usize;
            let page_should_export = |idx: usize, guest_free_skipped: &mut usize| -> bool {
                if let Some((ref fb, ref raw)) = free_bm_raw {
                    let pnum = (self.guest_base + (idx as u64) * PAGE_SIZE) >> 14;
                    if fb.is_page_free(pnum, raw) {
                        *guest_free_skipped += 1;
                        return false;
                    }
                }
                should_export(dispositions[idx])
            };
            let mut i = 0usize;
            while i < total_pages {
                if page_should_export(i, &mut guest_free_skipped) {
                    let start = i;
                    i += 1;
                    while i < total_pages && page_should_export(i, &mut guest_free_skipped) {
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
                guest_free_skipped,
                guest_free_bitmap_active = free_bm_raw.is_some(),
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
                mach_ffi::mach_vm_deallocate(mach_ffi::mach_task_self(), self.hva_base, self.size);
            }
        }
    }
}
