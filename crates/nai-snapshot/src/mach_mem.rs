//! macOS Mach VM COW memory composition (`MAP_PRIVATE` + `mach_vm_remap(copy=TRUE)`)
//! and incremental `!EXTERNAL` dirty page export via `mach_vm_page_range_query`.

use crate::ranges::{RamRange, RamRangeTable, PAGE_SIZE};
use anyhow::{bail, ensure, Context, Result};
use nai_devices::GuestMemory;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr;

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
    /// `None` means full contiguous base image starting at guest offset 0.
    /// `Some(path)` means sparse `VMACRNG1` range table overlaying `data_path`.
    pub ranges_path: Option<std::path::PathBuf>,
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
}

unsafe impl Send for CanonicalMemory {}
unsafe impl Sync for CanonicalMemory {}

impl CanonicalMemory {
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
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (guest_base, size);
            bail!("CanonicalMemory requires macOS");
        }
    }

    /// Compose canonical guest RAM from an ordered stack of snapshot layers (oldest -> newest).
    /// Each layer is mapped ONCE with `MAP_PRIVATE` and each range is overlaid into the single
    /// contiguous canonical HVA via `mach_vm_remap(VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, copy = TRUE)`.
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
        let mut mem = Self::allocate(guest_base, ram_size)?;
        #[cfg(target_os = "macos")]
        {
            let task = unsafe { mach_ffi::mach_task_self() };
            for spec in specs {
                let layer = MmapLayer::open(&spec.data_path)?;
                if let Some(ranges_path) = &spec.ranges_path {
                    let table = RamRangeTable::read_from_file(ranges_path)?;
                    ensure!(
                        table.ram_size == ram_size,
                        "range table ram_size {} != expected {}",
                        table.ram_size,
                        ram_size
                    );
                    for r in &table.ranges {
                        ensure!(
                            r.file_offset + r.len <= layer.len as u64,
                            "range exceeds delta file length"
                        );
                        Self::remap_range(
                            task,
                            mem.hva_base + r.guest_offset,
                            layer.base_addr() + r.file_offset,
                            r.len,
                        )?;
                    }
                } else {
                    ensure!(
                        layer.len as u64 == ram_size,
                        "base ram file len {} != ram_size {}",
                        layer.len,
                        ram_size
                    );
                    Self::remap_range(task, mem.hva_base, layer.base_addr(), ram_size)?;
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

    /// Reclaim a 16 KiB-aligned guest physical memory range back to host macOS.
    ///
    /// Uses `MADV_FREE_REUSABLE` first (which immediately drops dirty `phys_footprint`
    /// on anonymous `CanonicalMemory` regions) and falls back to `MADV_FREE` for
    /// COW-remapped snapshot layers (safe with `MAP_PRIVATE` + `mach_vm_remap(copy=TRUE)`
    /// without mutating read-only backing files or breaking `hv_vm_map`).
    pub fn discard_guest_range(&self, gpa: u64, len: u64) -> Option<u64> {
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
            let rc = unsafe { libc::madvise(hva, len as usize, libc::MADV_FREE_REUSABLE) };
            if rc == 0 {
                return Some(len);
            }
            let rc2 = unsafe { libc::madvise(hva, len as usize, libc::MADV_FREE) };
            if rc2 == 0 {
                return Some(len);
            }
            None
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = offset;
            None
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

    /// Export full RAM contents as a contiguous base file (`ram.base`).
    pub fn export_full_base(&self, path: &Path) -> Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        let slice = unsafe { std::slice::from_raw_parts(self.hva_ptr(), self.size as usize) };
        f.write_all(slice)?;
        f.sync_all()?;
        Ok(())
    }

    /// Query every 16 KiB page via `mach_vm_page_range_query` and export ALL pages that are
    /// resident/dirty/paged-out/copied and NOT clean external file-backed pages (`!EXTERNAL`).
    ///
    /// This captures anonymous COW-broken pages, compressed/swapped-out anonymous pages,
    /// and freshly faulted guest pages while skipping unmodified read-only parent pages.
    pub fn export_dirty_delta(
        &self,
        delta_path: &Path,
        ranges_path: &Path,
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

            // Coalesce contiguous dirty (non-EXTERNAL) pages into RamRanges
            let mut ranges = Vec::new();
            let mut file_offset = 0u64;
            let mut dirty_pages = 0usize;
            let mut i = 0usize;
            while i < total_pages {
                let d = dispositions[i];
                let is_external = (d & mach_ffi::VM_PAGE_QUERY_PAGE_EXTERNAL) != 0;
                let is_active = (d
                    & (mach_ffi::VM_PAGE_QUERY_PAGE_PRESENT
                        | mach_ffi::VM_PAGE_QUERY_PAGE_DIRTY
                        | mach_ffi::VM_PAGE_QUERY_PAGE_PAGED_OUT
                        | mach_ffi::VM_PAGE_QUERY_PAGE_COPIED))
                    != 0;
                if is_active && !is_external {
                    let start = i;
                    i += 1;
                    while i < total_pages {
                        let nd = dispositions[i];
                        let n_ext = (nd & mach_ffi::VM_PAGE_QUERY_PAGE_EXTERNAL) != 0;
                        let n_act = (nd
                            & (mach_ffi::VM_PAGE_QUERY_PAGE_PRESENT
                                | mach_ffi::VM_PAGE_QUERY_PAGE_DIRTY
                                | mach_ffi::VM_PAGE_QUERY_PAGE_PAGED_OUT
                                | mach_ffi::VM_PAGE_QUERY_PAGE_COPIED))
                            != 0;
                        if n_act && !n_ext {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    let count = i - start;
                    dirty_pages += count;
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
                total_pages,
                dirty_pages,
                ranges = ranges.len(),
                histogram = %hist_str.join(","),
                "export_dirty_delta page disposition summary"
            );

            let mut delta_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(delta_path)?;
            for r in &ranges {
                let src = unsafe {
                    std::slice::from_raw_parts(
                        (self.hva_base + r.guest_offset) as *const u8,
                        r.len as usize,
                    )
                };
                delta_file.write_all(src)?;
            }
            delta_file.sync_all()?;

            let table = RamRangeTable::new(self.size, ranges)?;
            table.write_to_file(ranges_path)?;
            Ok(table)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (delta_path, ranges_path);
            bail!("export_dirty_delta requires macOS");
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
