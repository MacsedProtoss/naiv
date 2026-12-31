//! Binary `VMACRNG1` dirty-page range table format (16 KiB Apple Silicon page aligned).

use anyhow::{ensure, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub const RANGES_MAGIC: &[u8; 8] = b"VMACRNG1";
pub const PAGE_SIZE: u64 = 16384; // Apple Silicon 16 KiB host page size

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RamRange {
    /// Offset from the machine’s guest RAM base, multiple of 16 KiB.
    pub guest_offset: u64,
    /// Offset into `ram.delta`, multiple of 16 KiB.
    pub file_offset: u64,
    /// Length in bytes, multiple of 16 KiB.
    pub len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamRangeTable {
    pub ram_size: u64,
    pub page_size: u32,
    pub ranges: Vec<RamRange>,
}

impl RamRangeTable {
    pub fn new(ram_size: u64, ranges: Vec<RamRange>) -> Result<Self> {
        ensure!(
            ram_size.is_multiple_of(PAGE_SIZE),
            "ram_size must be 16 KiB aligned"
        );
        for r in &ranges {
            ensure!(r.guest_offset % PAGE_SIZE == 0, "guest_offset unaligned");
            ensure!(r.file_offset % PAGE_SIZE == 0, "file_offset unaligned");
            ensure!(r.len % PAGE_SIZE == 0 && r.len > 0, "range len invalid");
            ensure!(
                r.guest_offset
                    .checked_add(r.len)
                    .is_some_and(|e| e <= ram_size),
                "range exceeds ram_size"
            );
        }
        Ok(Self {
            ram_size,
            page_size: PAGE_SIZE as u32,
            ranges,
        })
    }

    pub fn total_delta_bytes(&self) -> u64 {
        self.ranges.iter().map(|r| r.len).sum()
    }

    /// True when this table consists of a single `[0, ram_size)` range masking all older layers.
    pub fn is_full_ram_layer(&self) -> bool {
        matches!(
            &self.ranges[..],
            [r] if r.guest_offset == 0 && r.len == self.ram_size
        )
    }

    /// Check whether `path` is a single-range full-RAM `VMACRNG1` table without reading
    /// multi-range sparse delta tables into memory.
    pub fn probe_full_ram_file(path: &Path, ram_size: u64) -> Result<bool> {
        let meta = std::fs::metadata(path)?;
        if meta.len() != 32 + 24 {
            return Ok(false);
        }
        let table = Self::read_from_file(path)?;
        Ok(table.ram_size == ram_size && table.is_full_ram_layer())
    }

    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        let mut f = File::create(path)?;
        // Header (32 bytes):
        // [0..8]   magic "VMACRNG1"
        // [8..12]  page_size (u32 LE)
        // [12..16] range_count (u32 LE)
        // [16..24] ram_size (u64 LE)
        // [24..32] reserved (0)
        f.write_all(RANGES_MAGIC)?;
        f.write_all(&self.page_size.to_le_bytes())?;
        f.write_all(&(self.ranges.len() as u32).to_le_bytes())?;
        f.write_all(&self.ram_size.to_le_bytes())?;
        f.write_all(&0u64.to_le_bytes())?;
        for r in &self.ranges {
            f.write_all(&r.guest_offset.to_le_bytes())?;
            f.write_all(&r.file_offset.to_le_bytes())?;
            f.write_all(&r.len.to_le_bytes())?;
        }
        f.sync_all()?;
        Ok(())
    }

    pub fn read_from_file(path: &Path) -> Result<Self> {
        let mut f = File::open(path)?;
        let mut hdr = [0u8; 32];
        f.read_exact(&mut hdr)?;
        ensure!(&hdr[0..8] == RANGES_MAGIC, "invalid VMACRNG1 magic");
        let page_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        ensure!(
            page_size as u64 == PAGE_SIZE,
            "unsupported page size {page_size}"
        );
        let count = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
        let ram_size = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let file_len = f.metadata()?.len();
        let expected_len = (count as u64)
            .checked_mul(24)
            .and_then(|body| body.checked_add(32))
            .ok_or_else(|| anyhow::anyhow!("range table count overflow: {count}"))?;
        ensure!(
            file_len == expected_len,
            "range table file size {file_len} != expected {expected_len} for {count} ranges"
        );

        let mut ranges = Vec::with_capacity(count);
        let mut entry = [0u8; 24];
        for _ in 0..count {
            f.read_exact(&mut entry)?;
            ranges.push(RamRange {
                guest_offset: u64::from_le_bytes(entry[0..8].try_into().unwrap()),
                file_offset: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
                len: u64::from_le_bytes(entry[16..24].try_into().unwrap()),
            });
        }
        Self::new(ram_size, ranges)
    }
}
