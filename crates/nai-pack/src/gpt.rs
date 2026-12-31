//! Standard GPT partition wrapper for Apple APFS data disks via the `gptman` crate.
//!
//! macOS `apfs.kext` and `nai-agent` expect a GPT disk with a single 1 MiB-aligned `Apple_APFS`
//! partition (`7C3457EF-0000-11AA-AA11-00306543ECAC`).

use anyhow::{bail, ensure, Context, Result};
use gptman::{GPTPartitionEntry, GPT};
use nai_storage::BlockBackend;
use std::io::{Read, Seek, SeekFrom, Write};

pub const SECTOR_SIZE: u64 = 512;
pub const APFS_BLOCK_SIZE: u64 = 4096;
pub const PART_START_LBA: u64 = 2048; // 1 MiB alignment

/// Apple APFS GPT partition type GUID (`7C3457EF-0000-11AA-AA11-00306543ECAC`, mixed-endian).
const APPLE_APFS_TYPE_GUID: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApfsPartitionLayout {
    pub part_offset_bytes: u64,
    pub part_size_bytes: u64,
    pub apfs_blocks: u64,
}

/// Thin `Read + Write + Seek` cursor over `&dyn BlockBackend` so standard crates like `gptman`
/// work directly against OverlayBD without raw files.
struct BackendCursor<'a> {
    backend: &'a dyn BlockBackend,
    pos: u64,
}

impl<'a> BackendCursor<'a> {
    fn new(backend: &'a dyn BlockBackend) -> Self {
        Self { backend, pos: 0 }
    }
}

impl Read for BackendCursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = self.backend.capacity_bytes();
        if self.pos >= cap {
            return Ok(0);
        }
        let n = ((cap - self.pos) as usize).min(buf.len());
        self.backend
            .read_at(self.pos, &mut buf[..n])
            .map_err(std::io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for BackendCursor<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let cap = self.backend.capacity_bytes();
        if self.pos + buf.len() as u64 > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write beyond block backend capacity",
            ));
        }
        self.backend
            .write_at(self.pos, buf)
            .map_err(std::io::Error::other)?;
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.backend.flush().map_err(std::io::Error::other)
    }
}

impl Seek for BackendCursor<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let cap = self.backend.capacity_bytes() as i128;
        let next = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(d) => cap + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "negative seek",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Write Protective MBR + Primary/Backup GPT with a single 4 KiB-aligned `Apple_APFS` partition.
pub fn write_apfs_gpt(backend: &dyn BlockBackend, part_name: &str) -> Result<ApfsPartitionLayout> {
    let total_bytes = backend.capacity_bytes();
    ensure!(
        total_bytes >= 64 * 1024 * 1024 && total_bytes.is_multiple_of(SECTOR_SIZE),
        "APFS disk size must be >= 64 MiB and 512-byte aligned (got {total_bytes})"
    );

    let mut cur = BackendCursor::new(backend);
    let mut gpt = GPT::new_from(&mut cur, SECTOR_SIZE, *uuid::Uuid::new_v4().as_bytes())
        .context("initialize GPT layout via gptman")?;

    let usable_last = gpt.header.last_usable_lba;
    let max_sectors = usable_last.saturating_sub(PART_START_LBA) + 1;
    let apfs_blocks = (max_sectors * SECTOR_SIZE) / APFS_BLOCK_SIZE;
    ensure!(
        apfs_blocks >= 4096,
        "APFS partition too small ({apfs_blocks} blocks)"
    );
    let part_sectors = (apfs_blocks * APFS_BLOCK_SIZE) / SECTOR_SIZE;
    let last_lba = PART_START_LBA + part_sectors - 1;

    gpt[1] = GPTPartitionEntry {
        partition_type_guid: APPLE_APFS_TYPE_GUID,
        unique_partition_guid: *uuid::Uuid::new_v4().as_bytes(),
        starting_lba: PART_START_LBA,
        ending_lba: last_lba,
        attribute_bits: 0,
        partition_name: part_name.into(),
    };

    GPT::write_protective_mbr_into(&mut cur, SECTOR_SIZE)
        .context("write protective MBR via gptman")?;
    gpt.write_into(&mut cur).context("write GPT via gptman")?;

    Ok(ApfsPartitionLayout {
        part_offset_bytes: PART_START_LBA * SECTOR_SIZE,
        part_size_bytes: apfs_blocks * APFS_BLOCK_SIZE,
        apfs_blocks,
    })
}

/// Locate the `Apple_APFS` GPT partition on an existing `BlockBackend`.
pub fn find_apfs_partition(backend: &dyn BlockBackend) -> Result<ApfsPartitionLayout> {
    let mut cur = BackendCursor::new(backend);
    let gpt = GPT::find_from(&mut cur).context("read GPT partition table via gptman")?;
    for (_, part) in gpt.iter() {
        if part.is_used() && part.partition_type_guid == APPLE_APFS_TYPE_GUID {
            let sectors = part
                .ending_lba
                .checked_sub(part.starting_lba)
                .and_then(|d| d.checked_add(1))
                .context("corrupt APFS GPT partition range")?;
            let size_bytes = sectors * SECTOR_SIZE;
            return Ok(ApfsPartitionLayout {
                part_offset_bytes: part.starting_lba * SECTOR_SIZE,
                part_size_bytes: size_bytes,
                apfs_blocks: size_bytes / APFS_BLOCK_SIZE,
            });
        }
    }
    bail!("no Apple_APFS partition found in GPT")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_storage::OverlayBdBackend;

    #[test]
    fn gptman_roundtrip_apfs_partition_on_obd() {
        let dir = tempfile::tempdir().unwrap();
        let size = 128 * 1024 * 1024;
        let obd =
            OverlayBdBackend::create_and_open(dir.path(), &[], size, 512, "zstd", None).unwrap();
        let wrote = write_apfs_gpt(&obd, "NAI_DATA").unwrap();
        let found = find_apfs_partition(&obd).unwrap();
        assert_eq!(wrote, found);
        assert_eq!(found.part_offset_bytes, 1024 * 1024);
    }
}
