//! 64-bit Mach-O / `MH_FILESET` Kernel Collection parser and loader for `MachineConfig::NaiVirtArm64V1`.

use anyhow::{bail, ensure, Result};
use nai_devices::GuestMemory;

/// 64-bit little-endian Mach-O magic (`MH_MAGIC_64`).
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const MH_EXECUTE: u32 = 0x2;
const MH_FILESET: u32 = 0xc;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_SEGMENT_64: u32 = 0x19;
const ARM_THREAD_STATE64: u32 = 6;

const PAGE_16K: u64 = 16 * 1024;

#[inline]
pub fn align_down_16k(val: u64) -> u64 {
    val & !(PAGE_16K - 1)
}

#[inline]
pub fn align_up_16k(val: u64) -> u64 {
    (val + PAGE_16K - 1) & !(PAGE_16K - 1)
}

/// Returns `true` if `bytes` begins with the 64-bit little-endian Mach-O magic (`0xfeedfacf`).
pub fn is_macho64(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == MH_MAGIC_64
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedMacho {
    /// Lowest segment virtual address, rounded down to 16 KiB.
    pub virt_base: u64,
    /// Guest physical base address where `virt_base` was placed.
    pub phys_base: u64,
    /// Physical entry point (`phys_base + (entry_va - virt_base)`).
    pub entry_pa: u64,
    /// First 16 KiB-aligned guest physical address past the highest loaded segment.
    pub end_pa: u64,
}

#[derive(Clone, Debug)]
struct Segment64 {
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("Mach-O truncated reading u32 at offset {off:#x}"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("Mach-O truncated reading u64 at offset {off:#x}"))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

/// Parse an arm64 Mach-O (`MH_FILESET` or `MH_EXECUTE`) and place all non-empty `LC_SEGMENT_64`
/// segments into `ram` starting at `phys_base` (which must be 16 KiB aligned).
pub fn load_macho64_into_ram(
    image: &[u8],
    ram: &dyn GuestMemory,
    phys_base: u64,
    ram_end: u64,
) -> Result<LoadedMacho> {
    ensure!(
        phys_base.is_multiple_of(PAGE_16K),
        "phys_base {phys_base:#x} must be 16 KiB aligned"
    );
    ensure!(
        image.len() >= 32,
        "Mach-O image too small ({} bytes)",
        image.len()
    );

    let magic = read_u32(image, 0)?;
    ensure!(
        magic == MH_MAGIC_64,
        "unsupported Mach-O magic {magic:#010x} (expected MH_MAGIC_64 {MH_MAGIC_64:#010x})"
    );
    let cputype = read_u32(image, 4)?;
    ensure!(
        cputype == CPU_TYPE_ARM64,
        "unsupported Mach-O cputype {cputype:#010x} (expected ARM64 {CPU_TYPE_ARM64:#010x})"
    );
    let filetype = read_u32(image, 12)?;
    ensure!(
        filetype == MH_EXECUTE || filetype == MH_FILESET,
        "unsupported Mach-O filetype {filetype:#x} (expected MH_EXECUTE=0x2 or MH_FILESET=0xc)"
    );
    let ncmds = read_u32(image, 16)? as usize;
    let sizeofcmds = read_u32(image, 20)? as usize;
    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    ensure!(
        cmds_end <= image.len(),
        "Mach-O load commands ({cmds_end} bytes) exceed file size ({} bytes)",
        image.len()
    );

    let mut segments: Vec<Segment64> = Vec::new();
    let mut entry_va: Option<u64> = None;

    let mut cursor = 32usize;
    for _ in 0..ncmds {
        ensure!(
            cursor + 8 <= cmds_end,
            "Mach-O load command truncated at {cursor:#x}"
        );
        let cmd = read_u32(image, cursor)?;
        let cmdsize = read_u32(image, cursor + 4)? as usize;
        ensure!(
            cmdsize >= 8 && cursor + cmdsize <= cmds_end,
            "invalid Mach-O load command size {cmdsize} at {cursor:#x}"
        );

        match cmd {
            LC_SEGMENT_64 => {
                ensure!(
                    cmdsize >= 72,
                    "LC_SEGMENT_64 at {cursor:#x} shorter than 72 bytes"
                );
                let vmaddr = read_u64(image, cursor + 24)?;
                let vmsize = read_u64(image, cursor + 32)?;
                let fileoff = read_u64(image, cursor + 40)?;
                let filesize = read_u64(image, cursor + 48)?;
                if vmsize > 0 {
                    ensure!(
                        filesize <= vmsize,
                        "LC_SEGMENT_64 filesize ({filesize:#x}) > vmsize ({vmsize:#x})"
                    );
                    let file_end = fileoff
                        .checked_add(filesize)
                        .ok_or_else(|| anyhow::anyhow!("LC_SEGMENT_64 fileoff overflow"))?;
                    ensure!(
                        file_end <= image.len() as u64,
                        "LC_SEGMENT_64 file range {fileoff:#x}..{file_end:#x} out of bounds ({:#x})",
                        image.len()
                    );
                    segments.push(Segment64 {
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                    });
                }
            }
            LC_UNIXTHREAD => {
                // Walk thread state flavors starting at offset +8:
                // each entry is (flavor: u32, count_u32s: u32, state_words[count]).
                let mut t = cursor + 8;
                let tend = cursor + cmdsize;
                while t + 8 <= tend {
                    let flavor = read_u32(image, t)?;
                    let count = read_u32(image, t + 4)? as usize;
                    let state_bytes = count
                        .checked_mul(4)
                        .ok_or_else(|| anyhow::anyhow!("LC_UNIXTHREAD count overflow"))?;
                    let next = t + 8 + state_bytes;
                    ensure!(next <= tend, "LC_UNIXTHREAD state exceeds command bounds");
                    // ARM_THREAD_STATE64: x[0..29] (232B) + fp (8B) + lr (8B) + sp (8B) + pc (8B)
                    // => pc lives at byte offset 32 * 8 = 256 inside the state payload.
                    if flavor == ARM_THREAD_STATE64 && state_bytes >= 264 {
                        entry_va = Some(read_u64(image, t + 8 + 256)?);
                    }
                    t = next;
                }
            }
            _ => {}
        }

        cursor += cmdsize;
    }

    ensure!(
        !segments.is_empty(),
        "Mach-O image contains no loadable LC_SEGMENT_64 segments"
    );
    let entry_va = entry_va.ok_or_else(|| {
        anyhow::anyhow!("Mach-O image missing LC_UNIXTHREAD ARM_THREAD_STATE64 entry point")
    })?;

    let min_vmaddr = segments.iter().map(|s| s.vmaddr).min().unwrap();
    let max_vmend = segments
        .iter()
        .map(|s| {
            s.vmaddr
                .checked_add(s.vmsize)
                .ok_or_else(|| anyhow::anyhow!("segment vmaddr+vmsize overflow"))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .max()
        .unwrap();

    let virt_base = align_down_16k(min_vmaddr);
    let span = align_up_16k(max_vmend - virt_base);
    let end_pa = phys_base
        .checked_add(span)
        .ok_or_else(|| anyhow::anyhow!("Mach-O end_pa overflow"))?;
    ensure!(
        end_pa <= ram_end,
        "Mach-O kernel ({span:#x} bytes at {phys_base:#x}) exceeds guest RAM end {ram_end:#x}"
    );
    ensure!(
        entry_va >= virt_base && entry_va < max_vmend,
        "Mach-O entry_va {entry_va:#x} outside loaded range {virt_base:#x}..{max_vmend:#x}"
    );

    // Zero the entire loaded span first so overlapping segment vmsize tails (e.g. `__TEXT`
    // spanning across `__DATA_CONST` in MH_FILESET) never overwrite another segment's data.
    static ZERO_CHUNK: [u8; 64 * 1024] = [0u8; 64 * 1024];
    let mut zero_rem = end_pa - phys_base;
    let mut zero_gpa = phys_base;
    while zero_rem > 0 {
        let n = (zero_rem as usize).min(ZERO_CHUNK.len());
        ram.write_bytes(zero_gpa, &ZERO_CHUNK[..n])?;
        zero_gpa += n as u64;
        zero_rem -= n as u64;
    }

    for seg in &segments {
        if seg.filesize > 0 {
            let dst_gpa = phys_base + (seg.vmaddr - virt_base);
            let src = &image[seg.fileoff as usize..(seg.fileoff + seg.filesize) as usize];
            ram.write_bytes(dst_gpa, src)?;
        }
    }

    let entry_pa = phys_base + (entry_va - virt_base);
    if !entry_pa.is_multiple_of(4) {
        bail!("Mach-O arm64 entry_pa {entry_pa:#x} is not 4-byte aligned");
    }

    Ok(LoadedMacho {
        virt_base,
        phys_base,
        entry_pa,
        end_pa,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct VecRam {
        base: u64,
        data: Mutex<Vec<u8>>,
    }

    impl VecRam {
        fn new(base: u64, size: usize) -> Self {
            Self {
                base,
                data: Mutex::new(vec![0xee; size]),
            }
        }
    }

    impl GuestMemory for VecRam {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()> {
            let off = (gpa - self.base) as usize;
            let guard = self.data.lock().unwrap();
            dst.copy_from_slice(&guard[off..off + dst.len()]);
            Ok(())
        }

        fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()> {
            let off = (gpa - self.base) as usize;
            let mut guard = self.data.lock().unwrap();
            guard[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    fn build_synthetic_fileset(text_va: u64, entry_va: u64, text_payload: &[u8]) -> Vec<u8> {
        let seg1_cmd_sz = 72u32;
        let seg2_cmd_sz = 72u32;
        // LC_UNIXTHREAD: 8B header + 8B flavor/count + 272B ARM_THREAD_STATE64 (68 u32s)
        let thread_cmd_sz = 8 + 8 + 68 * 4;
        let sizeofcmds = seg1_cmd_sz + seg2_cmd_sz + thread_cmd_sz;

        let file_text_off = 0x4000u64;
        let mut img = vec![0u8; file_text_off as usize + text_payload.len()];

        // mach_header_64
        img[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        img[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        img[12..16].copy_from_slice(&MH_FILESET.to_le_bytes());
        img[16..20].copy_from_slice(&3u32.to_le_bytes());
        img[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        // LC_SEGMENT_64 #1 (__TEXT_EXEC)
        let mut p = 32usize;
        img[p..p + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        img[p + 4..p + 8].copy_from_slice(&seg1_cmd_sz.to_le_bytes());
        img[p + 24..p + 32].copy_from_slice(&text_va.to_le_bytes());
        img[p + 32..p + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        img[p + 40..p + 48].copy_from_slice(&file_text_off.to_le_bytes());
        img[p + 48..p + 56].copy_from_slice(&(text_payload.len() as u64).to_le_bytes());
        p += seg1_cmd_sz as usize;

        // LC_SEGMENT_64 #2 (__DATA BSS-only)
        let data_va = text_va + 0x4000;
        img[p..p + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        img[p + 4..p + 8].copy_from_slice(&seg2_cmd_sz.to_le_bytes());
        img[p + 24..p + 32].copy_from_slice(&data_va.to_le_bytes());
        img[p + 32..p + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        img[p + 40..p + 48].copy_from_slice(&0u64.to_le_bytes());
        img[p + 48..p + 56].copy_from_slice(&0u64.to_le_bytes());
        p += seg2_cmd_sz as usize;

        // LC_UNIXTHREAD (ARM_THREAD_STATE64)
        img[p..p + 4].copy_from_slice(&LC_UNIXTHREAD.to_le_bytes());
        img[p + 4..p + 8].copy_from_slice(&thread_cmd_sz.to_le_bytes());
        img[p + 8..p + 12].copy_from_slice(&ARM_THREAD_STATE64.to_le_bytes());
        img[p + 12..p + 16].copy_from_slice(&68u32.to_le_bytes());
        img[p + 16 + 256..p + 16 + 264].copy_from_slice(&entry_va.to_le_bytes());

        img[file_text_off as usize..file_text_off as usize + text_payload.len()]
            .copy_from_slice(text_payload);
        img
    }

    #[test]
    fn loads_mh_fileset_segments_bss_and_entry_point() {
        let base = 0x1_0000_0000u64;
        let ram = VecRam::new(base, 4 * 1024 * 1024);
        let text_va = 0xffff_fe00_0700_4000u64;
        let entry_va = text_va + 0x100;
        let payload = [0x1f, 0x20, 0x03, 0xd5]; // ARM64 NOP
        let img = build_synthetic_fileset(text_va, entry_va, &payload);

        let phys_base = base + 0x20_0000;
        let loaded = load_macho64_into_ram(&img, &ram, phys_base, base + 4 * 1024 * 1024).unwrap();

        assert_eq!(loaded.virt_base, text_va);
        assert_eq!(loaded.phys_base, phys_base);
        assert_eq!(loaded.entry_pa, phys_base + 0x100);
        assert_eq!(loaded.end_pa, phys_base + 0x8000);

        let mut read_text = [0u8; 4];
        ram.read_bytes(phys_base, &mut read_text).unwrap();
        assert_eq!(read_text, payload);

        // Verify BSS tail and __DATA segment were zero-filled (overwriting 0xee sentinel).
        let mut read_bss = [0xffu8; 16];
        ram.read_bytes(phys_base + 0x4000, &mut read_bss).unwrap();
        assert_eq!(read_bss, [0u8; 16]);
    }
}
