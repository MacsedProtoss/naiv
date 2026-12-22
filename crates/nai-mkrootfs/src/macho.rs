//! Pure-Rust Fat Mach-O `x86_64` slice stripper (byte-identical to `lipo`) and
//! `dyld_shared_cache_arm64e` UUID extractor (`org.naios.dyld.uuid`).

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

/// Check open `src_file` via `pread`; if it is a Universal (Fat) Mach-O containing an `x86_64`
/// slice alongside arm64/arm64e slices, write the thinned Fat/single binary into `dst_file` and
/// return `Ok(true)`. Returns `Ok(false)` when unchanged (callers should copy verbatim).
///
/// Mirrors `tools/naios_mkrootfs/macho.py::try_write_stripped_fat_fd`: always skips
/// `/usr/lib/dyld` and `/sbin/launchd` to preserve Apple's exact fat headers on those two binaries.
pub fn try_write_stripped_fat_file(
    src_file: &File,
    dst_file: &mut File,
    src_path: &Path,
) -> Result<bool> {
    let s = src_path.to_string_lossy();
    if s.ends_with("/usr/lib/dyld") || s.ends_with("/sbin/launchd") {
        return Ok(false);
    }

    let mut hdr = [0u8; 8];
    if src_file.read_exact_at(&mut hdr, 0).is_err() {
        return Ok(false);
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let nfat = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let (is64, entry_size) = match magic {
        FAT_MAGIC => (false, 20usize),
        FAT_MAGIC_64 => (true, 32usize),
        _ => return Ok(false),
    };
    if !(2..=20).contains(&nfat) {
        return Ok(false);
    }

    let mut table = vec![0u8; nfat * entry_size];
    if src_file.read_exact_at(&mut table, 8).is_err() {
        return Ok(false);
    }

    #[derive(Clone, Copy)]
    struct FatArch {
        cputype: u32,
        cpusubtype: u32,
        offset: u64,
        size: u64,
        align: u32,
        reserved: u32,
    }

    let mut entries = Vec::with_capacity(nfat);
    for idx in 0..nfat {
        let raw = &table[idx * entry_size..(idx + 1) * entry_size];
        let arch = if is64 {
            FatArch {
                cputype: u32::from_be_bytes(raw[0..4].try_into().unwrap()),
                cpusubtype: u32::from_be_bytes(raw[4..8].try_into().unwrap()),
                offset: u64::from_be_bytes(raw[8..16].try_into().unwrap()),
                size: u64::from_be_bytes(raw[16..24].try_into().unwrap()),
                align: u32::from_be_bytes(raw[24..28].try_into().unwrap()),
                reserved: u32::from_be_bytes(raw[28..32].try_into().unwrap()),
            }
        } else {
            FatArch {
                cputype: u32::from_be_bytes(raw[0..4].try_into().unwrap()),
                cpusubtype: u32::from_be_bytes(raw[4..8].try_into().unwrap()),
                offset: u32::from_be_bytes(raw[8..12].try_into().unwrap()) as u64,
                size: u32::from_be_bytes(raw[12..16].try_into().unwrap()) as u64,
                align: u32::from_be_bytes(raw[16..20].try_into().unwrap()),
                reserved: 0,
            }
        };
        entries.push(arch);
    }

    let kept: Vec<FatArch> = entries
        .into_iter()
        .filter(|e| e.cputype != CPU_TYPE_X86_64)
        .collect();
    if kept.len() == nfat || kept.is_empty() {
        return Ok(false);
    }

    // If only 1 slice remains and it fits cleanly as a thin Mach-O, check if keeping a 1-entry fat
    // header (matching Python `macho.py` and Apple `lipo -remove x86_64`) is expected:
    // keeping the exact same Fat header format preserves code-signing / fat-header invariants.
    let hdr_len = (8 + kept.len() * entry_size) as u64;
    let mut pos = hdr_len;
    let mut new_entries = Vec::with_capacity(kept.len());
    let mut slices = Vec::with_capacity(kept.len());
    for e in kept {
        let alignment: u64 = if e.align < 30 { 1u64 << e.align } else { 4096 };
        let aligned_pos = (pos + alignment - 1) & !(alignment - 1);
        let mut blob = vec![0u8; e.size as usize];
        if src_file.read_exact_at(&mut blob, e.offset).is_err() {
            return Ok(false);
        }
        new_entries.push(FatArch {
            offset: aligned_pos,
            ..e
        });
        slices.push((aligned_pos, blob));
        pos = aligned_pos + e.size;
    }

    let mut out = Vec::with_capacity(pos as usize);
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&(new_entries.len() as u32).to_be_bytes());
    for e in &new_entries {
        out.extend_from_slice(&e.cputype.to_be_bytes());
        out.extend_from_slice(&e.cpusubtype.to_be_bytes());
        if is64 {
            out.extend_from_slice(&e.offset.to_be_bytes());
            out.extend_from_slice(&e.size.to_be_bytes());
            out.extend_from_slice(&e.align.to_be_bytes());
            out.extend_from_slice(&e.reserved.to_be_bytes());
        } else {
            out.extend_from_slice(&(e.offset as u32).to_be_bytes());
            out.extend_from_slice(&(e.size as u32).to_be_bytes());
            out.extend_from_slice(&e.align.to_be_bytes());
        }
    }
    for (aligned_pos, blob) in slices {
        let pad = (aligned_pos as usize).saturating_sub(out.len());
        if pad > 0 {
            out.resize(out.len() + pad, 0);
        }
        out.extend_from_slice(&blob);
    }

    dst_file.seek(SeekFrom::Start(0))?;
    dst_file.set_len(0)?;
    dst_file.write_all(&out)?;
    Ok(true)
}

/// Extract the canonical uppercase 16-byte UUID (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`) from a
/// macOS `dyld_shared_cache_arm64e` header (`dyld_cache_header.uuid` at offset `0x58`).
pub fn extract_dyld_uuid(cache_path: &Path) -> Result<String> {
    let mut f = File::open(cache_path)
        .with_context(|| format!("open dyld_shared_cache '{}'", cache_path.display()))?;
    let mut hdr = [0u8; 0x68];
    f.read_exact(&mut hdr)
        .with_context(|| format!("read dyld_cache_header from '{}'", cache_path.display()))?;
    if !hdr[0..7].eq(b"dyld_v1") {
        bail!(
            "'{}' is not a valid dyld_shared_cache (magic={:?})",
            cache_path.display(),
            &hdr[0..16]
        );
    }
    let uuid_bytes: [u8; 16] = hdr[0x58..0x68].try_into().unwrap();
    Ok(uuid::Uuid::from_bytes(uuid_bytes)
        .hyphenated()
        .to_string()
        .to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    fn make_fat32_binary(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut pos = 8 + slices.len() * 20;
        let mut offsets = Vec::new();
        for (ct, sub, data) in slices {
            let aligned = (pos + 4095) & !4095;
            offsets.push((aligned, *data));
            out.extend_from_slice(&ct.to_be_bytes());
            out.extend_from_slice(&sub.to_be_bytes());
            out.extend_from_slice(&(aligned as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&12u32.to_be_bytes()); // 2^12 = 4096
            pos = aligned + data.len();
        }
        for (aligned, data) in offsets {
            out.resize(aligned, 0);
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn fat_macho_strips_x86_64_and_exempts_dyld_launchd() {
        let tmp = tempfile::tempdir().unwrap();
        let cpu_arm64: u32 = 0x0100_000c;
        let raw = make_fat32_binary(&[
            (CPU_TYPE_X86_64, 3, b"x86_64-payload-bytes"),
            (cpu_arm64, 2, b"arm64e-payload-bytes"),
        ]);
        let src_p = tmp.path().join("tool");
        std::fs::write(&src_p, &raw).unwrap();
        let dst_p = tmp.path().join("tool.thin");

        let src_f = File::open(&src_p).unwrap();
        let mut dst_f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&dst_p)
            .unwrap();
        assert!(try_write_stripped_fat_file(&src_f, &mut dst_f, &src_p).unwrap());
        let out = std::fs::read(&dst_p).unwrap();
        assert_eq!(u32::from_be_bytes(out[0..4].try_into().unwrap()), FAT_MAGIC);
        assert_eq!(u32::from_be_bytes(out[4..8].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_be_bytes(out[8..12].try_into().unwrap()),
            cpu_arm64
        );
        let off = u32::from_be_bytes(out[16..20].try_into().unwrap()) as usize;
        let sz = u32::from_be_bytes(out[20..24].try_into().unwrap()) as usize;
        assert_eq!(&out[off..off + sz], b"arm64e-payload-bytes");

        // `/usr/lib/dyld` and `/sbin/launchd` MUST be exempt
        assert!(
            !try_write_stripped_fat_file(&src_f, &mut dst_f, Path::new("/usr/lib/dyld")).unwrap()
        );
        assert!(
            !try_write_stripped_fat_file(&src_f, &mut dst_f, Path::new("/sbin/launchd")).unwrap()
        );
    }

    #[test]
    fn extract_dyld_uuid_parses_header_offset_0x58() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("dyld_shared_cache_arm64e");
        let mut hdr = [0u8; 0x80];
        hdr[0..15].copy_from_slice(b"dyld_v1  arm64e");
        let want = uuid::Uuid::parse_str("E4F81234-5678-90AB-CDEF-1234567890AB").unwrap();
        hdr[0x58..0x68].copy_from_slice(want.as_bytes());
        std::fs::write(&p, hdr).unwrap();
        assert_eq!(
            extract_dyld_uuid(&p).unwrap(),
            "E4F81234-5678-90AB-CDEF-1234567890AB"
        );
    }
}
