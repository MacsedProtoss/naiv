//! Boot payload, Ambrosia config block, DirectKernel XNU loader, and boot-args helpers.

use crate::adt::{build_direct_kernel_adt, DirectKernelAdtConfig};
use crate::display::BootVideoConfig;
use crate::macho::{align_up_16k, is_macho64, load_macho64_into_ram};
use crate::vmapple::{
    CONFIG_BLOCK_BASE, FIRMWARE_BASE, FIRMWARE_SIZE, NAI_CFG_GPU_MAGIC, NAI_CFG_GPU_MAGIC_OFFSET,
};
use crate::VmMachine;
use anyhow::{ensure, Context, Result};
use nai_devices::GuestMemory;
use nai_protocol::{MachineConfig, GUEST_FIXED_MAC};

/// Initial CPU 0 register handover produced by [`crate::Machine::boot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootHandover {
    /// Physical entry point (`PC`) for vCPU 0 cold boot.
    pub entry_pc: u64,
    /// Initial `X0` register for vCPU 0 cold boot (`boot_args` physical address for XNU DirectKernel, `0` for Ambrosia/raw).
    pub x0: u64,
}

/// Exact size of XNU arm64 `struct boot_args` (rev 2, version 2, 1024-byte `CommandLine`).
pub const XNU_BOOT_ARGS_SIZE: usize = 0x480; // 1152 bytes

/// ARM64 16 KiB page L2 block alignment (32 MiB).
/// XNU `start.s` builds its initial KVA bootstrap mapping using 32 MiB L2 block TTEs,
/// so `phys_base` and `virt_base` MUST share the same offset modulo 32 MiB!
const ARM64_16K_L2_BLOCK: u64 = 32 * 1024 * 1024;
/// Safe panic-log `/pram` buffer size (16 KiB) allocated inside RAM outside PCIe ECAM.
pub(crate) const DIRECT_KERNEL_PRAM_SIZE: u64 = 0x4000;

/// Encode an XNU arm64 `struct boot_args` (Revision 2, Version 2, 1152 bytes) matching
/// `pexpert/arm64/boot.h`.
#[allow(clippy::too_many_arguments)]
pub fn encode_xnu_boot_args(
    virt_base: u64,
    phys_base: u64,
    mem_size: u64,
    top_of_kernel_data: u64,
    device_tree_va: u64,
    device_tree_len: u32,
    cmdline: &str,
    mem_size_actual: u64,
) -> [u8; XNU_BOOT_ARGS_SIZE] {
    encode_xnu_boot_args_with_video(
        virt_base,
        phys_base,
        mem_size,
        top_of_kernel_data,
        device_tree_va,
        device_tree_len,
        cmdline,
        mem_size_actual,
        None,
    )
}

/// Encode XNU arm64 `struct boot_args` with optional `Boot_Video` framebuffer geometry
/// (`0x028..0x058`: `v_baseAddr`, `v_display`, `v_rowBytes`, `v_width`, `v_height`, `v_depth`).
#[allow(clippy::too_many_arguments)]
pub fn encode_xnu_boot_args_with_video(
    virt_base: u64,
    phys_base: u64,
    mem_size: u64,
    top_of_kernel_data: u64,
    device_tree_va: u64,
    device_tree_len: u32,
    cmdline: &str,
    mem_size_actual: u64,
    video: Option<BootVideoConfig>,
) -> [u8; XNU_BOOT_ARGS_SIZE] {
    let mut buf = [0u8; XNU_BOOT_ARGS_SIZE];
    // Revision = 2 (kBootArgsRevision2), Version = 2 (kBootArgsVersion2)
    buf[0x000..0x002].copy_from_slice(&2u16.to_le_bytes());
    buf[0x002..0x004].copy_from_slice(&2u16.to_le_bytes());
    buf[0x008..0x010].copy_from_slice(&virt_base.to_le_bytes());
    buf[0x010..0x018].copy_from_slice(&phys_base.to_le_bytes());
    buf[0x018..0x020].copy_from_slice(&mem_size.to_le_bytes());
    buf[0x020..0x028].copy_from_slice(&top_of_kernel_data.to_le_bytes());
    if let Some(v) = video {
        // Boot_Video: 6 * u64 at 0x028..0x058
        buf[0x028..0x030].copy_from_slice(&v.base_pa.to_le_bytes()); // v_baseAddr
        buf[0x030..0x038].copy_from_slice(&1u64.to_le_bytes()); // v_display = GRAPHICS_MODE (1)
        buf[0x038..0x040].copy_from_slice(&(v.row_bytes as u64).to_le_bytes()); // v_rowBytes
        buf[0x040..0x048].copy_from_slice(&(v.width as u64).to_le_bytes()); // v_width
        buf[0x048..0x050].copy_from_slice(&(v.height as u64).to_le_bytes()); // v_height
        buf[0x050..0x058].copy_from_slice(&(v.depth as u64).to_le_bytes()); // v_depth
    }
    // 0x058..0x05c: machineType = 0
    buf[0x060..0x068].copy_from_slice(&device_tree_va.to_le_bytes());
    buf[0x068..0x06c].copy_from_slice(&device_tree_len.to_le_bytes());
    // 0x06c..0x46c: CommandLine[1024] (capped to 607 bytes so both 608B and 1024B XNU builds parse cleanly)
    let cmd_bytes = cmdline.as_bytes();
    let n = cmd_bytes.len().min(607);
    buf[0x06c..0x06c + n].copy_from_slice(&cmd_bytes[..n]);
    buf[0x06c + n] = 0;
    // 0x470..0x478: bootFlags = 0
    buf[0x478..0x480].copy_from_slice(&mem_size_actual.to_le_bytes());
    buf
}

fn generate_random_seed() -> [u8; 256] {
    let mut seed = [0u8; 256];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut seed).is_ok() {
            return seed;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mut state = now ^ ((std::process::id() as u64) << 32);
    for chunk in seed.as_chunks_mut::<8>().0 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    seed
}

/// Probe `root_disk` (raw file or OverlayBD stack) for an ext4 filesystem and return its
/// superblock `s_uuid` formatted as uppercase `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` for XNU
/// ADT `/chosen/boot-uuid` (matched by PureDarwin `Ext4FileSystemDriver`).
fn detect_ext4_root_uuid(disk: &dyn nai_storage::BlockBackend) -> Option<String> {
    fn read_ext4_sb_uuid(
        disk: &dyn nai_storage::BlockBackend,
        part_byte_off: u64,
    ) -> Option<String> {
        // Ext4 superblock sits at +1024 bytes inside the partition; read 256 bytes covering
        // s_magic (0x38, LE16 == 0xEF53) and s_uuid (0x68..0x78, 16-byte RFC 4122 big-endian).
        let mut sb = [0u8; 256];
        let sb_off = part_byte_off.checked_add(1024)?;
        if sb_off.checked_add(sb.len() as u64)? > disk.capacity_bytes() {
            return None;
        }
        disk.read_at(sb_off, &mut sb).ok()?;
        let magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
        if magic != 0xef53 {
            return None;
        }
        let u = &sb[0x68..0x78];
        if u.iter().all(|&b| b == 0) {
            return None;
        }
        Some(format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        ))
    }

    let cap = disk.capacity_bytes();
    if cap < 68 * 512 {
        return read_ext4_sb_uuid(disk, 0);
    }
    let mut gpt_hdr = [0u8; 512];
    if disk.read_at(512, &mut gpt_hdr).is_ok() && &gpt_hdr[0..8] == b"EFI PART" {
        let part_lba = u64::from_le_bytes(gpt_hdr[72..80].try_into().ok()?);
        let nparts = u32::from_le_bytes(gpt_hdr[80..84].try_into().ok()?).min(128) as usize;
        let psz = u32::from_le_bytes(gpt_hdr[84..88].try_into().ok()?) as usize;
        if (128..=512).contains(&psz) && nparts > 0 {
            let table_off = part_lba.checked_mul(512)?;
            let table_len = nparts.checked_mul(psz)?;
            if table_off.checked_add(table_len as u64)? <= cap {
                let mut table = vec![0u8; table_len];
                if disk.read_at(table_off, &mut table).is_ok() {
                    for i in 0..nparts {
                        let ent = &table[i * psz..(i + 1) * psz];
                        if ent[0..16].iter().all(|&b| b == 0) {
                            continue;
                        }
                        let first_lba = u64::from_le_bytes(ent[32..40].try_into().ok()?);
                        if let Some(part_off) = first_lba.checked_mul(512) {
                            if let Some(uuid) = read_ext4_sb_uuid(disk, part_off) {
                                return Some(uuid);
                            }
                        }
                    }
                }
            }
        }
    }
    read_ext4_sb_uuid(disk, 0)
}

/// Core pure-memory loader for `MachineConfig::NaiVirtArm64V1` Mach-O payloads (extracted for unit tests).
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_direct_macho_kernel(
    ram: &dyn GuestMemory,
    ram_base: u64,
    ram_size: u64,
    nr_cpus: u32,
    kbytes: &[u8],
    external_adt: Option<&[u8]>,
    initrd_bytes: Option<&[u8]>,
    boot_args_str: &str,
    root_uuid: Option<String>,
    boot_video: Option<BootVideoConfig>,
) -> Result<BootHandover> {
    let ram_end = ram_base
        .checked_add(ram_size)
        .ok_or_else(|| anyhow::anyhow!("guest RAM size overflow"))?;
    ensure!(
        ram_size > DIRECT_KERNEL_PRAM_SIZE + 0x10_0000,
        "guest RAM ({ram_size} bytes) too small for DirectKernel XNU boot"
    );

    // Reserve 16 KiB at the top of RAM for `/pram` (panic log), and when GUI linear framebuffer
    // is enabled, keep `usable_ram_end` below `boot_video.base_pa` so XNU pmap never overwrites it.
    let pram_pa = align_up_16k(ram_end - DIRECT_KERNEL_PRAM_SIZE);
    let usable_ram_end = match boot_video {
        Some(v) => v.base_pa.min(pram_pa),
        None => pram_pa,
    };

    // Place `phys_base` on a 32 MiB L2 block boundary (both ARM64 layouts are already aligned)
    // so XNU `start.s`'s 32 MiB L2 block KVA mapping matches `(virt_base - phys_base)` with zero skew.
    let phys_base = (ram_base + ARM64_16K_L2_BLOCK - 1) & !(ARM64_16K_L2_BLOCK - 1);
    let loaded = load_macho64_into_ram(kbytes, ram, phys_base, usable_ram_end)
        .context("load DirectKernel Mach-O/MH_FILESET into guest RAM")?;

    let adt_pa = loaded.end_pa;
    let seed = generate_random_seed();

    // Two-pass ADT placement: when synthesizing ADT, first determine exact serialized length
    // so `/chosen/memory-map/DeviceTree` and `/chosen/memory-map/RAMDisk` contain exact GPAs.
    let (adt_bytes, rd_placement) = if let Some(ext) = external_adt {
        let rd_pa = align_up_16k(adt_pa + ext.len() as u64);
        let rd = initrd_bytes.map(|b| (rd_pa, b.len() as u64));
        (ext.to_vec(), rd)
    } else {
        let mut adt_cfg = DirectKernelAdtConfig {
            nr_cpus,
            ram_base,
            ram_size,
            random_seed: seed,
            adt_pa,
            adt_len: 0,
            ramdisk: initrd_bytes.map(|b| (0, b.len() as u64)),
            pram: Some((pram_pa, DIRECT_KERNEL_PRAM_SIZE)),
            root_uuid: root_uuid.clone(),
        };
        let draft_len = build_direct_kernel_adt(&adt_cfg).len() as u64;
        let rd_pa = align_up_16k(adt_pa + draft_len);
        adt_cfg.adt_len = draft_len;
        adt_cfg.ramdisk = initrd_bytes.map(|b| (rd_pa, b.len() as u64));
        let final_adt = build_direct_kernel_adt(&adt_cfg);
        ensure!(
            final_adt.len() as u64 == draft_len,
            "ADT length changed between layout passes ({} vs {})",
            final_adt.len(),
            draft_len
        );
        (final_adt, adt_cfg.ramdisk)
    };

    let adt_end = align_up_16k(adt_pa + adt_bytes.len() as u64);
    ensure!(
        adt_end <= usable_ram_end,
        "ADT ({} bytes at {adt_pa:#x}) exceeds usable guest RAM end {usable_ram_end:#x}",
        adt_bytes.len()
    );
    ram.write_bytes(adt_pa, &adt_bytes)?;

    let after_rd = if let (Some((rd_pa, rd_len)), Some(rd_bytes)) = (rd_placement, initrd_bytes) {
        let rd_end = align_up_16k(rd_pa + rd_len);
        ensure!(
            rd_end <= usable_ram_end,
            "initrd/ramdisk ({rd_len} bytes at {rd_pa:#x}) exceeds usable guest RAM end {usable_ram_end:#x}"
        );
        ram.write_bytes(rd_pa, rd_bytes)?;
        rd_end
    } else {
        adt_end
    };

    let boot_args_pa = after_rd;
    let top_of_kernel_data = align_up_16k(boot_args_pa + XNU_BOOT_ARGS_SIZE as u64);
    ensure!(
        top_of_kernel_data <= usable_ram_end,
        "boot_args at {boot_args_pa:#x} exceeds usable guest RAM end {usable_ram_end:#x}"
    );

    let adt_va = loaded.virt_base + (adt_pa - loaded.phys_base);
    let mem_size = usable_ram_end - loaded.phys_base;
    let ba_bytes = encode_xnu_boot_args_with_video(
        loaded.virt_base,
        loaded.phys_base,
        mem_size,
        top_of_kernel_data,
        adt_va,
        adt_bytes.len() as u32,
        boot_args_str,
        ram_size,
        boot_video,
    );
    ram.write_bytes(boot_args_pa, &ba_bytes)?;

    tracing::info!(
        entry_pa = format_args!("{:#x}", loaded.entry_pa),
        virt_base = format_args!("{:#x}", loaded.virt_base),
        phys_base = format_args!("{:#x}", loaded.phys_base),
        adt_pa = format_args!("{adt_pa:#x}"),
        adt_len = adt_bytes.len(),
        boot_args_pa = format_args!("{boot_args_pa:#x}"),
        top_of_kernel_data = format_args!("{top_of_kernel_data:#x}"),
        has_ramdisk = initrd_bytes.is_some(),
        "loaded DirectKernel arm64 Mach-O XNU payload"
    );

    Ok(BootHandover {
        entry_pc: loaded.entry_pa,
        x0: boot_args_pa,
    })
}

impl VmMachine<crate::Vmapple> {
    pub(crate) fn boot_ambrosia(&self) -> Result<BootHandover> {
        let MachineConfig::VmappleV1 {
            firmware_path,
            boot_args,
            ecid,
            assets,
        } = &self.config.vm.machine
        else {
            anyhow::bail!("unexpected machine for boot_ambrosia")
        };

        let fw_bytes = std::fs::read(firmware_path)
            .with_context(|| format!("read Ambrosia firmware {}", firmware_path.display()))?;
        ensure!(
            fw_bytes.len() as u64 <= FIRMWARE_SIZE,
            "firmware size {} exceeds 1 MiB",
            fw_bytes.len()
        );
        self.memory.write_bytes(FIRMWARE_BASE, &fw_bytes)?;
        let effective_ecid = ecid.unwrap_or(0xc601_757a_09b9_f451);
        self.write_ambrosia_config_block(effective_ecid)?;
        let args_str = boot_args.as_deref().unwrap_or("");
        let inject_balloon_patch = self.balloon_backend.is_some();
        let override_kernel = if let Some(ref kpath) = assets.kernel_override {
            let kbytes = std::fs::read(kpath)
                .with_context(|| format!("read override kernelcache {}", kpath.display()))?;
            ensure!(
                !kbytes.is_empty() && kbytes.len() <= 256 * 1024 * 1024,
                "override kernelcache '{}' size {} bytes out of valid range (1..=256 MiB)",
                kpath.display(),
                kbytes.len()
            );
            tracing::info!(
                kernel = %kpath.display(),
                bytes = kbytes.len(),
                "injecting override-kernelcache.im4p into Ambrosia bundle.cpio"
            );
            Some(kbytes)
        } else {
            None
        };
        let override_local_policy = if let Some(ref lp_path) = assets.local_policy_override {
            let bytes = std::fs::read(lp_path)
                .with_context(|| format!("read override local-policy {}", lp_path.display()))?;
            ensure!(
                !bytes.is_empty() && bytes.len() <= 16 * 1024 * 1024,
                "override local-policy '{}' size {} bytes out of valid range (1..=16 MiB)",
                lp_path.display(),
                bytes.len()
            );
            tracing::info!(
                path = %lp_path.display(),
                bytes = bytes.len(),
                "injecting override-local-policy.img4 into Ambrosia bundle.cpio"
            );
            Some(bytes)
        } else {
            None
        };
        let override_sfr_apticket = if let Some(ref sfr_path) = assets.sfr_apticket_override {
            let bytes = std::fs::read(sfr_path)
                .with_context(|| format!("read override sfr-apticket {}", sfr_path.display()))?;
            ensure!(
                !bytes.is_empty() && bytes.len() <= 16 * 1024 * 1024,
                "override sfr-apticket '{}' size {} bytes out of valid range (1..=16 MiB)",
                sfr_path.display(),
                bytes.len()
            );
            tracing::info!(
                path = %sfr_path.display(),
                bytes = bytes.len(),
                "injecting override-sfr-apticket.der into Ambrosia bundle.cpio"
            );
            Some(bytes)
        } else {
            None
        };
        if !args_str.is_empty()
            || inject_balloon_patch
            || override_kernel.is_some()
            || override_local_policy.is_some()
            || override_sfr_apticket.is_some()
        {
            let bundle_gpa = self.memory.ram.guest_base() + 0x2000_0000;
            let max_bundle_len: u64 = 512 << 20; // Ambrosia `bundle::MAX_LEN`
            let avail_ram = self
                .memory
                .ram
                .size()
                .saturating_sub(bundle_gpa - self.memory.ram.guest_base());
            let cap = max_bundle_len.min(avail_ram) as usize;
            let plist = build_ambrosia_config_plist(args_str, inject_balloon_patch);
            write_ambrosia_bundle_cpio_to_ram(
                &self.memory.ram,
                bundle_gpa,
                cap,
                plist.as_bytes(),
                override_kernel.as_deref(),
                override_local_policy.as_deref(),
                override_sfr_apticket.as_deref(),
            )?;
        }
        Ok(BootHandover {
            entry_pc: FIRMWARE_BASE,
            x0: 0,
        })
    }
}
impl VmMachine<crate::NaiVirt> {
    pub(crate) fn boot_direct_kernel(&self) -> Result<BootHandover> {
        let MachineConfig::NaiVirtArm64V1 {
            kernel_path,
            dtb_path,
            initrd_path,
            boot_args,
            root_uuid,
        } = &self.config.vm.machine
        else {
            anyhow::bail!("unexpected machine for boot_direct_kernel")
        };

        let kbytes = std::fs::read(kernel_path)
            .with_context(|| format!("read direct kernel {}", kernel_path.display()))?;
        let initrd_bytes = match initrd_path {
            Some(p) => Some(
                std::fs::read(p).with_context(|| format!("read direct initrd {}", p.display()))?,
            ),
            None => None,
        };
        if is_macho64(&kbytes) {
            let ext_adt = match dtb_path {
                Some(p) => Some(
                    std::fs::read(p)
                        .with_context(|| format!("read direct ADT/DTB {}", p.display()))?,
                ),
                None => None,
            };
            let effective_root_uuid = root_uuid.clone().or_else(|| {
                if initrd_bytes.is_some() {
                    return None;
                }
                let detected = detect_ext4_root_uuid(self.root_disk.as_ref());
                if let Some(ref u) = detected {
                    tracing::info!(
                        boot_uuid = %u,
                        "auto-detected ext4 root superblock s_uuid for DirectKernel /chosen/boot-uuid"
                    );
                }
                detected
            });
            load_direct_macho_kernel(
                &self.memory.ram,
                self.memory.ram.guest_base(),
                self.memory.ram.size(),
                self.config.vm.cpus.max(1),
                &kbytes,
                ext_adt.as_deref(),
                initrd_bytes.as_deref(),
                boot_args.as_deref().unwrap_or(""),
                effective_root_uuid,
                self.display.as_ref().and_then(|d| d.boot_video()),
            )
        } else {
            // Raw ARM64 binary fallback (used by HVF self-tests & flat test kernels).
            self.memory
                .ram
                .write_bytes(self.memory.ram.guest_base(), &kbytes)?;
            if let Some(ref ibytes) = initrd_bytes {
                self.memory
                    .ram
                    .write_bytes(self.memory.ram.guest_base() + 0x0400_0000, ibytes)?;
            }
            Ok(BootHandover {
                entry_pc: self.memory.ram.guest_base(),
                x0: 0,
            })
        }
    }
}
impl VmMachine<crate::Vmapple> {
    /// Populate the exact QEMU `VMAppleCfg` struct at `0x0040_0000` (expected by Ambrosia 0.1.3).
    fn write_ambrosia_config_block(&self, ecid: u64) -> Result<()> {
        let mut blk = vec![0u8; 4096];
        let ram_bytes = self.config.vm.memory_mib * 1024 * 1024;
        let nr_cpus = self.config.vm.cpus.max(1);

        blk[0x000..0x004].copy_from_slice(&2u32.to_le_bytes()); // version = 2
        blk[0x004..0x008].copy_from_slice(&nr_cpus.to_le_bytes());
        blk[0x008..0x00c].copy_from_slice(&1u32.to_le_bytes()); // unk1
        blk[0x00c..0x010].copy_from_slice(&1u32.to_le_bytes()); // unk2
        blk[0x010..0x014].copy_from_slice(&0x20u32.to_le_bytes()); // unk3
        blk[0x018..0x020].copy_from_slice(&ecid.to_le_bytes());
        blk[0x020..0x028].copy_from_slice(&ram_bytes.to_le_bytes());
        blk[0x02c..0x030].copy_from_slice(&1u32.to_le_bytes()); // unk5
        blk[0x030..0x034].copy_from_slice(&1u32.to_le_bytes()); // unk6
        let rnd: u32 = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(1)
            ^ std::process::id().wrapping_mul(2654435761))
        .max(1);
        blk[0x038..0x03c].copy_from_slice(&rnd.to_le_bytes()); // per-process random

        // MAC addresses
        blk[0x040..0x046].copy_from_slice(&GUEST_FIXED_MAC);
        blk[0x048..0x04e].copy_from_slice(&GUEST_FIXED_MAC);

        // cpu_ids[0x80]
        for i in 0..nr_cpus.min(128) {
            let off = 0x100 + (i as usize) * 4;
            blk[off..off + 4].copy_from_slice(&i.to_le_bytes());
        }

        // Fixed NUL-padded 32-byte strings read by Ambrosia
        fn put_str(dst: &mut [u8], off: usize, s: &str) {
            let b = s.as_bytes();
            let n = b.len().min(31);
            dst[off..off + n].copy_from_slice(&b[..n]);
        }
        put_str(&mut blk, 0x500, "1234");
        put_str(&mut blk, 0x520, "D/A");
        put_str(&mut blk, 0x540, "VM0001");
        blk[0x580..0x584].copy_from_slice(&1u32.to_le_bytes()); // unk10
        put_str(&mut blk, 0x584, "Apple M1 (Virtual)");

        // Opt-in ParavirtualizedGraphics DeviceTree flag for patched Ambrosia (`macos-gui`)
        if self.config.vm.devices.has(nai_protocol::Device::Gpu) {
            blk[NAI_CFG_GPU_MAGIC_OFFSET..NAI_CFG_GPU_MAGIC_OFFSET + 4]
                .copy_from_slice(&NAI_CFG_GPU_MAGIC.to_le_bytes());
        }

        self.memory.write_bytes(CONFIG_BLOCK_BASE, &blk)?;
        Ok(())
    }
}

fn build_ambrosia_config_plist(boot_args: &str, inject_balloon_patch: bool) -> String {
    let unsealed_ssv = boot_args
        .split_whitespace()
        .any(|t| t == "naios.unsealed_ssv=1");
    // Preserve `naios.unsealed_ssv=1` in kernel boot-args so custom naiOS XNU handles
    // csr_check/csrctl/rootvp natively from source without brittle byte patches;
    // stock XNU ignores unknown boot-args and continues to use the stock Ambrosia patches below.
    let escaped = boot_args
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");

    let mut patch_entries = String::new();
    if unsealed_ssv {
        // Opt-in Ambrosia Kernel.Patch for unsealed naios APFS rootfs on stock Darwin:
        // Coexisting rules for macOS 27.2 (26B123) and macOS 26.5 (25F71, xnu-12377.121.6).
        // Each rule's Find pattern is unique to its kernelcache (0 cross-matches):
        // 1. _csr_check -> `mov w0, #0; ret` (allows CSR_ALLOW_UNAUTHENTICATED_ROOT)
        // 2. bsd_init rootvp auth check -> NOP branch to panic("rootvp not authenticated after mounting")
        // 3. apfs _is_root_hash_authentication_required -> `mov w0, #0; ret`
        patch_entries.push_str(
            "               <dict>\n\
                 <key>Comment</key>\n\
                 <string>27.2 (26B123) _csr_check</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>6KX+sAj5Q7kJMQASKgEdMg==</data>\n\
                 <key>Replace</key>\n\
                 <data>AACAUsADX9YJMQASKgEdMg==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>27.2 (26B123) bsd_init rootvp auth check</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>4AMUqh8gA9VoQQA1GQEANw==</data>\n\
                 <key>Replace</key>\n\
                 <data>4AMUqh8gA9UfIAPVGQEANw==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>27.2 (26B123) apfs _is_root_hash_authentication_required</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.filesystems.apfs</string>\n\
                 <key>Find</key>\n\
                 <data>XyQD1X8jA9X/AwLR+F8EqfZXBan0Twap/XsHqf3DAZHzAwGq9gMAqgACgFJv+QKU</data>\n\
                 <key>Replace</key>\n\
                 <data>XyQD1QAAgFLAA1/W+F8EqfZXBan0Twap/XsHqf3DAZHzAwGq9gMAqgACgFJv+QKU</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) _csr_check</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>aLj+kAhxQLkJMQASKgEdMg==</data>\n\
                 <key>Replace</key>\n\
                 <data>AACAUsADX9YJMQASKgEdMg==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) sys_csrctl(CSR_SYSCALL_CHECK)</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>abj+kClxQLkqMQASSwEdMiwCgFI/AQxqSQGLGh8BKWrgB58aEgAAFA==</data>\n\
                 <key>Replace</key>\n\
                 <data>abj+kClxQLkqMQASSwEdMiwCgFI/AQxqSQGLGh8BKWoAAIBSEgAAFA==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) bsd_init rootvp auth check</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>4AMUqh8gA9WoQAA1GQEANw==</data>\n\
                 <key>Replace</key>\n\
                 <data>4AMUqh8gA9UfIAPVGQEANw==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) apfs _is_root_hash_authentication_required</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.filesystems.apfs</string>\n\
                 <key>Find</key>\n\
                 <data>fyMD1f8DAtH4XwSp9lcFqfRPBqn9ewep/cMBkfMDAar2AwCqAAKAUg==</data>\n\
                 <key>Replace</key>\n\
                 <data>AACAUsADX9b4XwSp9lcFqfRPBqn9ewep/cMBkfMDAar2AwCqAAKAUg==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n",
        );
    }

    if inject_balloon_patch {
        // In-memory Ambrosia Kernel.Patch fixing AppleVirtIOBalloon's arm64e 16 KiB page ratio
        // bug (0x4000 / PAGE_SIZE == 1 -> 4) in initWithPageCount + split, plus non-zeroing
        // single-page balloon buffer allocation (Z_ZERO clear via bit 31) so elastic boot-floor
        // reservations do not Stage-2 fault untouched guest RAM. Keeps SIP ON and SSV sealed.
        patch_entries.push_str(
            "               <dict>\n\
                 <key>Comment</key>\n\
                 <string>AppleVirtIOBalloonMemory::initWithPageCount 16KiB ratio udiv -> movz x8, #4</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.driver.AppleVirtIO</string>\n\
                 <key>Find</key>\n\
                 <data>KACAUggh1RoIfUCTCQCIUigJyJo=</data>\n\
                 <key>Replace</key>\n\
                 <data>KACAUggh1RoIfUCTCQCIUogAgNI=</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>AppleVirtIOBalloonMemory::split 16KiB ratio udiv -> movz x8, #4</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.driver.AppleVirtIO</string>\n\
                 <key>Find</key>\n\
                 <data>KACAUggh2RoIfUCTCQCIUigJyJo=</data>\n\
                 <key>Replace</key>\n\
                 <data>KACAUggh2RoIfUCTCQCIUogAgNI=</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>AppleVirtIOBalloonMemory::initWithPageCount withOptions 0x10 -> 0x80000000 (no-zero)</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.driver.AppleVirtIO</string>\n\
                 <key>Find</key>\n\
                 <data>AAKAUgEAiFICAIhS</data>\n\
                 <key>Replace</key>\n\
                 <data>AACwUgEAiFICAIhS</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) IOBufferMemoryDescriptor::initWithPhysicalMask clear Z_ZERO on bit 31</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>nwIA8YgAglKJBIJSKAGIGuADFqrhAxWqfwgA8UMKAFTiAwOq4wMIqg==</data>\n\
                 <key>Replace</key>\n\
                 <data>nwIA8YgAglKJBIJSKAGIGuADFqrhAxWqfwgA8UMKAFTiAwOqA3VqCg==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n",
        );
    }

    let kernel_patch_xml = if patch_entries.is_empty() {
        String::new()
    } else {
        format!(
            "  <key>Kernel</key>\n\
               <dict>\n\
                 <key>Patch</key>\n\
                 <array>\n\
                 {patch_entries}\
                 </array>\n\
               </dict>\n"
        )
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>BootArgs</key>\n\
           <string>{escaped}</string>\n\
         {kernel_patch_xml}\
         </dict>\n\
         </plist>\n"
    )
}

#[cfg(test)]
fn build_ambrosia_bundle_cpio(
    boot_args: &str,
    inject_balloon_patch: bool,
    override_kernelcache: Option<&[u8]>,
    override_local_policy: Option<&[u8]>,
    override_sfr_apticket: Option<&[u8]>,
) -> Vec<u8> {
    let plist = build_ambrosia_config_plist(boot_args, inject_balloon_patch);
    let mut out = Vec::new();
    append_cpio_newc_entry(&mut out, "config.plist", 0o100644, plist.as_bytes());
    if let Some(kc_bytes) = override_kernelcache {
        append_cpio_newc_entry(&mut out, "override-kernelcache.im4p", 0o100644, kc_bytes);
    }
    if let Some(lp_bytes) = override_local_policy {
        append_cpio_newc_entry(&mut out, "override-local-policy.img4", 0o100644, lp_bytes);
    }
    if let Some(sfr_bytes) = override_sfr_apticket {
        append_cpio_newc_entry(&mut out, "override-sfr-apticket.der", 0o100644, sfr_bytes);
    }
    append_cpio_newc_entry(&mut out, "TRAILER!!!", 0, &[]);
    out
}

#[cfg(target_os = "macos")]
#[link(name = "compression")]
extern "C" {
    fn compression_decode_buffer(
        dst_buffer: *mut u8,
        dst_size: usize,
        src_buffer: *const u8,
        src_size: usize,
        scratch_buffer: *mut std::ffi::c_void,
        algorithm: u32,
    ) -> usize;
}

#[cfg(target_os = "macos")]
const COMPRESSION_LZFSE: u32 = 0x801;

struct LzfseIm4p<'a> {
    kind: [u8; 4],
    description: &'a [u8],
    lzfse_data: &'a [u8],
    unpacked_size: usize,
}

fn read_der_tlv<'a>(buf: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let &tag = buf.first()?;
    let &len_byte = buf.get(1)?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || buf.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for &b in &buf[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((tag, &buf[hdr_len..end], &buf[end..]))
}

fn read_der_uint(contents: &[u8]) -> Option<usize> {
    if contents.is_empty() || (contents[0] & 0x80) != 0 {
        return None;
    }
    let mut v = 0usize;
    for &b in contents {
        v = v.checked_shl(8)?.checked_add(b as usize)?;
    }
    Some(v)
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_nz = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

/// Parse a bare `IM4P` (or `IMG4` wrapping `IM4P`) carrying an unencrypted LZFSE (`bvx*`) payload
/// with an explicit trailing unpacked size (`SEQUENCE { INTEGER algo, INTEGER size }`).
fn parse_lzfse_im4p(data: &[u8]) -> Option<LzfseIm4p<'_>> {
    const TAG_INTEGER: u8 = 0x02;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_IA5_STRING: u8 = 0x16;
    const TAG_SEQUENCE: u8 = 0x30;

    let (tag, mut body, _) = read_der_tlv(data)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (t0, magic, rest) = read_der_tlv(body)?;
    if t0 != TAG_IA5_STRING {
        return None;
    }
    if magic == b"IMG4" {
        let (it, ibody, _) = read_der_tlv(rest)?;
        if it != TAG_SEQUENCE {
            return None;
        }
        let (mt, mval, mrest) = read_der_tlv(ibody)?;
        if mt != TAG_IA5_STRING || mval != b"IM4P" {
            return None;
        }
        body = mrest;
    } else if magic == b"IM4P" {
        body = rest;
    } else {
        return None;
    }

    let (kt, kval, body) = read_der_tlv(body)?;
    if kt != TAG_IA5_STRING || kval.len() != 4 {
        return None;
    }
    let kind: [u8; 4] = kval.try_into().ok()?;
    let (dt, description, body) = read_der_tlv(body)?;
    if dt != TAG_IA5_STRING {
        return None;
    }
    let (pt, payload, mut rest) = read_der_tlv(body)?;
    if pt != TAG_OCTET_STRING || !payload.starts_with(b"bvx") {
        return None;
    }
    let mut unpacked_size = None;
    while !rest.is_empty() {
        let (et, ebody, next) = read_der_tlv(rest)?;
        rest = next;
        match et {
            // Encrypted KBAG — cannot unpack on host.
            TAG_OCTET_STRING => return None,
            TAG_SEQUENCE => {
                let (at, _, irest) = read_der_tlv(ebody)?;
                let (st, sbody, _) = read_der_tlv(irest)?;
                if at == TAG_INTEGER && st == TAG_INTEGER {
                    unpacked_size = read_der_uint(sbody);
                }
            }
            _ => {}
        }
    }
    let unpacked_size = unpacked_size?;
    if unpacked_size == 0 || unpacked_size > 256 * 1024 * 1024 {
        return None;
    }
    Some(LzfseIm4p {
        kind,
        description,
        lzfse_data: payload,
        unpacked_size,
    })
}

/// Build the strict DER `IM4P` prefix (`Packing::Raw`) immediately preceding `raw_len` payload bytes.
fn build_raw_im4p_prefix(kind: &[u8; 4], description: &[u8], raw_len: usize) -> Vec<u8> {
    let mut inner_prefix = Vec::with_capacity(32 + description.len());
    // IA5String "IM4P"
    inner_prefix.extend_from_slice(&[0x16, 4]);
    inner_prefix.extend_from_slice(b"IM4P");
    // IA5String kind (4 bytes)
    inner_prefix.extend_from_slice(&[0x16, 4]);
    inner_prefix.extend_from_slice(kind);
    // IA5String description
    inner_prefix.push(0x16);
    encode_der_len(&mut inner_prefix, description.len());
    inner_prefix.extend_from_slice(description);
    // OCTET STRING tag + length (payload bytes follow immediately)
    inner_prefix.push(0x04);
    encode_der_len(&mut inner_prefix, raw_len);

    let seq_len = inner_prefix.len() + raw_len;
    let mut out = Vec::with_capacity(8 + inner_prefix.len());
    out.push(0x30);
    encode_der_len(&mut out, seq_len);
    out.extend_from_slice(&inner_prefix);
    out
}

fn cpio_newc_header(name: &str, mode: u32, data_len: usize) -> Vec<u8> {
    let namesize = name.len() + 1;
    let hdr = format!(
        "070701\
         {:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}\
         {:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        1u32, mode, 0u32, 0u32, 1u32, 0u32, data_len, 0u32, 0u32, 0u32, 0u32, namesize, 0u32,
    );
    let mut out = Vec::with_capacity(110 + namesize + 4);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

/// Stream `bundle.cpio` directly into Guest RAM at `bundle_gpa`, decoding LZFSE `override-kernelcache.im4p`
/// payloads on the fly via macOS `libcompression` directly into Guest RAM as a `Packing::Raw` IM4P
/// (zero disk cache, zero intermediate 78 MiB host allocation, ~260–280 ms faster cold boot).
fn write_ambrosia_bundle_cpio_to_ram(
    ram: &nai_snapshot::CanonicalMemory,
    bundle_gpa: u64,
    cap: usize,
    plist_bytes: &[u8],
    override_kernelcache: Option<&[u8]>,
    override_local_policy: Option<&[u8]>,
    override_sfr_apticket: Option<&[u8]>,
) -> Result<()> {
    let ram_base_off = (bundle_gpa - ram.guest_base()) as usize;
    ensure!(
        ram_base_off
            .checked_add(cap)
            .is_some_and(|e| e as u64 <= ram.size()),
        "bundle.cpio target range exceeds guest RAM"
    );
    let mut pos = 0usize;

    let write_slice = |pos: &mut usize, bytes: &[u8]| -> Result<()> {
        let end = pos
            .checked_add(bytes.len())
            .filter(|&e| e <= cap)
            .with_context(|| format!("Ambrosia bundle.cpio exceeds {cap} byte capacity"))?;
        ram.write_bytes(bundle_gpa + *pos as u64, bytes)?;
        *pos = end;
        Ok(())
    };
    let pad4 = |pos: &mut usize| -> Result<()> {
        let rem = *pos % 4;
        if rem != 0 {
            let zeros = [0u8; 4];
            write_slice(pos, &zeros[..4 - rem])?;
        }
        Ok(())
    };
    let write_entry = |pos: &mut usize, name: &str, mode: u32, data: &[u8]| -> Result<()> {
        let hdr = cpio_newc_header(name, mode, data.len());
        write_slice(pos, &hdr)?;
        write_slice(pos, data)?;
        pad4(pos)
    };

    write_entry(&mut pos, "config.plist", 0o100644, plist_bytes)?;

    if let Some(kc_bytes) = override_kernelcache {
        let mut wrote_raw = false;
        #[cfg(target_os = "macos")]
        if let Some(parsed) = parse_lzfse_im4p(kc_bytes) {
            let prefix =
                build_raw_im4p_prefix(&parsed.kind, parsed.description, parsed.unpacked_size);
            let total_im4p_len = prefix.len() + parsed.unpacked_size;
            let hdr = cpio_newc_header("override-kernelcache.im4p", 0o100644, total_im4p_len);
            let payload_pos = pos + hdr.len() + prefix.len();
            if let Some(end_pos) = payload_pos.checked_add(parsed.unpacked_size) {
                if end_pos.next_multiple_of(4) + 128 <= cap {
                    let t0 = std::time::Instant::now();
                    let dst_ptr = unsafe { ram.hva_ptr().add(ram_base_off + payload_pos) };
                    let decoded = unsafe {
                        compression_decode_buffer(
                            dst_ptr,
                            parsed.unpacked_size,
                            parsed.lzfse_data.as_ptr(),
                            parsed.lzfse_data.len(),
                            std::ptr::null_mut(),
                            COMPRESSION_LZFSE,
                        )
                    };
                    if decoded == parsed.unpacked_size {
                        write_slice(&mut pos, &hdr)?;
                        write_slice(&mut pos, &prefix)?;
                        pos += parsed.unpacked_size;
                        pad4(&mut pos)?;
                        wrote_raw = true;
                        tracing::info!(
                            compressed_bytes = kc_bytes.len(),
                            raw_bytes = total_im4p_len,
                            decode_ms = t0.elapsed().as_millis() as u64,
                            "decoded LZFSE kernelcache directly into guest RAM as Packing::Raw IM4P"
                        );
                    }
                }
            }
        }
        if !wrote_raw {
            write_entry(&mut pos, "override-kernelcache.im4p", 0o100644, kc_bytes)?;
        }
    }

    if let Some(lp_bytes) = override_local_policy {
        write_entry(&mut pos, "override-local-policy.img4", 0o100644, lp_bytes)?;
    }
    if let Some(sfr_bytes) = override_sfr_apticket {
        write_entry(&mut pos, "override-sfr-apticket.der", 0o100644, sfr_bytes)?;
    }
    write_entry(&mut pos, "TRAILER!!!", 0, &[])?;
    Ok(())
}

#[cfg(test)]
fn append_cpio_newc_entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
    out.extend_from_slice(&cpio_newc_header(name, mode, data.len()));
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[cfg(test)]
mod tests {
    use crate::{Machine, NaiVirt};
    const RAM_BASE_GPA: u64 = NaiVirt::LAYOUT.ram_base;
    use super::*;

    fn parse_cpio_entries(mut buf: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut entries = Vec::new();
        while buf.len() >= 110 {
            assert_eq!(&buf[0..6], b"070701");
            let filesize =
                usize::from_str_radix(std::str::from_utf8(&buf[54..62]).unwrap(), 16).unwrap();
            let namesize =
                usize::from_str_radix(std::str::from_utf8(&buf[94..102]).unwrap(), 16).unwrap();
            let name_end = 110 + namesize;
            let name = std::str::from_utf8(&buf[110..name_end - 1])
                .unwrap()
                .to_string();
            let data_start = name_end.next_multiple_of(4);
            let data_end = data_start + filesize;
            let data = buf[data_start..data_end].to_vec();
            let next = data_end.next_multiple_of(4);
            buf = &buf[next..];
            if name == "TRAILER!!!" {
                break;
            }
            entries.push((name, data));
        }
        entries
    }

    #[test]
    fn bundle_cpio_carries_override_kernelcache_and_stock_patches_coexisting() {
        let fake_kc = b"\xcf\xfa\xed\xfefake-custom-xnu-kernelcache";
        let fake_lp = b"fake-local-policy-img4";
        let fake_sfr = b"fake-sfr-apticket-der";
        let cpio = build_ambrosia_bundle_cpio(
            "naios.unsealed_ssv=1 naios.free_page_report=1",
            true,
            Some(fake_kc),
            Some(fake_lp),
            Some(fake_sfr),
        );
        let entries = parse_cpio_entries(&cpio);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].0, "config.plist");
        let plist = std::str::from_utf8(&entries[0].1).unwrap();
        assert!(plist.contains("naios.unsealed_ssv=1"));
        assert!(plist.contains("com.apple.filesystems.apfs"));
        assert!(plist.contains("com.apple.driver.AppleVirtIO"));
        assert_eq!(entries[1].0, "override-kernelcache.im4p");
        assert_eq!(entries[1].1.as_slice(), fake_kc);
        assert_eq!(entries[2].0, "override-local-policy.img4");
        assert_eq!(entries[2].1.as_slice(), fake_lp);
        assert_eq!(entries[3].0, "override-sfr-apticket.der");
        assert_eq!(entries[3].1.as_slice(), fake_sfr);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn write_ambrosia_bundle_decodes_lzfse_im4p_directly_into_guest_ram() {
        #[link(name = "compression")]
        extern "C" {
            fn compression_encode_buffer(
                dst_buffer: *mut u8,
                dst_size: usize,
                src_buffer: *const u8,
                src_size: usize,
                scratch_buffer: *mut std::ffi::c_void,
                algorithm: u32,
            ) -> usize;
        }

        // Build a 128 KiB synthetic Mach-O-like payload and LZFSE-compress it into a valid IM4P.
        let mut raw_payload = vec![0u8; 128 * 1024];
        raw_payload[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        for (i, b) in raw_payload[4..].iter_mut().enumerate() {
            *b = ((i / 17) & 0xff) as u8;
        }
        let mut compressed = vec![0u8; raw_payload.len() + 4096];
        let comp_len = unsafe {
            compression_encode_buffer(
                compressed.as_mut_ptr(),
                compressed.len(),
                raw_payload.as_ptr(),
                raw_payload.len(),
                std::ptr::null_mut(),
                COMPRESSION_LZFSE,
            )
        };
        assert!(comp_len > 0 && compressed.starts_with(b"bvx"));
        compressed.truncate(comp_len);

        // Wrap as DER IM4P with trailing SEQUENCE { INTEGER 1, INTEGER raw_payload.len() }
        let mut inner = Vec::new();
        inner.extend_from_slice(&[0x16, 4, b'I', b'M', b'4', b'P']);
        inner.extend_from_slice(&[0x16, 4, b'k', b'r', b'n', b'l']);
        let desc = b"KernelCacheBuilder-test";
        inner.push(0x16);
        encode_der_len(&mut inner, desc.len());
        inner.extend_from_slice(desc);
        inner.push(0x04);
        encode_der_len(&mut inner, compressed.len());
        inner.extend_from_slice(&compressed);
        // Trailing SEQUENCE { INTEGER 1, INTEGER 0x020000 }
        let sz_bytes = (raw_payload.len() as u32).to_be_bytes();
        let first_nz = sz_bytes.iter().position(|&b| b != 0).unwrap();
        let sz_enc = &sz_bytes[first_nz..];
        let mut trail = vec![0x02, 1, 1, 0x02, sz_enc.len() as u8];
        trail.extend_from_slice(sz_enc);
        inner.push(0x30);
        encode_der_len(&mut inner, trail.len());
        inner.extend_from_slice(&trail);
        let mut im4p = vec![0x30];
        encode_der_len(&mut im4p, inner.len());
        im4p.extend_from_slice(&inner);

        let parsed = parse_lzfse_im4p(&im4p).expect("parse_lzfse_im4p");
        assert_eq!(&parsed.kind, b"krnl");
        assert_eq!(parsed.description, desc);
        assert_eq!(parsed.unpacked_size, raw_payload.len());

        let ram = nai_snapshot::CanonicalMemory::allocate(RAM_BASE_GPA, 4 * 1024 * 1024).unwrap();
        let bundle_gpa = RAM_BASE_GPA + 0x10_0000;
        write_ambrosia_bundle_cpio_to_ram(
            &ram,
            bundle_gpa,
            2 * 1024 * 1024,
            b"<plist/>",
            Some(&im4p),
            None,
            None,
        )
        .unwrap();

        let mut ram_out = vec![0u8; 256 * 1024];
        ram.read_bytes(bundle_gpa, &mut ram_out).unwrap();
        let entries = parse_cpio_entries(&ram_out);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].0, "override-kernelcache.im4p");
        let raw_im4p = &entries[1].1;
        // Verify strict DER IM4P carrying raw (non-bvx) payload matching raw_payload byte-for-byte
        let (t, body, rest) = read_der_tlv(raw_im4p).unwrap();
        assert_eq!(t, 0x30);
        assert!(rest.is_empty());
        let (_, m, body) = read_der_tlv(body).unwrap();
        assert_eq!(m, b"IM4P");
        let (_, k, body) = read_der_tlv(body).unwrap();
        assert_eq!(k, b"krnl");
        let (_, d, body) = read_der_tlv(body).unwrap();
        assert_eq!(d, desc);
        let (pt, p, tail) = read_der_tlv(body).unwrap();
        assert_eq!(pt, 0x04);
        assert!(tail.is_empty());
        assert_eq!(p, raw_payload.as_slice());
    }

    #[test]
    fn encode_xnu_boot_args_matches_arm64_boot_h_offsets() {
        let ba = encode_xnu_boot_args(
            0xffff_fe00_0700_4000,
            0x1_0020_0000,
            0x1fdf_c000,
            0x1_0100_0000,
            0xffff_fe00_0780_4000,
            0x1234,
            "serial=3 -v rd=md0",
            0x2000_0000,
        );
        assert_eq!(ba.len(), 0x480);
        assert_eq!(u16::from_le_bytes(ba[0x000..0x002].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(ba[0x002..0x004].try_into().unwrap()), 2);
        assert_eq!(
            u64::from_le_bytes(ba[0x008..0x010].try_into().unwrap()),
            0xffff_fe00_0700_4000
        );
        assert_eq!(
            u64::from_le_bytes(ba[0x010..0x018].try_into().unwrap()),
            0x1_0020_0000
        );
        assert_eq!(
            u64::from_le_bytes(ba[0x060..0x068].try_into().unwrap()),
            0xffff_fe00_0780_4000
        );
        assert_eq!(
            u32::from_le_bytes(ba[0x068..0x06c].try_into().unwrap()),
            0x1234
        );
        assert_eq!(&ba[0x06c..0x06c + 18], b"serial=3 -v rd=md0");
        assert_eq!(ba[0x06c + 18], 0);
        assert_eq!(
            u64::from_le_bytes(ba[0x478..0x480].try_into().unwrap()),
            0x2000_0000
        );
    }

    #[test]
    fn direct_macho_loader_places_kc_adt_ramdisk_and_boot_args() {
        use std::sync::Mutex;
        struct TestRam {
            base: u64,
            buf: Mutex<Vec<u8>>,
        }
        impl GuestMemory for TestRam {
            fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()> {
                let off = (gpa - self.base) as usize;
                dst.copy_from_slice(&self.buf.lock().unwrap()[off..off + dst.len()]);
                Ok(())
            }
            fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()> {
                let off = (gpa - self.base) as usize;
                self.buf.lock().unwrap()[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        // Minimal valid MH_FILESET arm64 Mach-O
        let text_va = 0xffff_fe00_0700_4000u64;
        let entry_va = text_va + 0x40;
        let seg_sz = 72u32;
        let thr_sz = 8 + 8 + 68 * 4;
        let mut kc = vec![0u8; 0x4004];
        kc[0..4].copy_from_slice(&crate::macho::MH_MAGIC_64.to_le_bytes());
        kc[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        kc[12..16].copy_from_slice(&0xcu32.to_le_bytes()); // MH_FILESET
        kc[16..20].copy_from_slice(&2u32.to_le_bytes());
        kc[20..24].copy_from_slice(&(seg_sz + thr_sz).to_le_bytes());
        // LC_SEGMENT_64
        kc[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        kc[36..40].copy_from_slice(&seg_sz.to_le_bytes());
        kc[56..64].copy_from_slice(&text_va.to_le_bytes());
        kc[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
        kc[72..80].copy_from_slice(&0x4000u64.to_le_bytes());
        kc[80..88].copy_from_slice(&4u64.to_le_bytes());
        // LC_UNIXTHREAD
        let t = 32 + seg_sz as usize;
        kc[t..t + 4].copy_from_slice(&0x5u32.to_le_bytes());
        kc[t + 4..t + 8].copy_from_slice(&thr_sz.to_le_bytes());
        kc[t + 8..t + 12].copy_from_slice(&6u32.to_le_bytes());
        kc[t + 12..t + 16].copy_from_slice(&68u32.to_le_bytes());
        kc[t + 16 + 256..t + 16 + 264].copy_from_slice(&entry_va.to_le_bytes());
        kc[0x4000..0x4004].copy_from_slice(&[0x1f, 0x20, 0x03, 0xd5]);

        let ram_size = 16 * 1024 * 1024u64;
        let ram = TestRam {
            base: RAM_BASE_GPA,
            buf: Mutex::new(vec![0u8; ram_size as usize]),
        };
        let ramdisk = vec![0xab; 4096];

        let handover = load_direct_macho_kernel(
            &ram,
            RAM_BASE_GPA,
            ram_size,
            2,
            &kc,
            None,
            Some(&ramdisk),
            "serial=3 rd=md0",
            None,
            None,
        )
        .unwrap();

        assert_eq!(handover.entry_pc, RAM_BASE_GPA + 0x40);
        assert!(handover.x0 >= RAM_BASE_GPA + 0x8000);
        assert_eq!(handover.x0 % 16384, 0);

        let mut ba = [0u8; XNU_BOOT_ARGS_SIZE];
        ram.read_bytes(handover.x0, &mut ba).unwrap();
        assert_eq!(u16::from_le_bytes(ba[0..2].try_into().unwrap()), 2);
        assert_eq!(
            u64::from_le_bytes(ba[0x478..0x480].try_into().unwrap()),
            ram_size
        );
        let dt_va = u64::from_le_bytes(ba[0x060..0x068].try_into().unwrap());
        let dt_len = u32::from_le_bytes(ba[0x068..0x06c].try_into().unwrap());
        assert_eq!(dt_va, text_va + 0x4000);
        assert!(dt_len > 256);
    }
}
