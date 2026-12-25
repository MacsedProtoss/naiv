//! Boot payload, Ambrosia config block, and boot-args CPIO loading helpers.

use crate::VmMachine;
use anyhow::{ensure, Context, Result};
use nai_devices::GuestMemory;
use nai_protocol::{
    BootMode, MachineProfile, CONFIG_BLOCK_BASE, FIRMWARE_BASE, FIRMWARE_SIZE, GUEST_FIXED_MAC,
    NAI_CFG_GPU_MAGIC, NAI_CFG_GPU_MAGIC_OFFSET, RAM_BASE_GPA,
};

impl VmMachine {
    /// Load boot payload according to `BootMode` (`Ambrosia` firmware or `DirectKernel`).
    pub fn load_boot_payload(&self) -> Result<()> {
        match &self.config.boot_mode {
            BootMode::Ambrosia {
                firmware_path,
                boot_args,
                ecid,
            } => {
                let fw_bytes = std::fs::read(firmware_path).with_context(|| {
                    format!("read Ambrosia firmware {}", firmware_path.display())
                })?;
                ensure!(
                    fw_bytes.len() as u64 <= FIRMWARE_SIZE,
                    "firmware size {} exceeds 1 MiB",
                    fw_bytes.len()
                );
                self.memory.firmware.write_bytes(FIRMWARE_BASE, &fw_bytes)?;
                let effective_ecid = ecid.unwrap_or(0xc601_757a_09b9_f451);
                self.write_ambrosia_config_block(effective_ecid)?;
                if !self.has_parent_snapshot {
                    let args_str = boot_args.as_deref().unwrap_or("");
                    let inject_balloon_patch = self.balloon_backend.is_some();
                    let override_kernel = if let Some(ref kpath) = self.config.kernel_override {
                        let kbytes = std::fs::read(kpath).with_context(|| {
                            format!("read override kernelcache {}", kpath.display())
                        })?;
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
                    let override_local_policy = if let Some(ref lp_path) =
                        self.config.local_policy_override
                    {
                        let bytes = std::fs::read(lp_path).with_context(|| {
                            format!("read override local-policy {}", lp_path.display())
                        })?;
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
                    let override_sfr_apticket = if let Some(ref sfr_path) =
                        self.config.sfr_apticket_override
                    {
                        let bytes = std::fs::read(sfr_path).with_context(|| {
                            format!("read override sfr-apticket {}", sfr_path.display())
                        })?;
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
                        let bundle_gpa = RAM_BASE_GPA + 0x2000_0000;
                        let max_bundle_len: u64 = 512 << 20; // Ambrosia `bundle::MAX_LEN`
                        let avail_ram = self
                            .memory
                            .ram
                            .size()
                            .saturating_sub(bundle_gpa - RAM_BASE_GPA);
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
                }
                Ok(())
            }
            BootMode::Vphone { .. } => {
                anyhow::bail!("BootMode::Vphone must be launched with nai-vmm-vphone, not nai-vmm")
            }
            BootMode::DirectKernel {
                kernel_path,
                initrd_path,
                ..
            } => {
                if !self.has_parent_snapshot {
                    let kbytes = std::fs::read(kernel_path)
                        .with_context(|| format!("read direct kernel {}", kernel_path.display()))?;
                    self.memory.ram.write_bytes(RAM_BASE_GPA, &kbytes)?;
                    if let Some(initrd) = initrd_path {
                        let ibytes = std::fs::read(initrd)?;
                        self.memory
                            .ram
                            .write_bytes(RAM_BASE_GPA + 0x0400_0000, &ibytes)?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Populate the exact QEMU `VMAppleCfg` struct at `0x0040_0000` (expected by Ambrosia 0.1.3).
    fn write_ambrosia_config_block(&self, ecid: u64) -> Result<()> {
        let mut blk = vec![0u8; 4096];
        let ram_bytes = self.config.memory_mib * 1024 * 1024;
        let nr_cpus = self.config.cpus.max(1);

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
        if self.config.profile == MachineProfile::MacosGui {
            blk[NAI_CFG_GPU_MAGIC_OFFSET..NAI_CFG_GPU_MAGIC_OFFSET + 4]
                .copy_from_slice(&NAI_CFG_GPU_MAGIC.to_le_bytes());
        }

        self.memory
            .config_block
            .write_bytes(CONFIG_BLOCK_BASE, &blk)?;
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
}
