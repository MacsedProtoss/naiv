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
                    if !args_str.is_empty() || inject_balloon_patch {
                        let cpio = build_ambrosia_bundle_cpio(args_str, inject_balloon_patch);
                        let bundle_gpa = RAM_BASE_GPA + 0x2000_0000;
                        if bundle_gpa + cpio.len() as u64 <= RAM_BASE_GPA + self.memory.ram.size() {
                            self.memory.ram.write_bytes(bundle_gpa, &cpio)?;
                        }
                    }
                }
                Ok(())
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

fn build_ambrosia_bundle_cpio(boot_args: &str, inject_balloon_patch: bool) -> Vec<u8> {
    let unsealed_ssv = boot_args.split_whitespace().any(|t| t == "naios.unsealed_ssv=1");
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
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>BootArgs</key>\n\
           <string>{escaped}</string>\n\
         {kernel_patch_xml}\
         </dict>\n\
         </plist>\n"
    );
    let mut out = Vec::new();
    append_cpio_newc_entry(&mut out, "config.plist", 0o100644, plist.as_bytes());
    append_cpio_newc_entry(&mut out, "TRAILER!!!", 0, &[]);
    out
}

fn append_cpio_newc_entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
    let namesize = name.len() + 1;
    let header = format!(
        "070701\
         {:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}\
         {:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        1u32,
        mode,
        0u32,
        0u32,
        1u32,
        0u32,
        data.len(),
        0u32,
        0u32,
        0u32,
        0u32,
        namesize,
        0u32,
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}
