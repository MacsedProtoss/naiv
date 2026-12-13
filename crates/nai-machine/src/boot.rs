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
                    if let Some(args) = boot_args.as_deref() {
                        if !args.is_empty() {
                            let cpio = build_ambrosia_boot_args_cpio(args);
                            let bundle_gpa = RAM_BASE_GPA + 0x2000_0000;
                            if bundle_gpa + cpio.len() as u64 <= RAM_BASE_GPA + self.memory.ram.size()
                            {
                                self.memory.ram.write_bytes(bundle_gpa, &cpio)?;
                            }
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

fn build_ambrosia_boot_args_cpio(boot_args: &str) -> Vec<u8> {
    let unsealed_ssv = boot_args.split_whitespace().any(|t| t == "naios.unsealed_ssv=1");
    let cleaned_args: String = boot_args
        .split_whitespace()
        .filter(|t| *t != "naios.unsealed_ssv=1")
        .collect::<Vec<_>>()
        .join(" ");
    let escaped = cleaned_args
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let kernel_patch_xml = if unsealed_ssv {
        // Opt-in Ambrosia Kernel.Patch for unsealed naios APFS rootfs on stock Darwin:
        // Coexisting rules for macOS 27.2 (26B123) and macOS 26.5 (25F71, xnu-12377.121.6).
        // Each rule's Find pattern is unique to its kernelcache (0 cross-matches):
        // 1. _csr_check -> `mov w0, #0; ret` (allows CSR_ALLOW_UNAUTHENTICATED_ROOT)
        // 2. bsd_init rootvp auth check -> NOP branch to panic("rootvp not authenticated after mounting")
        // 3. apfs _is_root_hash_authentication_required -> `mov w0, #0; ret`
        "  <key>Kernel</key>\n\
           <dict>\n\
             <key>Patch</key>\n\
             <array>\n\
               <dict>\n\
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
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) custom xnu-12377.121.6 _csr_check</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>XyQD1ci4/tAIOU+5CTEAEioBHTI=</data>\n\
                 <key>Replace</key>\n\
                 <data>XyQD1QAAgFLAA1/WCTEAEioBHTI=</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) custom xnu-12377.121.6 _csrctl(CSR_SYSCALL_CHECK)</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>ybj+0Ck5T7kqMQASSwEdMiwCgFI/AQxqSQGLGh8BKWrgB58aEgAAFA==</data>\n\
                 <key>Replace</key>\n\
                 <data>ybj+0Ck5T7kqMQASSwEdMiwCgFI/AQxqSQGLGh8BKWoAAIBSEgAAFA==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
               <dict>\n\
                 <key>Comment</key>\n\
                 <string>26.5 (25F71) custom xnu-12377.121.6 bsd_init rootvp auth check</string>\n\
                 <key>Enabled</key>\n\
                 <true/>\n\
                 <key>Identifier</key>\n\
                 <string>com.apple.kernel</string>\n\
                 <key>Find</key>\n\
                 <data>4AMUqh8gA9UoQAA1GQEANw==</data>\n\
                 <key>Replace</key>\n\
                 <data>4AMUqh8gA9UfIAPVGQEANw==</data>\n\
                 <key>Count</key>\n\
                 <integer>1</integer>\n\
               </dict>\n\
             </array>\n\
           </dict>\n"
    } else {
        ""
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
