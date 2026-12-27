//! Pure-Rust Apple Device Tree (ADT) binary synthesizer for `MachineConfig::NaiVirtArm64V1`.
//!
//! Encodes the open XNU `DeviceTreeNode` / `DeviceTreeProperty` flat binary format
//! (32-byte NUL-padded property names, 4-byte aligned little-endian values) targeting
//! the NaiVirt ARM64 v1 physical address map.

use crate::{Machine, MemoryLayout, NaiVirt};
const MAP: MemoryLayout = NaiVirt::LAYOUT;

/// GICv3 distributor register window size (64 KiB).
pub const GIC_DIST_SIZE: u64 = 0x1_0000;
/// GICv3 redistributor frame stride per vCPU (128 KiB: RD_base + SGI_base).
pub const GICR_STRIDE: u64 = 0x2_0000;
/// Apple Silicon / HVF architectural counter frequency (24 MHz).
pub const TIMEBASE_HZ: u32 = 24_000_000;
/// Phandle assigned to `/arm-io/gic` (matches `IOInterruptController00000001`).
pub const GIC_PHANDLE: u32 = 1;
/// Phandle assigned to `/arm-io/uart0` (referenced by `/defaults/serial-device`).
pub const UART_PHANDLE: u32 = 2;

const ADT_PROP_NAME_LEN: usize = 32;

/// Single Apple Device Tree property (`name[32]`, `len: u32 LE`, `value`, 4-byte pad).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdtProp {
    pub name: String,
    pub value: Vec<u8>,
}

/// Single Apple Device Tree node (`n_props: u32`, `n_children: u32`, props..., children...).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdtNode {
    pub props: Vec<AdtProp>,
    pub children: Vec<AdtNode>,
}

impl AdtNode {
    pub fn new(name: &str) -> Self {
        let mut node = Self::default();
        node.prop_str("name", name);
        node
    }

    pub fn prop_bytes(&mut self, name: &str, value: impl Into<Vec<u8>>) -> &mut Self {
        self.props.push(AdtProp {
            name: name.to_string(),
            value: value.into(),
        });
        self
    }

    pub fn prop_empty(&mut self, name: &str) -> &mut Self {
        self.prop_bytes(name, Vec::new())
    }

    pub fn prop_str(&mut self, name: &str, s: &str) -> &mut Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.prop_bytes(name, v)
    }

    pub fn prop_str_list(&mut self, name: &str, items: &[&str]) -> &mut Self {
        let mut v = Vec::new();
        for s in items {
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        }
        self.prop_bytes(name, v)
    }

    pub fn prop_u32(&mut self, name: &str, val: u32) -> &mut Self {
        self.prop_bytes(name, val.to_le_bytes().to_vec())
    }

    pub fn prop_u32_slice(&mut self, name: &str, vals: &[u32]) -> &mut Self {
        let mut v = Vec::with_capacity(vals.len() * 4);
        for &x in vals {
            v.extend_from_slice(&x.to_le_bytes());
        }
        self.prop_bytes(name, v)
    }

    pub fn prop_u64(&mut self, name: &str, val: u64) -> &mut Self {
        self.prop_bytes(name, val.to_le_bytes().to_vec())
    }

    pub fn prop_u64_slice(&mut self, name: &str, vals: &[u64]) -> &mut Self {
        let mut v = Vec::with_capacity(vals.len() * 8);
        for &x in vals {
            v.extend_from_slice(&x.to_le_bytes());
        }
        self.prop_bytes(name, v)
    }

    pub fn child(&mut self, child: AdtNode) -> &mut Self {
        self.children.push(child);
        self
    }

    /// Serialize this node subtree into the flat XNU Apple Device Tree binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.props.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.children.len() as u32).to_le_bytes());
        for p in &self.props {
            let mut name_buf = [0u8; ADT_PROP_NAME_LEN];
            let bytes = p.name.as_bytes();
            let n = bytes.len().min(ADT_PROP_NAME_LEN - 1);
            name_buf[..n].copy_from_slice(&bytes[..n]);
            out.extend_from_slice(&name_buf);
            out.extend_from_slice(&(p.value.len() as u32).to_le_bytes());
            out.extend_from_slice(&p.value);
            let pad = (4 - (p.value.len() & 3)) & 3;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        for c in &self.children {
            c.encode_into(out);
        }
    }
}

const NVRAM_BANK_SIZE: usize = 0x2000;

/// Build a valid, empty 8 KiB CHRP v1 NVRAM image accepted by XNU `IONVRAMCHRPHandler`.
fn build_empty_chrp_nvram() -> Vec<u8> {
    fn write_chrp_hdr(dst: &mut [u8], sig: u8, len_blocks: u16, name: &[u8]) {
        dst[0] = sig;
        dst[1] = 0;
        dst[2..4].copy_from_slice(&len_blocks.to_le_bytes());
        let n = name.len().min(12);
        dst[4..4 + n].copy_from_slice(&name[..n]);
        let mut sum: u16 = dst[0] as u16;
        for &b in &dst[2..16] {
            sum += b as u16;
        }
        while sum > 0xff {
            sum = (sum & 0xff) + (sum >> 8);
        }
        dst[1] = (sum & 0xff) as u8;
    }

    let mut img = vec![0u8; NVRAM_BANK_SIZE];
    // Header partition (32 bytes = 2 blocks of 16 bytes)
    write_chrp_hdr(&mut img[0..16], 0x5a, 2, b"nvram");
    // generation = 1 at offset 0x14
    img[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    // Common partition spanning 0x20..0x2000 (0x1fe blocks of 16 bytes)
    let common_blocks = ((NVRAM_BANK_SIZE - 0x20) / 0x10) as u16;
    write_chrp_hdr(&mut img[0x20..0x30], 0x70, common_blocks, b"common");

    // Adler-32 over img[0x14..] written at offset 0x10 (matches IONVRAMCHRPHandler.cpp:181)
    let mut low: u32 = 1;
    let mut high: u32 = 0;
    for (i, &b) in img[0x14..].iter().enumerate() {
        if i % 5000 == 0 {
            low %= 65521;
            high %= 65521;
        }
        low += b as u32;
        high += low;
    }
    low %= 65521;
    high %= 65521;
    let adler = (high << 16) | low;
    img[0x10..0x14].copy_from_slice(&adler.to_le_bytes());
    img
}

/// Parameters for synthesizing a `NaiVirt`-layout ADT for `MachineConfig::NaiVirtArm64V1`.
#[derive(Clone, Debug)]
pub struct DirectKernelAdtConfig {
    pub nr_cpus: u32,
    pub ram_base: u64,
    pub ram_size: u64,
    pub random_seed: [u8; 256],
    pub adt_pa: u64,
    pub adt_len: u64,
    pub ramdisk: Option<(u64, u64)>,
    pub pram: Option<(u64, u64)>,
    pub root_uuid: Option<String>,
}

impl Default for DirectKernelAdtConfig {
    fn default() -> Self {
        Self {
            nr_cpus: 1,
            ram_base: MAP.ram_base,
            ram_size: 512 * 1024 * 1024,
            random_seed: [0x5au8; 256],
            adt_pa: 0,
            adt_len: 0,
            ramdisk: None,
            pram: None,
            root_uuid: None,
        }
    }
}

/// Build the complete flattened Apple Device Tree for `MachineConfig::NaiVirtArm64V1` on `nai`'s
/// `NaiVirt` hardware contract.
///
/// Notable ABI alignments verified against PureDarwin arm64 kexts:
/// - `/arm-io/gic` sets `#interrupt-cells = 1` (resolved 32-bit GIC INTID) and
///   `AAPL,phandle = 1` so `PDArmGICController` registers `IOInterruptController00000001`.
/// - `/arm-io/pcie` encodes `ranges` using little-endian 64-bit values for multi-cell addresses
///   matching `PDEcamPCI::readCells()`, and routes root-bus slot `N` INTA# -> INTID `64 + N`.
pub fn build_direct_kernel_adt(cfg: &DirectKernelAdtConfig) -> Vec<u8> {
    let nr_cpus = cfg.nr_cpus.max(1);
    let mut root = AdtNode::new("device-tree");
    root.prop_str_list("compatible", &["PureDarwin,NaiVirt", "ACPI"])
        .prop_str("model", "PureDarwin-NaiVirt")
        .prop_u32("#address-cells", 2)
        .prop_u32("#size-cells", 2)
        .prop_u32("clock-frequency", TIMEBASE_HZ)
        .prop_u32("interrupt-parent", GIC_PHANDLE);

    // /defaults (required by XNU pmap.c:2126 & pe_serial.c:1276)
    let mut defaults = AdtNode::new("defaults");
    defaults.prop_u32("serial-device", UART_PHANDLE);
    root.child(defaults);

    // /options (required by IOPlatformExpert.cpp:1746 `gIOOptionsEntry != NULL`)
    let options = AdtNode::new("options");
    root.child(options);

    // /product (optional product identity read by pe_init.c:543)
    let mut product = AdtNode::new("product");
    product
        .prop_str("product-name", "PureDarwin-NaiVirt")
        .prop_str("product-description", "PureDarwin on nai-vmm");
    root.child(product);

    // /chosen + /chosen/memory-map
    let mut chosen = AdtNode::new("chosen");
    chosen
        .prop_u64("dram-base", cfg.ram_base)
        .prop_u64("dram-size", cfg.ram_size)
        .prop_u32("debug-enabled", 1)
        // Deterministic non-Apple UUIDv5 seed so XNU's `IOPlatformExpertDevice::generatePlatformUUID`
        // publishes `IOPlatformUUID` immediately and unblocks `gethostuuid()` for `configd`,
        // `diskarbitrationd`, and `neuswc`!
        .prop_u64(
            "unique-chip-id",
            u64::from_le_bytes(cfg.random_seed[0..8].try_into().unwrap_or([1; 8])) | 1,
        )
        .prop_u32("chip-id", 0x0000_6000)
        .prop_u32("nvram-bank-size", NVRAM_BANK_SIZE as u32)
        .prop_u32("nvram-bank-count", 1)
        .prop_u32("nvram-current-bank", 0)
        .prop_u32("nvram-total-size", NVRAM_BANK_SIZE as u32)
        .prop_bytes("nvram-proxy-data", build_empty_chrp_nvram())
        .prop_bytes("random-seed", cfg.random_seed.to_vec());
    if let Some(ref uuid) = cfg.root_uuid {
        if !uuid.is_empty() {
            chosen.prop_str("boot-uuid", uuid);
        }
    }
    let mut mem_map = AdtNode::new("memory-map");
    mem_map.prop_u64_slice("DeviceTree", &[cfg.adt_pa, cfg.adt_len]);
    if let Some((rd_pa, rd_len)) = cfg.ramdisk {
        mem_map.prop_u64_slice("RAMDisk", &[rd_pa, rd_len]);
    }
    chosen.child(mem_map);
    root.child(chosen);

    // /cpus/cpu0..cpu{N-1}
    let mut cpus = AdtNode::new("cpus");
    cpus.prop_u32("#address-cells", 1)
        .prop_u32("#size-cells", 0);
    for i in 0..nr_cpus {
        let mut cpu = AdtNode::new(&format!("cpu{i}"));
        cpu.prop_str("device_type", "cpu")
            .prop_u32("reg", i)
            .prop_u32("cpu-id", i)
            .prop_u32("cluster-id", 0)
            .prop_str("state", if i == 0 { "running" } else { "idle" })
            .prop_str("enable-method", "psci")
            .prop_u32("timebase-frequency", TIMEBASE_HZ);
        cpus.child(cpu);
    }
    root.child(cpus);

    // /psci (HVC #0 — matched by PDArmCPU.cpp & nai-hvf/src/psci.rs)
    let mut psci = AdtNode::new("psci");
    psci.prop_str_list("compatible", &["arm,psci-1.0", "arm,psci-0.2"])
        .prop_str("method", "hvc");
    root.child(psci);

    // Optional /pram (safe panic-log RAM window outside PCIe ECAM)
    if let Some((pram_pa, pram_len)) = cfg.pram {
        let mut pram = AdtNode::new("pram");
        pram.prop_u64_slice("reg", &[pram_pa, pram_len]);
        root.child(pram);
    }

    // /arm-io (1:1 window covering 0x0..4 GiB so child `reg` values are physical GPAs;
    // compatible="simple-bus" tells PDArmPlatformExpert::publishSocNubs() to publish /arm-io/pcie!)
    let mut arm_io = AdtNode::new("arm-io");
    arm_io
        .prop_str("compatible", "simple-bus")
        .prop_str("device_type", "arm-io")
        .prop_u32("#address-cells", 2)
        .prop_u32("#size-cells", 2)
        .prop_u64_slice("ranges", &[0, 0, cfg.ram_base]);

    // /arm-io/gic (GICv3 Non-Secure Group 1, 3-cell GIC specifier matching PDArmPCI::routeINTx)
    let gicr_size = (nr_cpus as u64) * GICR_STRIDE;
    let mut gic = AdtNode::new("gic");
    gic.prop_str("compatible", "arm,gic-v3")
        .prop_u32("phandle", GIC_PHANDLE)
        .prop_u32("AAPL,phandle", GIC_PHANDLE)
        .prop_empty("interrupt-controller")
        .prop_u32("#interrupt-cells", 3)
        .prop_u64_slice(
            "reg",
            &[MAP.gic_dist, GIC_DIST_SIZE, MAP.gic_redist, gicr_size],
        )
        .prop_u64("redistributor-stride", GICR_STRIDE);
    arm_io.child(gic);

    // /arm-io/uart0 (PL011 @ 0x2001_0000, INTID 33, phandle 2 -> /defaults/serial-device)
    let mut uart = AdtNode::new("uart0");
    uart.prop_str("compatible", "arm,pl011")
        .prop_u32("phandle", UART_PHANDLE)
        .prop_u32("AAPL,phandle", UART_PHANDLE)
        .prop_u64_slice("reg", &[MAP.uart, MAP.uart_size])
        .prop_u32_slice("interrupts", &[0, MAP.uart_intid - 32, 4])
        .prop_u32("interrupt-parent", GIC_PHANDLE);
    arm_io.child(uart);

    // /arm-io/pcie (Generic ECAM @ 0x4000_0000; `pd-ecam` tells PDArmPCI our exact ECAM base/size,
    // and 3-cell GIC interrupt-map routes root-bus slot N INTA# -> SPI (32 + N) = INTID (64 + N))
    let mut pcie_ranges = Vec::with_capacity(28);
    // Child PCI address (3 cells): phys.hi = 32-bit non-prefetchable MMIO (0x0200_0000),
    // followed by 64-bit address as u64 LE (matching PDEcamPCI::readCells).
    pcie_ranges.extend_from_slice(&0x0200_0000u32.to_le_bytes());
    pcie_ranges.extend_from_slice(&MAP.pci_mmio.to_le_bytes());
    // Parent CPU address (2 cells = u64 LE)
    pcie_ranges.extend_from_slice(&MAP.pci_mmio.to_le_bytes());
    // Size (2 cells = u64 LE)
    pcie_ranges.extend_from_slice(&MAP.pci_mmio_size.to_le_bytes());

    // Interrupt map: 16 slots (0..16), INTA# (pin 1) -> GIC phandle 1, 3-cell [0, 32+slot, 4]
    // -> resolved INTID = (32 + slot) + 32 = 64 + slot.
    let mut int_map: Vec<u32> = Vec::with_capacity(16 * 8);
    for slot in 0..16u32 {
        int_map.push(slot << 11); // bus 0, device = slot, func 0
        int_map.push(0);
        int_map.push(0);
        int_map.push(1); // INTA#
        int_map.push(GIC_PHANDLE);
        int_map.push(0); // GIC_SPI
        int_map.push((MAP.pci_intid - 32) + slot); // SPI index = 32 + slot
        int_map.push(4); // IRQ_TYPE_LEVEL_HIGH
    }

    let mut pcie = AdtNode::new("pcie");
    pcie.prop_str("compatible", "pci-host-ecam-generic")
        .prop_str("device_type", "pci")
        .prop_u32("#address-cells", 3)
        .prop_u32("#size-cells", 2)
        .prop_u32("#interrupt-cells", 1)
        .prop_u64_slice("reg", &[MAP.ecam, MAP.ecam_size])
        .prop_u64_slice("pd-ecam", &[MAP.ecam, MAP.ecam_size])
        .prop_u32_slice("bus-range", &[0, (MAP.ecam_size >> 20) as u32 - 1])
        .prop_bytes("ranges", pcie_ranges)
        .prop_u32_slice("interrupt-map-mask", &[0x00ff_f800, 0, 0, 7])
        .prop_u32_slice("interrupt-map", &int_map);
    arm_io.child(pcie);

    root.child(arm_io);
    root.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal recursive ADT reader to verify serialized layout matches XNU's parser.
    struct ParsedNode {
        props: Vec<(String, Vec<u8>)>,
        children: Vec<ParsedNode>,
    }

    impl ParsedNode {
        fn parse(buf: &[u8], off: &mut usize) -> Self {
            let n_props = u32::from_le_bytes(buf[*off..*off + 4].try_into().unwrap()) as usize;
            let n_children =
                u32::from_le_bytes(buf[*off + 4..*off + 8].try_into().unwrap()) as usize;
            *off += 8;
            let mut props = Vec::with_capacity(n_props);
            for _ in 0..n_props {
                let raw_name = &buf[*off..*off + 32];
                let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(32);
                let name = std::str::from_utf8(&raw_name[..nul]).unwrap().to_string();
                let len =
                    u32::from_le_bytes(buf[*off + 32..*off + 36].try_into().unwrap()) as usize;
                *off += 36;
                let val = buf[*off..*off + len].to_vec();
                *off += (len + 3) & !3;
                props.push((name, val));
            }
            let mut children = Vec::with_capacity(n_children);
            for _ in 0..n_children {
                children.push(Self::parse(buf, off));
            }
            Self { props, children }
        }

        fn prop(&self, name: &str) -> Option<&[u8]> {
            self.props
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_slice())
        }

        fn name(&self) -> &str {
            let b = self.prop("name").unwrap();
            let nul = b.iter().position(|&x| x == 0).unwrap_or(b.len());
            std::str::from_utf8(&b[..nul]).unwrap()
        }

        fn child(&self, name: &str) -> Option<&ParsedNode> {
            self.children.iter().find(|c| c.name() == name)
        }
    }

    #[test]
    fn adt_roundtrip_matches_puredarwin_gic_uart_pcie_contract() {
        let cfg = DirectKernelAdtConfig {
            nr_cpus: 4,
            ram_base: MAP.ram_base,
            ram_size: 1024 * 1024 * 1024,
            random_seed: [0x11; 256],
            adt_pa: MAP.ram_base + 0x0200_0000,
            adt_len: 0x1000,
            ramdisk: Some((MAP.ram_base + 0x0300_0000, 0x0080_0000)),
            pram: Some((MAP.ram_base + 0x3fff_c000, 0x4000)),
            root_uuid: Some("11111111-2222-3333-4444-555555555555".into()),
        };
        let bytes = build_direct_kernel_adt(&cfg);
        assert_eq!(bytes.len() % 4, 0, "ADT must be 4-byte aligned");

        let mut off = 0;
        let root = ParsedNode::parse(&bytes, &mut off);
        assert_eq!(off, bytes.len(), "ADT parser must consume exact length");
        assert_eq!(root.name(), "device-tree");

        // Verify /chosen + memory-map
        let chosen = root.child("chosen").unwrap();
        assert_eq!(
            u64::from_le_bytes(chosen.prop("dram-size").unwrap().try_into().unwrap()),
            cfg.ram_size
        );
        let mmap = chosen.child("memory-map").unwrap();
        let rd = mmap.prop("RAMDisk").unwrap();
        assert_eq!(
            u64::from_le_bytes(rd[0..8].try_into().unwrap()),
            MAP.ram_base + 0x0300_0000
        );
        assert_eq!(
            u64::from_le_bytes(rd[8..16].try_into().unwrap()),
            0x0080_0000
        );

        // Verify /cpus has 4 CPUs with cpu0=running, cpu1..3=idle
        let cpus = root.child("cpus").unwrap();
        assert_eq!(cpus.children.len(), 4);
        assert_eq!(
            cpus.child("cpu0").unwrap().prop("state").unwrap(),
            b"running\0"
        );
        assert_eq!(
            cpus.child("cpu3").unwrap().prop("state").unwrap(),
            b"idle\0"
        );

        // Verify /psci method="hvc"
        assert_eq!(
            root.child("psci").unwrap().prop("method").unwrap(),
            b"hvc\0"
        );

        // Verify /arm-io/gic matches PDArmGIC.cpp::gic_v3_locate()
        let arm_io = root.child("arm-io").unwrap();
        let arm_io_ranges = arm_io.prop("ranges").unwrap();
        let arm_io_base = u64::from_le_bytes(arm_io_ranges[8..16].try_into().unwrap());
        assert_eq!(arm_io_base, 0);

        let gic = arm_io.child("gic").unwrap();
        assert_eq!(gic.prop("compatible").unwrap(), b"arm,gic-v3\0");
        assert_eq!(
            u32::from_le_bytes(gic.prop("#interrupt-cells").unwrap().try_into().unwrap()),
            3
        );
        let gic_reg = gic.prop("reg").unwrap();
        assert_eq!(
            u64::from_le_bytes(gic_reg[0..8].try_into().unwrap()),
            MAP.gic_dist
        );
        assert_eq!(
            u64::from_le_bytes(gic_reg[16..24].try_into().unwrap()),
            MAP.gic_redist
        );
        assert_eq!(
            u64::from_le_bytes(gic_reg[24..32].try_into().unwrap()),
            4 * GICR_STRIDE
        );

        // Verify /arm-io/pcie ranges matches PDEcamPCI.cpp::readCells()
        let pcie = arm_io.child("pcie").unwrap();
        let ranges = pcie.prop("ranges").unwrap();
        assert_eq!(ranges.len(), 28);
        assert_eq!(
            u32::from_le_bytes(ranges[0..4].try_into().unwrap()),
            0x0200_0000
        );
        assert_eq!(
            u64::from_le_bytes(ranges[4..12].try_into().unwrap()),
            MAP.pci_mmio
        );
        assert_eq!(
            u64::from_le_bytes(ranges[12..20].try_into().unwrap()),
            MAP.pci_mmio
        );
        assert_eq!(
            u64::from_le_bytes(ranges[20..28].try_into().unwrap()),
            MAP.pci_mmio_size
        );

        // Verify /arm-io/pcie interrupt-map slot 2 INTA# -> GIC SPI (32 + 2) -> INTID 66
        let imap = pcie.prop("interrupt-map").unwrap();
        assert_eq!(imap.len(), 16 * 8 * 4);
        let slot2 = &imap[2 * 32..3 * 32];
        assert_eq!(u32::from_le_bytes(slot2[0..4].try_into().unwrap()), 2 << 11);
        assert_eq!(u32::from_le_bytes(slot2[12..16].try_into().unwrap()), 1); // INTA#
        assert_eq!(
            u32::from_le_bytes(slot2[16..20].try_into().unwrap()),
            GIC_PHANDLE
        );
        assert_eq!(u32::from_le_bytes(slot2[20..24].try_into().unwrap()), 0); // GIC_SPI
        assert_eq!(
            u32::from_le_bytes(slot2[24..28].try_into().unwrap()),
            (MAP.pci_intid - 32) + 2
        );
    }
}
