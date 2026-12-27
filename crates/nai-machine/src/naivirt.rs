//! Native ARM64 machine layout. The guest PCI bridge maps a low BAR window.
use super::*;
use nai_devices::GuestMemory;
// PureDarwin QEMUVIRT reserves 16 KiB at this fixed address outside ECAM.
const PANIC_LOG: u64 = 0x4700_0000;

pub struct NaiVirt;
impl Machine for NaiVirt {
    const KIND: nai_protocol::MachineType = nai_protocol::MachineType::NaiVirtArm64V1;
    const LAYOUT: MemoryLayout = MemoryLayout {
        gic_dist: 0x1000_0000,
        gic_redist: 0x1001_0000,
        msi: 0x1fff_0000,
        msi_size: 0x0001_0000,
        uart: 0x2001_0000,
        uart_size: 0x0001_0000,
        rtc: 0x2005_0000,
        rtc_size: 0x0000_1000,
        pvpanic: 0x2007_0000,
        pvpanic_size: 0x0000_0002,
        ecam: 0x4000_0000,
        ecam_size: 0x0100_0000,
        pci_mmio: 0x2800_0000,
        ram_base: 0x8000_0000,
        pci_mmio_size: 0x1700_0000,
        dax: 0x0c_0000_0000,
        uart_intid: 33,
        pci_intid: 64,
        msi_spi_offset: 48,
        msi_count: 128,
    };
    const RESET_PC: u64 = Self::LAYOUT.ram_base;
    const REGIONS: &'static [(u64, u64, bool)] = &[(PANIC_LOG, 0x4000, false)];

    fn build(ctx: &mut MachineContext<'_>, saved: Option<&MachineState>) -> Result<Self> {
        ensure!(
            ctx.aux_disk.is_none(),
            "nai-virt-arm64-v1 does not accept Apple auxiliary storage"
        );
        if let Some(state) = saved {
            ensure!(
                matches!(state, MachineState::NaiVirtArm64V1),
                "wrong NaiVirt snapshot"
            );
            return Ok(Self);
        }
        // Mark an existing QEMUVIRT panic record so XNU avoids dc zva on Device-GRE.
        ctx.memory
            .write_bytes(PANIC_LOG, &0x4254_5243u32.to_le_bytes())?;
        Ok(Self)
    }
    fn save_paused(&self) -> Result<MachineState> {
        Ok(MachineState::NaiVirtArm64V1)
    }
    fn attach_disks(
        ctx: &MachineContext<'_>,
        _add_virtio: &mut machine::AddVirtio<'_>,
    ) -> Arc<VirtioBlkBackend> {
        Arc::new(VirtioBlkBackend::new_standard(
            ctx.root_disk.clone(),
            "nai-root",
            false,
        ))
    }
    fn attach_console(
        &self,
        _: &MachineContext<'_>,
        _: &mut machine::AddVirtio<'_>,
    ) -> Result<machine::Console> {
        anyhow::bail!("NaiVirt requires a headless configuration")
    }
    fn boot(vm: &VmMachine<Self>) -> Result<BootHandover> {
        vm.boot_direct_kernel()
    }
}
