//! Static ARM64 board contract shared by the loader, device bus and snapshot runtime.
use super::*;

#[derive(Clone, Copy, Debug)]
pub struct MemoryLayout {
    pub gic_dist: u64,
    pub gic_redist: u64,
    pub msi: u64,
    pub msi_size: u64,
    pub uart: u64,
    pub uart_size: u64,
    pub rtc: u64,
    pub rtc_size: u64,
    pub pvpanic: u64,
    pub pvpanic_size: u64,
    pub ecam: u64,
    pub ecam_size: u64,
    pub pci_mmio: u64,
    pub pci_mmio_size: u64,
    pub ram_base: u64,
    pub dax: u64,
    pub uart_intid: u32,
    pub pci_intid: u32,
    pub msi_spi_offset: u32,
    pub msi_count: u32,
}

/// Exclusive access during board construction. No host resources survive here.
pub struct MachineContext<'a> {
    pub(crate) config: &'a nai_protocol::VmConfig,
    pub(crate) bus: &'a mut MmioBus,
    pub(crate) memory: &'a Arc<MachineMemory>,
    pub(crate) irq: &'a Arc<dyn IrqSink>,
    pub(crate) root_disk: &'a Arc<dyn BlockBackend>,
    pub(crate) aux_disk: Option<Arc<dyn BlockBackend>>,
}

pub type AddVirtio<'a> =
    dyn FnMut(&str, Arc<dyn nai_devices::VirtioBackend>) -> Arc<VirtioPciDevice> + 'a;
#[derive(Default)]
pub struct Console {
    pub(crate) input_kbd: Option<VirtioInputHandle>,
    pub(crate) input_ptr: Option<VirtioInputHandle>,
    pub(crate) display: Option<DisplayBackend>,
}

pub trait Machine: Sized + Send + Sync + 'static {
    const KIND: nai_protocol::MachineType;
    const LAYOUT: MemoryLayout;
    const RESET_PC: u64;
    /// Extra guest memory regions outside DRAM (base, size, executable).
    const REGIONS: &'static [(u64, u64, bool)];
    fn build(ctx: &mut MachineContext<'_>, saved: Option<&MachineState>) -> Result<Self>;
    fn pause(&self) {}
    fn resume(&self) {}
    fn save_paused(&self) -> Result<MachineState>;
    fn attach_disks(
        ctx: &MachineContext<'_>,
        add_virtio: &mut machine::AddVirtio<'_>,
    ) -> Arc<VirtioBlkBackend>;
    fn attach_console(
        &self,
        ctx: &MachineContext<'_>,
        add_virtio: &mut machine::AddVirtio<'_>,
    ) -> Result<machine::Console>;
    fn boot(vm: &VmMachine<Self>) -> Result<BootHandover>;
}
