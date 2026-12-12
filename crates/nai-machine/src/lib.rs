//! `nai-machine`: `vmapple` / Ambrosia 0.1.3 machine builder, multi-vCPU HVF execution engine
//! (with `ISV=0` MMIO decoding, PSCI PAC inheritance, and live pause/snapshot/resume barrier).

use anyhow::{bail, ensure, Context, Result};
use nai_devices::{
    Aes2Device, AesDevice, AppleBlkVariant, AvpHidKeyboardBackend, AvpRtc, AvpSealedRegs,
    BdifDevice, DeviceStates, DmaConfigDoorbell, GicV2m, GpioDevice, GpuSnapshotState,
    GuestMemory, IrqSink, MmioBus, NetFrameChannel, PciEcam, PciMmioWindow, Pl011Uart, Pl031Rtc,
    PvPanic, VirtioBlkBackend, VirtioFsBackend, VirtioInputBackend, VirtioInputHandle,
    VirtioInputKind, VirtioNetBackend, VirtioPciDevice, VirtioVsockBackend,
};
use nai_gpu::{GpuDisplayStats, ParavirtGpuSubsystem};
use nai_hvf::ffi::{
    hv_exit_reason_t, hv_vcpu_t, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE, HV_REG_CPSR,
    HV_SYS_REG_SCTLR_EL1, HV_SYS_REG_TCR_EL1, HV_SYS_REG_TTBR0_EL1, HV_SYS_REG_TTBR1_EL1,
};
use nai_hvf::{
    decode_arm64_mmio, handle_psci, El1TranslationRegs, GicConfig, GuestPhysReader, HvfVcpu, HvfVm,
    MmioRegKind, PacKeys, PsciAction, SyndromeDataAbort, VcpuState,
};
use nai_protocol::{
    BootMode, DataDiskSnapshotArtifact, DiskBackendKind, DiskMountSpec, DiskSnapshotArtifact,
    FsCacheMode, FsXattrMode, MachineProfile, MountSlotKind, SnapshotCommitMode, SnapshotManifest,
    SnapshotMountSlot, VmConfig, APV_GFX_BASE, APV_GFX_SIZE, APV_IOSFC_BASE, APV_IOSFC_SIZE,
    AVP_RTC_BASE, AVP_RTC_SIZE, AVP_SEALED_REGS_BASE, AVP_SEALED_REGS_SIZE, BDIF_BASE, BDIF_SIZE,
    CONFIG_BLOCK_BASE, CONFIG_BLOCK_SIZE, DMA_DOORBELL_BASE, DMA_DOORBELL_SIZE, FIRMWARE_BASE,
    FIRMWARE_SIZE, GIC_DIST_BASE, GIC_MSI_BASE, GIC_MSI_SIZE, GIC_REDIST_BASE, GPIO_BASE,
    GPIO_SIZE, GUEST_FIXED_MAC, NAI_CFG_GPU_MAGIC, NAI_CFG_GPU_MAGIC_OFFSET, PCIE_ECAM_BASE,
    PCIE_ECAM_SIZE, PCIE_MMIO_BASE, PL011_BASE, PL011_SIZE, PL031_BASE, PL031_SIZE, PVPANIC_BASE,
    PVPANIC_SIZE, RAM_BASE_GPA, SNAPSHOT_SCHEMA_VERSION, VMAPPLE_AES0_BASE, VMAPPLE_AES1_BASE,
    VMAPPLE_AES_SIZE,
};
use nai_snapshot::{CanonicalMemory, SnapshotStore, VmStateBlob, PAGE_SIZE};
use nai_storage::BlockBackend;
use parking_lot::{Condvar, Mutex};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

// Exact vmapple SPI INTIDs (32 + QEMU irqmap[])
const SPI_UART: u32 = 32 + 1;
const SPI_GPIO: u32 = 32 + 5;
const SPI_IOSFC: u32 = 32 + 0x10;
const SPI_GFX: u32 = 32 + 0x11;
const SPI_AES1: u32 = 32 + 0x12;
const SPI_PCIE_BASE: u32 = 32 + 0x20;
const MSI_SPI_OFFSET: u32 = 0x30; // INTID 80..143
const MSI_SPI_COUNT: u32 = 64;

const PCIE_MMIO_WINDOW_SIZE: u64 = RAM_BASE_GPA - PCIE_MMIO_BASE; // 0xB000_0000

/// HVF GICv3 IRQ sink wired directly into `HvfVm`.
struct HvfIrqSink {
    vm: Arc<HvfVm>,
}

impl IrqSink for HvfIrqSink {
    fn set_spi(&self, intid: u32, level: bool) {
        let _ = self.vm.set_spi(intid, level);
    }

    fn send_msi(&self, address: u64, intid: u32) {
        let _ = self.vm.send_msi(address, intid);
    }
}

/// Composite guest memory supporting RAM (`0x1_0000_0000+`), Firmware (`0x0010_0000`), and Config Block (`0x0040_0000`).
pub struct MachineMemory {
    pub ram: CanonicalMemory,
    pub firmware: CanonicalMemory,
    pub config_block: CanonicalMemory,
}

impl MachineMemory {
    pub fn new(ram: CanonicalMemory) -> Result<Self> {
        let firmware = CanonicalMemory::allocate(FIRMWARE_BASE, FIRMWARE_SIZE)?;
        let config_block = CanonicalMemory::allocate(CONFIG_BLOCK_BASE, CONFIG_BLOCK_SIZE)?;
        Ok(Self {
            ram,
            firmware,
            config_block,
        })
    }

    pub fn map_into_vm(&self, vm: &HvfVm) -> Result<()> {
        let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        unsafe {
            vm.map_memory(
                self.ram.hva_ptr() as *mut std::ffi::c_void,
                self.ram.guest_base(),
                self.ram.size() as usize,
                rwx,
            )?;
            // CRITICAL: Ambrosia stores its `.bss`, `static mut L1/L2`, `SLOT`, and stack
            // inside `[0x0010_0000, 0x0020_0000)` so Firmware MUST be mapped RWX!
            vm.map_memory(
                self.firmware.hva_ptr() as *mut std::ffi::c_void,
                self.firmware.guest_base(),
                self.firmware.size() as usize,
                rwx,
            )?;
            vm.map_memory(
                self.config_block.hva_ptr() as *mut std::ffi::c_void,
                self.config_block.guest_base(),
                self.config_block.size() as usize,
                HV_MEMORY_READ | HV_MEMORY_WRITE,
            )?;
        }
        Ok(())
    }

    fn region_for(&self, gpa: u64) -> Option<&CanonicalMemory> {
        if gpa >= self.ram.guest_base() && gpa < self.ram.guest_base() + self.ram.size() {
            Some(&self.ram)
        } else if gpa >= self.firmware.guest_base()
            && gpa < self.firmware.guest_base() + self.firmware.size()
        {
            Some(&self.firmware)
        } else if gpa >= self.config_block.guest_base()
            && gpa < self.config_block.guest_base() + self.config_block.size()
        {
            Some(&self.config_block)
        } else {
            None
        }
    }
}

impl GuestMemory for MachineMemory {
    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()> {
        let region = self
            .region_for(gpa)
            .with_context(|| format!("GPA {gpa:#x} outside mapped guest memory"))?;
        region.read_bytes(gpa, dst)
    }

    fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()> {
        let region = self
            .region_for(gpa)
            .with_context(|| format!("GPA {gpa:#x} outside mapped guest memory"))?;
        region.write_bytes(gpa, src)
    }

    fn translate_hva(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let region = self.region_for(gpa)?;
        region.translate_hva(gpa, len)
    }
}

impl GuestPhysReader for MachineMemory {
    fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut buf = [0u8; 4];
        GuestMemory::read_bytes(self, gpa, &mut buf).ok()?;
        Some(u32::from_le_bytes(buf))
    }

    fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        GuestMemory::read_bytes(self, gpa, &mut buf).ok()?;
        Some(u64::from_le_bytes(buf))
    }
}

/// Secondary vCPU wake-up state driven by `PSCI CPU_ON`.
#[derive(Clone, Copy, Debug)]
struct SecondaryStart {
    entry_point: u64,
    context_id: u64,
    pac_keys: PacKeys,
}

struct PauseBarrier {
    pause_requested: bool,
    paused_count: usize,
    total_vcpus: usize,
}

/// Thread-safe handle allowing the control socket to pause all vCPUs, snapshot live, and resume or stop.
pub struct LiveControl {
    pause_mu: Mutex<PauseBarrier>,
    pause_cv: Condvar,
    vcpu_handles: Mutex<Vec<Option<hv_vcpu_t>>>,
    shutdown_flag: Arc<AtomicBool>,
}

impl LiveControl {
    fn new(total_vcpus: usize, shutdown_flag: Arc<AtomicBool>) -> Self {
        Self {
            pause_mu: Mutex::new(PauseBarrier {
                pause_requested: false,
                paused_count: 0,
                total_vcpus,
            }),
            pause_cv: Condvar::new(),
            vcpu_handles: Mutex::new(vec![None; total_vcpus]),
            shutdown_flag,
        }
    }

    fn register_handle(&self, idx: usize, handle: hv_vcpu_t) {
        let mut hs = self.vcpu_handles.lock();
        if idx < hs.len() {
            hs[idx] = Some(handle);
        }
    }

    fn kick_all(&self) {
        let hs: Vec<hv_vcpu_t> = self
            .vcpu_handles
            .lock()
            .iter()
            .filter_map(|&h| h)
            .collect();
        let _ = HvfVm::kick_vcpus(&hs);
    }

    /// Synchronously pause all vCPUs at a clean barrier (and save their live `VcpuState`s).
    pub fn pause_all(&self) {
        let mut g = self.pause_mu.lock();
        g.pause_requested = true;
        drop(g);
        self.kick_all();

        let mut g = self.pause_mu.lock();
        while g.paused_count < g.total_vcpus && !self.shutdown_flag.load(Ordering::Relaxed) {
            self.pause_cv.wait_for(&mut g, Duration::from_millis(50));
            if g.paused_count < g.total_vcpus {
                drop(g);
                self.kick_all();
                g = self.pause_mu.lock();
            }
        }
    }

    /// Release all paused vCPUs to continue execution.
    pub fn resume_all(&self) {
        let mut g = self.pause_mu.lock();
        g.pause_requested = false;
        self.pause_cv.notify_all();
    }

    /// Request graceful VM shutdown and kick all vCPUs out of `hv_vcpu_run`.
    pub fn request_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        {
            let mut g = self.pause_mu.lock();
            g.pause_requested = false;
            self.pause_cv.notify_all();
        }
        self.kick_all();
    }

    fn check_pause_point(&self, vcpu: &HvfVcpu, states: &Mutex<Vec<Option<VcpuState>>>, powered_on: bool) {
        let g = self.pause_mu.lock();
        if !g.pause_requested {
            return;
        }
        // Snapshot this vCPU's live register state before blocking on the barrier
        drop(g);
        if let Ok(st) = vcpu.save_state(powered_on) {
            let mut s = states.lock();
            if (vcpu.index() as usize) < s.len() {
                s[vcpu.index() as usize] = Some(st);
            }
        }
        let mut g = self.pause_mu.lock();
        g.paused_count += 1;
        self.pause_cv.notify_all();
        while g.pause_requested && !self.shutdown_flag.load(Ordering::Relaxed) {
            self.pause_cv.wait(&mut g);
        }
        g.paused_count = g.paused_count.saturating_sub(1);
    }
}

/// Ordered mount device attachment passed to `VmMachine::build` so PCIe topology
/// stays deterministic across fresh boot and COW-fork snapshot restore.
pub enum MountSlotAttach {
    /// Standard VirtIO 1.1 data block device (`0x1af4:0x1042`).
    DataDisk {
        spec: DiskMountSpec,
        backend: Arc<dyn BlockBackend>,
    },
    /// VirtIO-FS directory share (`0x1af4:0x105a`), bound or reserved unbound slot.
    VirtioFs {
        tag: String,
        guest_path: Option<std::path::PathBuf>,
        host_path: Option<std::path::PathBuf>,
        read_only: bool,
        reserved: bool,
        uid: Option<u32>,
        gid: Option<u32>,
        cache: FsCacheMode,
        xattr: FsXattrMode,
    },
}

/// Optional extra mount devices (`virtio-blk` data disks and `virtio-fs` shares/slots).
#[derive(Default)]
pub struct MachineAttachments {
    pub slots: Vec<MountSlotAttach>,
}

/// Live attached standard `virtio-blk` data disk tracked on `VmMachine`.
pub struct AttachedDataDisk {
    pub slot_index: usize,
    pub pci_dev_index: u8,
    pub serial: String,
    pub spec: DiskMountSpec,
    pub backend: Arc<dyn BlockBackend>,
}

/// Live attached `virtio-fs` share or reserved slot tracked on `VmMachine`.
pub struct AttachedVirtioFs {
    pub slot_index: usize,
    pub pci_dev_index: u8,
    pub tag: String,
    pub guest_path: Option<std::path::PathBuf>,
    pub host_path: Option<std::path::PathBuf>,
    pub read_only: bool,
    pub reserved: bool,
    pub backend: Arc<VirtioFsBackend>,
}

/// Complete `vmapple` virtual machine instance inside `nai-vmm`.
pub struct VmMachine {
    pub config: VmConfig,
    pub vm: Arc<HvfVm>,
    pub memory: Arc<MachineMemory>,
    pub bus: Arc<MmioBus>,
    pub uart: Arc<Pl011Uart>,
    pub avp_rtc: Arc<AvpRtc>,
    pub aes0: Arc<AesDevice>,
    pub gpu: Option<Arc<ParavirtGpuSubsystem>>,
    pub pvpanic: Arc<PvPanic>,
    pub vsock: Arc<VirtioVsockBackend>,
    pub net_dev: Arc<VirtioPciDevice>,
    pub input_kbd: Option<VirtioInputHandle>,
    pub input_ptr: Option<VirtioInputHandle>,
    pub root_disk: Arc<dyn BlockBackend>,
    pub aux_disk_path: Option<std::path::PathBuf>,
    pub data_disks: Vec<AttachedDataDisk>,
    pub virtio_fs: Vec<AttachedVirtioFs>,
    pub mount_slots_meta: Vec<SnapshotMountSlot>,
    pub pci_devices: Vec<Arc<VirtioPciDevice>>,
    pub shutdown_flag: Arc<AtomicBool>,
    pub control: Arc<LiveControl>,
    vcpu_states: Arc<Mutex<Vec<Option<VcpuState>>>>,
    secondary_starts: Arc<(Mutex<Vec<Option<SecondaryStart>>>, Condvar)>,
    has_parent_snapshot: bool,
}

impl VmMachine {
    /// Build a complete `vmapple` machine using the supplied `CanonicalMemory`, block devices,
    /// userspace `smoltcp` network channel, and optional extra mount attachments.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        config: VmConfig,
        ram: CanonicalMemory,
        root_disk: Arc<dyn BlockBackend>,
        aux_disk: Option<Arc<dyn BlockBackend>>,
        net_channel: Arc<dyn NetFrameChannel>,
        serial_sink: Option<Box<dyn Write + Send>>,
        has_parent_snapshot: bool,
        restored_gpu: Option<&GpuSnapshotState>,
        attachments: MachineAttachments,
    ) -> Result<Self> {
        let mut hvf_vm = HvfVm::create().context("hv_vm_create")?;
        hvf_vm
            .init_gic(GicConfig {
                distributor_base: GIC_DIST_BASE,
                redistributor_base: GIC_REDIST_BASE,
                msi_region_base: Some(GIC_MSI_BASE),
                msi_intid_base: MSI_SPI_OFFSET + 32,
                msi_intid_count: MSI_SPI_COUNT,
            })
            .context("init native HVF GICv3")?;
        let vm = Arc::new(hvf_vm);

        let memory = Arc::new(MachineMemory::new(ram)?);
        memory.map_into_vm(&vm)?;

        let irq: Arc<dyn IrqSink> = Arc::new(HvfIrqSink {
            vm: Arc::clone(&vm),
        });

        let mut bus = MmioBus::new();

        // Platform devices at exact vmapple/Ambrosia addresses
        let uart = Arc::new(Pl011Uart::new(Arc::clone(&irq), SPI_UART, serial_sink));
        let pl031 = Arc::new(Pl031Rtc::new());
        let gpio = Arc::new(GpioDevice::new(Arc::clone(&irq), SPI_GPIO));
        let pvpanic = Arc::new(PvPanic::new());
        let avp_rtc = Arc::new(AvpRtc::new());
        let gicv2m = Arc::new(GicV2m::new(
            GIC_MSI_BASE,
            MSI_SPI_OFFSET,
            MSI_SPI_COUNT,
            Arc::clone(&irq),
        ));
        let bdif = Arc::new(BdifDevice::new(
            memory.clone(),
            Arc::clone(&root_disk),
            aux_disk.clone(),
        ));
        let aes0 = Arc::new(AesDevice::new(memory.clone(), Arc::clone(&irq), SPI_AES1));
        let aes1 = Arc::new(Aes2Device);

        bus.register(
            DMA_DOORBELL_BASE,
            DMA_DOORBELL_SIZE,
            Arc::new(DmaConfigDoorbell::new()),
        );
        bus.register(GIC_MSI_BASE, GIC_MSI_SIZE, gicv2m);
        bus.register(PL011_BASE, PL011_SIZE, uart.clone());
        bus.register(PL031_BASE, PL031_SIZE, pl031);
        bus.register(GPIO_BASE, GPIO_SIZE, gpio);
        bus.register(PVPANIC_BASE, PVPANIC_SIZE, pvpanic.clone());
        bus.register(BDIF_BASE, BDIF_SIZE, bdif);
        bus.register(VMAPPLE_AES0_BASE, VMAPPLE_AES_SIZE, aes0.clone());
        bus.register(VMAPPLE_AES1_BASE, VMAPPLE_AES_SIZE, aes1);
        bus.register(AVP_RTC_BASE, AVP_RTC_SIZE, avp_rtc.clone());
        bus.register(
            AVP_SEALED_REGS_BASE,
            AVP_SEALED_REGS_SIZE,
            Arc::new(AvpSealedRegs::new()),
        );

        // Optional Apple ParavirtualizedGraphics GPU + IOSurface mapper (`macos-gui` profile)
        let gpu = if config.profile == MachineProfile::MacosGui {
            let width = config.display_width.unwrap_or(1280).max(320);
            let height = config.display_height.unwrap_or(800).max(240);
            let subsystem = ParavirtGpuSubsystem::new(
                memory.ram.guest_base(),
                memory.ram.size(),
                memory.ram.hva_ptr() as *mut std::ffi::c_void,
                Arc::clone(&irq),
                SPI_GFX,
                SPI_IOSFC,
                width,
                height,
                restored_gpu,
            )
            .context("initialize ParavirtualizedGraphics subsystem for macos-gui")?;
            bus.register(APV_GFX_BASE, APV_GFX_SIZE, subsystem.gfx_mmio());
            bus.register(APV_IOSFC_BASE, APV_IOSFC_SIZE, subsystem.iosfc_mmio());
            tracing::info!(
                width,
                height,
                restored = restored_gpu.is_some(),
                "registered ParavirtualizedGraphics (/arm-io/gfx @ 0x{:x}, /arm-io/iosurface-mapper @ 0x{:x})",
                APV_GFX_BASE,
                APV_IOSFC_BASE
            );
            Some(subsystem)
        } else {
            None
        };

        // PCIe Virtio devices (ascending slots 1..N, dynamic BAR0 routed via PciMmioWindow)
        let mut pci_devices: Vec<Arc<VirtioPciDevice>> = Vec::new();
        let mut next_bar = PCIE_MMIO_BASE;
        let mut next_dev: u8 = 1;

        let mut add_virtio = |backend: Arc<dyn nai_devices::VirtioBackend>| -> Arc<VirtioPciDevice> {
            // `pcie,vmapple1` maps legacy INTx for PCI slot N directly to `interrupt-base (0x40) + N`
            // across the 16 non-overlapping legacy PCIe SPIs `0x40..0x4f` (before MSI base `0x50`).
            let spi = SPI_PCIE_BASE + ((next_dev as u32) & 0x0f);
            let dev = Arc::new(VirtioPciDevice::new(
                next_dev,
                next_bar,
                backend,
                memory.clone(),
                Arc::clone(&irq),
                spi,
            ));
            pci_devices.push(dev.clone());
            next_bar += VirtioPciDevice::BAR0_SIZE;
            next_dev += 1;
            dev
        };

        // 1. Optional Aux virtio-blk (variant=aux -> apple_type=2)
        if let Some(aux) = aux_disk {
            add_virtio(Arc::new(VirtioBlkBackend::new(
                aux,
                AppleBlkVariant::Aux,
                "nai-aux",
            )));
        }

        // 2. Root virtio-blk (variant=root -> apple_type=1)
        add_virtio(Arc::new(VirtioBlkBackend::new(
            Arc::clone(&root_disk),
            AppleBlkVariant::Root,
            "nai-root",
        )));

        // 3. virtio-net (NO VIRTIO_NET_F_CTRL_VQ!)
        let net_dev = add_virtio(Arc::new(VirtioNetBackend::new(GUEST_FIXED_MAC, net_channel)));

        // 4. Guest HID input for `macos-gui`:
        //    - Slot 4: `AppleVirtualPlatformHIDBridge` (`0x106b:0x1a04`) multiplexing Virtual
        //      Apple Keyboard (`device_index=0`) + Virtual Apple Trackpad (`device_index=1`)
        //      directly to macOS `WindowServer` via `IOHIDEventService` (keys + native trackpad gestures).
        //    - Slot 5: `virtio-input` (`0x1af4:0x1052`) Absolute Pointer/Tablet
        //      (`AppleVirtIOInputTrackpad` -> `AppleUserHIDEventDriver` -> `WindowServer`).
        let (input_kbd, input_ptr) = if config.profile == MachineProfile::MacosGui {
            let kbd_backend = Arc::new(AvpHidKeyboardBackend::new());
            let kbd_dev = add_virtio(kbd_backend.clone());
            let ptr_backend = Arc::new(VirtioInputBackend::new(VirtioInputKind::Tablet));
            let ptr_dev = add_virtio(ptr_backend.clone());
            tracing::info!(
                kbd_slot = kbd_dev.dev_index,
                ptr_slot = ptr_dev.dev_index,
                "registered avp-hid keyboard+trackpad bridge (0x106b:0x1a04) and virtio-input absolute tablet (0x1af4:0x1052)"
            );
            (
                Some(VirtioInputHandle::new_avp_keyboard(kbd_backend, kbd_dev)),
                Some(VirtioInputHandle::new(ptr_backend, ptr_dev)),
            )
        } else {
            (None, None)
        };

        // 5. Extra mounted devices (standard VirtIO 1.1 data `virtio-blk` & `virtio-fs` shares/slots)
        //    attached in exact caller-specified slot order so snapshot restore preserves every
        //    PCI device index, BAR0 address, and MSI-X vector table identically.
        let mut data_disks: Vec<AttachedDataDisk> = Vec::new();
        let mut virtio_fs: Vec<AttachedVirtioFs> = Vec::new();
        let mut mount_slots_meta: Vec<SnapshotMountSlot> = Vec::new();

        for (slot_index, attach) in attachments.slots.into_iter().enumerate() {
            match attach {
                MountSlotAttach::DataDisk { spec, backend } => {
                    let serial = spec.id.clone();
                    let read_only = spec.mode == nai_protocol::DiskMountMode::ReadOnly
                        || backend.is_read_only();
                    let blk_backend = Arc::new(VirtioBlkBackend::new_standard(
                        Arc::clone(&backend),
                        &serial,
                        read_only,
                    ));
                    let dev = add_virtio(blk_backend);
                    ensure!(
                        dev.dev_index < 32,
                        "PCIe bus 0 device limit (31) exceeded while attaching mount slot {slot_index}"
                    );
                    tracing::info!(
                        slot_index,
                        pci_dev = dev.dev_index,
                        id = %spec.id,
                        serial = %serial,
                        read_only,
                        capacity = backend.capacity_bytes(),
                        "registered standard virtio-blk data disk (0x1af4:0x1042)"
                    );
                    mount_slots_meta.push(SnapshotMountSlot {
                        dev_index: dev.dev_index,
                        kind: MountSlotKind::VirtioBlk,
                        tag_or_id: serial.clone(),
                        host_path: Some(spec.source_path.clone()),
                        guest_path: spec.guest_path.clone(),
                        capacity_bytes: Some(backend.capacity_bytes()),
                        read_only,
                        reserved: false,
                        mode: Some(spec.mode),
                        snapshot_disk: spec.snapshot,
                        backend: Some(backend.kind()),
                        fs_type: spec.fs_type.clone(),
                        uid: None,
                        gid: None,
                        cache: None,
                        xattr: FsXattrMode::On,
                    });
                    data_disks.push(AttachedDataDisk {
                        slot_index,
                        pci_dev_index: dev.dev_index,
                        serial,
                        spec,
                        backend,
                    });
                }
                MountSlotAttach::VirtioFs {
                    tag,
                    guest_path,
                    host_path,
                    read_only,
                    reserved,
                    uid,
                    gid,
                    cache,
                    xattr,
                } => {
                    let fs_backend = Arc::new(
                        VirtioFsBackend::new(&tag, host_path.clone(), read_only, cache, xattr)
                            .with_context(|| {
                                format!("initialize virtio-fs share '{tag}' -> {host_path:?}")
                            })?,
                    );
                    let dev = add_virtio(fs_backend.clone());
                    ensure!(
                        dev.dev_index < 32,
                        "PCIe bus 0 device limit (31) exceeded while attaching mount slot {slot_index}"
                    );
                    tracing::info!(
                        slot_index,
                        pci_dev = dev.dev_index,
                        tag = %tag,
                        host_path = ?host_path,
                        read_only,
                        reserved,
                        "registered virtio-fs device (0x1af4:0x105a)"
                    );
                    mount_slots_meta.push(SnapshotMountSlot {
                        dev_index: dev.dev_index,
                        kind: MountSlotKind::VirtioFs,
                        tag_or_id: tag.clone(),
                        host_path: host_path.clone(),
                        guest_path: guest_path.clone(),
                        capacity_bytes: None,
                        read_only,
                        reserved,
                        mode: None,
                        snapshot_disk: false,
                        backend: None,
                        fs_type: None,
                        uid,
                        gid,
                        cache: Some(cache),
                        xattr,
                    });
                    virtio_fs.push(AttachedVirtioFs {
                        slot_index,
                        pci_dev_index: dev.dev_index,
                        tag,
                        guest_path,
                        host_path,
                        read_only,
                        reserved,
                        backend: fs_backend,
                    });
                }
            }
        }

        // Verify total MSI-X vectors stay within GICv2m's 64-SPI pool
        let total_msix: usize = pci_devices.iter().map(|d| d.msix_vectors()).sum();
        ensure!(
            total_msix <= MSI_SPI_COUNT as usize,
            "PCIe MSI-X vector budget exceeded: {} vectors requested across {} devices (max {})",
            total_msix,
            pci_devices.len(),
            MSI_SPI_COUNT
        );

        // 6. vsock kept internal unless enabled
        let vsock = Arc::new(VirtioVsockBackend::new(3));

        let ecam = Arc::new(PciEcam::new(pci_devices.clone()));
        let mmio_window = Arc::new(PciMmioWindow::new(PCIE_MMIO_BASE, pci_devices.clone()));
        bus.register(PCIE_ECAM_BASE, PCIE_ECAM_SIZE, ecam);
        bus.register(PCIE_MMIO_BASE, PCIE_MMIO_WINDOW_SIZE, mmio_window);

        let vcpu_count = config.cpus.max(1) as usize;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let control = Arc::new(LiveControl::new(vcpu_count, Arc::clone(&shutdown_flag)));
        let aux_disk_path = config.aux_disk.clone();

        Ok(Self {
            config,
            vm,
            memory,
            bus: Arc::new(bus),
            uart,
            avp_rtc,
            aes0,
            gpu,
            pvpanic,
            vsock,
            net_dev,
            input_kbd,
            input_ptr,
            root_disk,
            aux_disk_path,
            data_disks,
            virtio_fs,
            mount_slots_meta,
            pci_devices,
            shutdown_flag,
            control,
            vcpu_states: Arc::new(Mutex::new(vec![None; vcpu_count])),
            secondary_starts: Arc::new((Mutex::new(vec![None; vcpu_count]), Condvar::new())),
            has_parent_snapshot,
        })
    }

    /// Pump incoming host->guest Ethernet frames from `smoltcp` into `virtio-net` RX ring.
    pub fn pump_net_rx(&self) -> usize {
        self.net_dev.pump_rx()
    }

    /// Pump any queued `virtio-input` keyboard/pointer events into guest `eventq`.
    pub fn pump_input(&self) -> usize {
        let mut n = 0;
        if let Some(ref k) = self.input_kbd {
            n += k.pump();
        }
        if let Some(ref p) = self.input_ptr {
            n += p.pump();
        }
        n
    }

    /// Return the native Apple Virtual Platform HID Trackpad handle when attached (`macos-gui`).
    pub fn input_trackpad(&self) -> Option<&VirtioInputHandle> {
        self.input_kbd.as_ref().filter(|h| h.has_avp_trackpad())
    }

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
                            if bundle_gpa + cpio.len() as u64 <= RAM_BASE_GPA + self.memory.ram.size() {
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

    /// Capture the current virtual display frame as a PNG file (`macos-gui` profile only).
    pub fn capture_screenshot_png(&self, path: &Path) -> Result<(u32, u32)> {
        let gpu = self
            .gpu
            .as_ref()
            .context("screenshot requires --profile macos-gui")?;
        gpu.capture_png(path)
    }

    /// Return current virtual display dimensions and frame counters (`None` for `macos-headless`).
    pub fn gpu_stats(&self) -> Option<GpuDisplayStats> {
        self.gpu.as_ref().map(|g| g.stats())
    }

    /// Execute ALL vCPUs (`0..config.cpus`) concurrently until shutdown or error,
    /// honoring `PSCI CPU_ON` (with 5-key PAC inheritance) and live pause/snapshot/resume.
    pub fn run_live(
        self: &Arc<Self>,
        entry_pc: u64,
        restored_blob: Option<VmStateBlob>,
    ) -> Result<()> {
        let nr_cpus = self.config.cpus.max(1) as usize;
        let restored_vcpus: Vec<Option<VcpuState>> = if let Some(ref blob) = restored_blob {
            let mut v = vec![None; nr_cpus];
            for st in &blob.vcpus {
                if (st.index as usize) < nr_cpus {
                    v[st.index as usize] = Some(st.clone());
                }
            }
            v
        } else {
            vec![None; nr_cpus]
        };

        // Ordered creation gate so vCPU 0..nr_cpus call `hv_vcpu_create` in strict ascending index order
        let create_turn = Arc::new((Mutex::new(0usize), Condvar::new()));
        let created_barrier = Arc::new((Mutex::new(0usize), Condvar::new()));
        let gic_ready = Arc::new((Mutex::new(false), Condvar::new()));
        let vtimer_shift = Arc::new(AtomicU64::new(0));

        let mut threads = Vec::with_capacity(nr_cpus);
        for cpu_idx in 0..nr_cpus {
            let machine = Arc::clone(self);
            let saved_vcpu = restored_vcpus[cpu_idx].clone();
            let create_t = Arc::clone(&create_turn);
            let created_b = Arc::clone(&created_barrier);
            let gic_r = Arc::clone(&gic_ready);
            let vt_shift = Arc::clone(&vtimer_shift);
            let blob_for_cpu0 = if cpu_idx == 0 {
                restored_blob.clone()
            } else {
                None
            };

            let handle = std::thread::Builder::new()
                .name(format!("nai-vcpu-{cpu_idx}"))
                .spawn(move || -> Result<()> {
                    {
                        let (mu, cv) = &*create_t;
                        let mut turn = mu.lock();
                        while *turn != cpu_idx {
                            cv.wait(&mut turn);
                        }
                    }
                    let vcpu = HvfVcpu::create(cpu_idx as u32, machine.vm.has_gic())
                        .with_context(|| format!("create vCPU {cpu_idx}"))?;
                    // Ensure MPIDR_EL1 Aff0 matches cpu_idx (AppleARMGICv3 matches GICR_TYPER affinity)
                    let mpidr = 0x8000_0000u64 | (cpu_idx as u64);
                    let _ = vcpu.set_sys_reg(nai_hvf::ffi::HV_SYS_REG_MPIDR_EL1, mpidr);
                    let actual_mpidr = vcpu
                        .get_sys_reg(nai_hvf::ffi::HV_SYS_REG_MPIDR_EL1)
                        .unwrap_or(0);
                    let mut redist_base: u64 = 0;
                    let rrc = unsafe {
                        nai_hvf::ffi::hv_gic_get_redistributor_base(
                            vcpu.raw_handle(),
                            &mut redist_base,
                        )
                    };
                    tracing::info!(
                        cpu = cpu_idx,
                        handle = vcpu.raw_handle(),
                        mpidr = format_args!("{actual_mpidr:#x}"),
                        redist_base = format_args!("{redist_base:#x}"),
                        redist_rc = rrc,
                        "vCPU created"
                    );
                    machine.control.register_handle(cpu_idx, vcpu.raw_handle());
                    {
                        let (mu, cv) = &*create_t;
                        let mut turn = mu.lock();
                        *turn += 1;
                        cv.notify_all();
                    }

                    // Wait for all vCPUs to exist before restoring GIC state
                    {
                        let (mu, cv) = &*created_b;
                        let mut c = mu.lock();
                        *c += 1;
                        cv.notify_all();
                        if cpu_idx == 0 {
                            while *c < nr_cpus {
                                cv.wait(&mut c);
                            }
                        }
                    }

                    if cpu_idx == 0 {
                        if let Some(ref blob) = blob_for_cpu0 {
                            if !blob.gic_state.is_empty() {
                                if let Err(e) = machine.vm.restore_gic_state(&blob.gic_state) {
                                    tracing::warn!(error = %e, len = blob.gic_state.len(), "restore_gic_state failed");
                                } else {
                                    tracing::info!(len = blob.gic_state.len(), "GICv3 state restored");
                                }
                            }
                            if blob.saved_host_cntpct != 0 {
                                let shift = host_cntpct().wrapping_sub(blob.saved_host_cntpct);
                                vt_shift.store(shift, Ordering::Release);
                                tracing::info!(
                                    shift_ticks = shift,
                                    shift_secs = shift as f64 / 24_000_000.0,
                                    "shifted vtimer_offset for seamless CNTVCT_EL0 continuity"
                                );
                            }
                        }
                        let (mu, cv) = &*gic_r;
                        *mu.lock() = true;
                        cv.notify_all();
                    } else {
                        let (mu, cv) = &*gic_r;
                        let mut ready = mu.lock();
                        while !*ready {
                            cv.wait(&mut ready);
                        }
                    }

                    let mut powered_on = if let Some(ref st) = saved_vcpu {
                        vcpu.restore_state(st)?;
                        let shift = vt_shift.load(Ordering::Acquire);
                        if shift != 0 {
                            vcpu.set_vtimer_offset(st.vtimer_offset.wrapping_add(shift))?;
                        }
                        st.powered_on
                    } else if cpu_idx == 0 {
                        vcpu.set_pc(entry_pc)?;
                        vcpu.set_reg(HV_REG_CPSR, 0x3c5)?; // EL1h, DAIF masked
                        true
                    } else {
                        false
                    };

                    while !machine.shutdown_flag.load(Ordering::Relaxed) {
                        machine.control.check_pause_point(&vcpu, &machine.vcpu_states, powered_on);
                        if machine.shutdown_flag.load(Ordering::Relaxed) {
                            break;
                        }

                        if !powered_on {
                            // Secondary vCPU waits for PSCI CPU_ON or pause/shutdown
                            let (mu, cv) = &*machine.secondary_starts;
                            let mut starts = mu.lock();
                            if let Some(start) = starts[cpu_idx].take() {
                                drop(starts);
                                vcpu.set_reg(HV_REG_CPSR, 0x3c5)?;
                                vcpu.set_pc(start.entry_point)?;
                                vcpu.set_x(0, start.context_id)?;
                                let _ = vcpu.set_pac_keys(&start.pac_keys);
                                powered_on = true;
                                tracing::info!(
                                    cpu = cpu_idx,
                                    entry = format_args!("{:#x}", start.entry_point),
                                    "secondary vCPU powered on via PSCI CPU_ON (PAC keys inherited)"
                                );
                            } else {
                                cv.wait_for(&mut starts, Duration::from_millis(20));
                                continue;
                            }
                        }

                        let keep_going = machine.step_vcpu(&vcpu, cpu_idx, &mut powered_on)?;
                        if !keep_going {
                            break;
                        }
                    }

                    // Final register capture on exit
                    if let Ok(st) = vcpu.save_state(powered_on) {
                        machine.vcpu_states.lock()[cpu_idx] = Some(st);
                    }
                    Ok(())
                })?;
            threads.push(handle);
        }

        let mut first_err = None;
        for t in threads {
            match t.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "vCPU thread error");
                    machine_err_capture(&mut first_err, e);
                }
                Err(_) => {
                    machine_err_capture(&mut first_err, anyhow::anyhow!("vCPU thread panicked"));
                }
            }
        }

        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }

    /// Execute one `hv_vcpu_run` iteration and handle the exit reason.
    /// Returns `Ok(false)` when this vCPU should terminate.
    fn step_vcpu(&self, vcpu: &HvfVcpu, cpu_idx: usize, powered_on: &mut bool) -> Result<bool> {
        let exit = vcpu.run()?;
        match exit.reason {
            hv_exit_reason_t::Canceled => Ok(true),
            hv_exit_reason_t::VtimerActivated => {
                // With native HVF GICv3, vtimer PPI is handled automatically; if triggered
                // directly, unmasking prevents a stuck timer loop.
                let _ = vcpu.set_vtimer_mask(false);
                Ok(true)
            }
            hv_exit_reason_t::Exception => {
                let syn = exit.exception.syndrome;
                let ec = ((syn >> 26) & 0x3f) as u8;
                match ec {
                    0x24 => {
                        // Data Abort from lower EL -> MMIO
                        let da = SyndromeDataAbort::parse(syn);
                        let gpa = exit.exception.physical_address;
                        if da.isv {
                            self.handle_isv1_mmio(vcpu, gpa, da)?;
                        } else {
                            self.handle_isv0_mmio(vcpu, gpa)?;
                        }
                    }
                    0x16 | 0x17 => {
                        // Deterministic self-test checkpoint (`hvc #0x4e41` = "NA")
                        if ec == 0x16 && (syn & 0xffff) == 0x4e41 {
                            return Ok(false);
                        }
                        // HVC64 / SMC64 -> PSCI / SMCCC
                        let x0 = vcpu.get_x(0)?;
                        let x1 = vcpu.get_x(1)?;
                        let x2 = vcpu.get_x(2)?;
                        let x3 = vcpu.get_x(3)?;
                        let pac = vcpu.get_pac_keys().unwrap_or_default();
                        match handle_psci(x0, x1, x2, x3, pac) {
                            PsciAction::Reply(ret) => {
                                vcpu.set_x(0, ret)?;
                                if ec == 0x17 {
                                    vcpu.advance_pc(4)?;
                                }
                            }
                            PsciAction::AffinityInfo { target_mpidr } => {
                                let target_idx = (target_mpidr & 0xff) as usize;
                                let nr_cpus = self.config.cpus.max(1) as usize;
                                let ret = if target_idx < nr_cpus { 0u64 } else { (-2i64) as u64 };
                                vcpu.set_x(0, ret)?;
                                if ec == 0x17 {
                                    vcpu.advance_pc(4)?;
                                }
                            }
                            PsciAction::CpuOn {
                                target_mpidr,
                                entry_point,
                                context_id,
                                caller_pac_keys,
                            } => {
                                let target_idx = (target_mpidr & 0xff) as usize;
                                let nr_cpus = self.config.cpus.max(1) as usize;
                                if target_idx == 0 || target_idx >= nr_cpus {
                                    vcpu.set_x(0, (-2i64) as u64)?; // PSCI_INVALID_PARAMETERS
                                } else {
                                    let (mu, cv) = &*self.secondary_starts;
                                    let mut starts = mu.lock();
                                    starts[target_idx] = Some(SecondaryStart {
                                        entry_point,
                                        context_id,
                                        pac_keys: caller_pac_keys,
                                    });
                                    cv.notify_all();
                                    vcpu.set_x(0, 0)?; // PSCI_SUCCESS
                                }
                                if ec == 0x17 {
                                    vcpu.advance_pc(4)?;
                                }
                            }
                            PsciAction::CpuOff => {
                                tracing::info!(vcpu = cpu_idx, "PSCI CPU_OFF");
                                *powered_on = false;
                                vcpu.set_x(0, 0)?;
                            }
                            PsciAction::SystemOff | PsciAction::SystemReset => {
                                let pc = vcpu.get_pc().unwrap_or(0);
                                tracing::info!(
                                    vcpu = cpu_idx,
                                    pc = format_args!("{:#x}", pc),
                                    x0 = format_args!("{:#x}", x0),
                                    "PSCI SYSTEM_OFF / SYSTEM_RESET"
                                );
                                self.shutdown_flag.store(true, Ordering::SeqCst);
                                self.control.request_shutdown();
                                return Ok(false);
                            }
                        }
                    }
                    0x18 => {
                        // Trapped MSR/MRS (Apple IMPDEF / PMU / debug sysregs):
                        // ISS bit 0: direction (1 = MRS read, 0 = MSR write), bits [9:5] = Rt
                        let iss = (syn & 0x01ff_ffff) as u32;
                        let is_read = (iss & 1) != 0;
                        let rt = ((iss >> 5) & 0x1f) as u8;
                        if is_read && rt != 31 {
                            vcpu.set_x(rt, 0)?;
                        }
                        vcpu.advance_pc(4)?;
                    }
                    0x3c => {
                        // BRK #imm -> debug halt / clean snapshot point
                        tracing::info!(
                            cpu = cpu_idx,
                            pc = format_args!("{:#x}", vcpu.get_pc()?),
                            "guest hit BRK"
                        );
                        vcpu.advance_pc(4)?;
                        return Ok(false);
                    }
                    0x01 => {
                        // WFI/WFE trapped: advance PC and yield briefly so we don't busy-burn CPU
                        vcpu.advance_pc(4)?;
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    other => {
                        let pc = vcpu.get_pc()?;
                        bail!(
                            "unhandled vCPU {cpu_idx} exception EC={other:#x} syndrome={syn:#x} pc={pc:#x} ipa={:#x}",
                            exit.exception.physical_address
                        );
                    }
                }
                Ok(true)
            }
            hv_exit_reason_t::Unknown => {
                bail!("HVF returned HV_EXIT_REASON_UNKNOWN on vCPU {cpu_idx}");
            }
        }
    }

    /// Execute vCPU 0 synchronously until it halts (`SYSTEM_OFF`, `BRK`, or `max_exits`).
    /// Used by `--self-test-hvf` deterministic single-vCPU verification.
    pub fn run_vcpu0_until_stop(
        &self,
        entry_pc: u64,
        restore_state: Option<&VcpuState>,
        max_exits: u64,
    ) -> Result<VcpuState> {
        let vcpu = HvfVcpu::create(0, self.vm.has_gic()).context("create vCPU 0")?;
        if let Some(st) = restore_state {
            vcpu.restore_state(st)?;
        } else {
            vcpu.set_pc(entry_pc)?;
            vcpu.set_reg(HV_REG_CPSR, 0x3c5)?;
        }

        let mut powered_on = true;
        for _ in 0..max_exits {
            if self.shutdown_flag.load(Ordering::Relaxed) {
                break;
            }
            if !self.step_vcpu(&vcpu, 0, &mut powered_on)? {
                break;
            }
        }

        let saved = vcpu.save_state(true)?;
        self.vcpu_states.lock()[0] = Some(saved.clone());
        Ok(saved)
    }

    fn handle_isv1_mmio(&self, vcpu: &HvfVcpu, gpa: u64, da: SyndromeDataAbort) -> Result<()> {
        if da.is_write {
            let val = if da.srt == 31 { 0 } else { vcpu.get_x(da.srt)? };
            self.bus.write(gpa, da.access_size, val);
        } else {
            let mut val = self.bus.read(gpa, da.access_size);
            if da.sign_extend {
                val = sign_extend(val, da.access_size, da.sf);
            }
            if da.srt != 31 {
                vcpu.set_x(da.srt, val)?;
            }
        }
        vcpu.advance_pc(4)?;
        Ok(())
    }

    fn handle_isv0_mmio(&self, vcpu: &HvfVcpu, gpa: u64) -> Result<()> {
        let pc = vcpu.get_pc()?;
        let regs = El1TranslationRegs {
            sctlr_el1: vcpu.get_sys_reg(HV_SYS_REG_SCTLR_EL1)?,
            ttbr0_el1: vcpu.get_sys_reg(HV_SYS_REG_TTBR0_EL1)?,
            ttbr1_el1: vcpu.get_sys_reg(HV_SYS_REG_TTBR1_EL1)?,
            tcr_el1: vcpu.get_sys_reg(HV_SYS_REG_TCR_EL1)?,
        };
        let pc_gpa = regs
            .translate_va(pc, self.memory.as_ref())
            .with_context(|| format!("translate EL1 PC VA {pc:#x} for ISV=0 MMIO"))?;
        let insn = GuestPhysReader::read_u32(self.memory.as_ref(), pc_gpa)
            .with_context(|| format!("fetch guest instruction at GPA {pc_gpa:#x}"))?;
        let decoded = decode_arm64_mmio(insn, gpa)
            .with_context(|| format!("decode ISV=0 insn {insn:#010x} at PC {pc:#x}"))?;

        for op in &decoded.ops {
            let addr = gpa.wrapping_add_signed(op.addr_delta);
            match op.reg {
                MmioRegKind::Gpr(rt) => {
                    if op.is_write {
                        let val = if rt == 31 { 0 } else { vcpu.get_x(rt)? };
                        self.bus.write(addr, op.size, val);
                    } else {
                        let mut val = self.bus.read(addr, op.size);
                        if op.sign_extend {
                            val = sign_extend(val, op.size, op.sign_extend_64);
                        }
                        if rt != 31 {
                            vcpu.set_x(rt, val)?;
                        }
                    }
                }
                MmioRegKind::Simd(rt) => {
                    if op.is_write {
                        let bytes = vcpu.get_simd_q(rt)?;
                        if op.size == 16 {
                            let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
                            let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
                            self.bus.write(addr, 8, lo);
                            self.bus.write(addr + 8, 8, hi);
                        } else {
                            let mut le = [0u8; 8];
                            let n = (op.size as usize).min(8);
                            le[..n].copy_from_slice(&bytes[..n]);
                            self.bus.write(addr, op.size, u64::from_le_bytes(le));
                        }
                    } else if op.size == 16 {
                        let lo = self.bus.read(addr, 8).to_le_bytes();
                        let hi = self.bus.read(addr + 8, 8).to_le_bytes();
                        let mut bytes = [0u8; 16];
                        bytes[0..8].copy_from_slice(&lo);
                        bytes[8..16].copy_from_slice(&hi);
                        vcpu.set_simd_q(rt, bytes)?;
                    } else {
                        let v = self.bus.read(addr, op.size).to_le_bytes();
                        let mut bytes = [0u8; 16];
                        let n = (op.size as usize).min(8);
                        bytes[..n].copy_from_slice(&v[..n]);
                        vcpu.set_simd_q(rt, bytes)?;
                    }
                }
            }
        }

        if let Some(wb) = decoded.writeback {
            if wb.rn != 31 {
                let base = vcpu.get_x(wb.rn)?;
                vcpu.set_x(wb.rn, base.wrapping_add_signed(wb.signed_offset))?;
            }
        }

        vcpu.advance_pc(4)?;
        Ok(())
    }

    /// Save a complete snapshot (`ram.base` or `ram.delta`+`ram.ranges`, `vmstate.bin`, disk layer,
    /// optional `aux.img`, `manifest.json`, and atomic `state.json` publish) into `store`.
    /// Caller MUST have paused all vCPUs (via `control.pause_all()`) or stopped them first!
    pub fn save_snapshot(
        &self,
        store: &SnapshotStore,
        snapshot_id: &str,
        parent_id: Option<String>,
        mode: SnapshotCommitMode,
    ) -> Result<SnapshotManifest> {
        let saved_host_cntpct = host_cntpct();
        let dir = store.snapshot_dir(snapshot_id);
        std::fs::create_dir_all(&dir)?;

        // 0. If `macos-gui` GPU is active, suspend + capture PGDevice & PGIOSurfaceHostDevice
        // BEFORE exporting RAM so all final GPU DMA completions land inside the RAM snapshot,
        // and keep the freshly recreated live GPU paused while RAM is scanned/exported.
        let gpu_state = if let Some(ref gpu) = self.gpu {
            let st = gpu
                .suspend_and_save(true)
                .context("suspend and save ParavirtualizedGraphics state")?;
            gpu.pause();
            Some(st)
        } else {
            None
        };

        // 1. Export RAM (full base if root snapshot, incremental !EXTERNAL delta if forked!)
        let is_delta = parent_id.is_some() && self.has_parent_snapshot;
        let ram_res = if is_delta {
            self.memory
                .ram
                .export_dirty_delta(&dir.join("ram.delta"), &dir.join("ram.ranges"))
                .map(|_| ())
        } else {
            self.memory.ram.export_full_base(&dir.join("ram.base"))
        };
        if let Some(ref gpu) = self.gpu {
            gpu.unpause();
        }
        ram_res?;

        // 2. Export Disk layer (OverlayBD `commit_with_args` or RawAPFS `clonefile`)
        let disk_file = match self.root_disk.kind() {
            nai_protocol::DiskBackendKind::OverlayBd => "disk.obd",
            nai_protocol::DiskBackendKind::RawApfs => "disk.raw",
        };
        let disk_dest = dir.join(disk_file);
        self.root_disk.export_snapshot_layer(&disk_dest)?;

        // Also clone Auxiliary Storage if present (tiny 32 MiB APFS COW clone)
        let aux_file = if let Some(ref aux_src) = self.aux_disk_path {
            if aux_src.exists() {
                let aux_dst = dir.join("aux.img");
                let _ = std::fs::remove_file(&aux_dst);
                std::fs::copy(aux_src, &aux_dst)?;
                Some("aux.img".to_string())
            } else {
                None
            }
        } else {
            None
        };

        let disk_artifact = DiskSnapshotArtifact {
            backend: self.root_disk.kind(),
            relative_path: disk_file.to_string(),
            virtual_size: self.root_disk.capacity_bytes(),
            logical_block_size: self.root_disk.sector_size(),
            sha256: None,
            base_lower_layers: self.config.overlaybd_lower_layers.clone(),
        };

        // Export opt-in (`snapshot == true`) data disks into the snapshot directory.
        let mut data_disk_artifacts: Vec<DataDiskSnapshotArtifact> = Vec::new();
        for d in &self.data_disks {
            if d.spec.snapshot && !d.backend.is_read_only() {
                let ext = match d.backend.kind() {
                    DiskBackendKind::OverlayBd => "obd",
                    DiskBackendKind::RawApfs => "raw",
                };
                let fname = format!("data-disk-{}.{ext}", d.spec.id);
                let dst = dir.join(&fname);
                d.backend
                    .export_snapshot_layer(&dst)
                    .with_context(|| format!("export data disk snapshot '{}'", d.spec.id))?;
                let mut base_lowers = d.spec.overlaybd_lower_layers.clone();
                if d.backend.kind() == DiskBackendKind::OverlayBd
                    && !base_lowers.contains(&d.spec.source_path)
                {
                    base_lowers.insert(0, d.spec.source_path.clone());
                }
                data_disk_artifacts.push(DataDiskSnapshotArtifact {
                    id: d.spec.id.clone(),
                    disk_artifact: DiskSnapshotArtifact {
                        backend: d.backend.kind(),
                        relative_path: fname,
                        virtual_size: d.backend.capacity_bytes(),
                        logical_block_size: d.backend.sector_size(),
                        sha256: None,
                        base_lower_layers: base_lowers,
                    },
                });
            }
        }

        // 3. Export vCPU + GICv3 + Device state (`vmstate.bin`)
        let vcpus: Vec<VcpuState> = self
            .vcpu_states
            .lock()
            .iter()
            .filter_map(|s| s.clone())
            .collect();
        let gic_state = self.vm.save_gic_state().unwrap_or_default();
        let devices = DeviceStates {
            pl011: Some(self.uart.save_state()),
            avp_rtc_offset_secs: self.avp_rtc.offset_secs(),
            virtio_queues: self.pci_devices.iter().map(|d| d.save_state()).collect(),
            aes: Some(self.aes0.save_state()),
            gpu: gpu_state,
            virtio_fs: self
                .virtio_fs
                .iter()
                .map(|fs| fs.backend.snapshot())
                .collect(),
        };
        let vmstate = VmStateBlob {
            vcpus,
            gic_state,
            devices,
            virtual_timer_offset: 0,
            saved_host_cntpct,
        };
        vmstate.write_to_file(&dir.join("vmstate.bin"))?;

        // 4. Publish `manifest.json` + atomic `state.json`
        let layer_depth = if let Some(ref pid) = parent_id {
            store
                .load_manifest(pid)
                .map(|m| m.layer_depth + 1)
                .unwrap_or(1)
        } else {
            0
        };
        let manifest = SnapshotManifest {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: snapshot_id.to_string(),
            name: snapshot_id.to_string(),
            parent_id,
            layer_depth,
            commit_state: mode,
            published: true,
            durable: mode == SnapshotCommitMode::Committed,
            boot_session_uuid: self.config.vm_id.clone(),
            created_at_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            profile: self.config.profile,
            cpus: self.config.cpus,
            memory_bytes: self.memory.ram.size(),
            page_size: PAGE_SIZE,
            ram_file: if is_delta { "ram.delta" } else { "ram.base" }.to_string(),
            ranges_file: if is_delta {
                Some("ram.ranges".to_string())
            } else {
                None
            },
            aux_file,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact,
            sha256_digests: Default::default(),
            data_disks: data_disk_artifacts,
            mount_slots: self.mount_slots_meta.clone(),
        };
        store.publish_snapshot(&manifest, mode)?;
        Ok(manifest)
    }

    /// Restore device state from an already-loaded `VmStateBlob`
    /// (GICv3 state is restored inside `run_live` after all vCPUs are created;
    /// GPU state is restored during `VmMachine::build` when constructing `ParavirtualizedGraphics`).
    pub fn restore_devices_from_blob(&self, blob: &VmStateBlob) {
        if let Some(ref pl011) = blob.devices.pl011 {
            self.uart.restore_state(pl011);
        }
        self.avp_rtc
            .set_offset_secs(blob.devices.avp_rtc_offset_secs);
        if let Some(ref aes) = blob.devices.aes {
            self.aes0.restore_state(aes);
        }
        for snap in &blob.devices.virtio_queues {
            if let Some(dev) = self.pci_devices.iter().find(|d| d.dev_index == snap.dev_index) {
                dev.restore_state(snap);
            }
        }
        for fs_snap in &blob.devices.virtio_fs {
            if let Some(fs) = self.virtio_fs.iter().find(|f| f.tag == fs_snap.tag) {
                fs.backend.restore_snapshot(fs_snap);
            }
        }
    }

    /// Restore device state from `vmstate.bin` and return the saved `VmStateBlob`
    /// (GICv3 state is restored inside `run_live` after all vCPUs are created).
    pub fn restore_vmstate(&self, vmstate_path: &Path) -> Result<VmStateBlob> {
        let blob = VmStateBlob::read_from_file(vmstate_path)?;
        self.restore_devices_from_blob(&blob);
        Ok(blob)
    }
}

fn machine_err_capture(slot: &mut Option<anyhow::Error>, err: anyhow::Error) {
    if slot.is_none() {
        *slot = Some(err);
    }
}

fn build_ambrosia_boot_args_cpio(boot_args: &str) -> Vec<u8> {
    let escaped = boot_args
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>BootArgs</key>\n\
           <string>{escaped}</string>\n\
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

fn sign_extend(val: u64, size_bytes: u8, to_64bit: bool) -> u64 {
    let bits = (size_bytes as u32) * 8;
    let shifted = ((val << (64 - bits)) as i64) >> (64 - bits);
    if to_64bit {
        shifted as u64
    } else {
        (shifted as u32) as u64
    }
}

/// Read the host ARM64 virtual/physical generic counter (`CNTVCT_EL0`, 24 MHz on Apple Silicon).
#[inline]
fn host_cntpct() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let cnt: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
        }
        cnt
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}
