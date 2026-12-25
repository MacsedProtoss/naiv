//! `nai-machine`: `vmapple` / Ambrosia 0.1.3 machine builder, multi-vCPU HVF execution engine
//! (with `ISV=0` MMIO decoding, PSCI PAC inheritance, and live pause/snapshot/resume barrier).

#[cfg(feature = "apfs-ring")]
pub mod apfs_ring;
mod boot;
mod memory;
pub mod reclaim;
mod snapshot;
mod vcpu;
mod vcpu_sched;

pub use memory::{LiveControl, MachineMemory};
pub use reclaim::{HostPressureLevel, MemoryReclaimCoordinator};

use anyhow::{ensure, Context, Result};
use memory::{HvfIrqSink, HvfMemoryDiscardSink, SecondaryStart};
use nai_devices::{
    Aes2Device, AesDevice, AppleBlkVariant, AvpHidKeyboardBackend, AvpRtc, AvpSealedRegs,
    BdifDevice, DeviceStates, DmaConfigDoorbell, GicV2m, GpioDevice, IrqSink, MemoryDiscardSink,
    MmioBus, NetFrameChannel, PciDevice, PciEcam, PciMmioWindow, Pl011Uart, Pl031Rtc, PvPanic,
    VirtioBalloonBackend, VirtioBlkBackend, VirtioFsBackend, VirtioInputBackend, VirtioInputHandle,
    VirtioInputKind, VirtioNetBackend, VirtioPciDevice, VirtioSndBackend, VirtioVsockBackend,
    XhciPciDevice, XHCI_BAR0_SIZE,
};
use nai_gpu::{GpuDisplayStats, ParavirtGpuSubsystem};
use nai_hvf::{GicConfig, HvfVm, VcpuState};
use nai_protocol::{
    DiskMountSpec, FsCacheMode, FsXattrMode, MachineProfile, MountSlotKind, SnapshotMountSlot,
    VmConfig, APV_GFX_BASE, APV_GFX_SIZE, APV_IOSFC_BASE, APV_IOSFC_SIZE, AVP_RTC_BASE,
    AVP_RTC_SIZE, AVP_SEALED_REGS_BASE, AVP_SEALED_REGS_SIZE, BDIF_BASE, BDIF_SIZE,
    DMA_DOORBELL_BASE, DMA_DOORBELL_SIZE, GIC_DIST_BASE, GIC_MSI_BASE, GIC_MSI_SIZE,
    GIC_REDIST_BASE, GPIO_BASE, GPIO_SIZE, GUEST_FIXED_MAC, PCIE_ECAM_BASE, PCIE_ECAM_SIZE,
    PCIE_MMIO_BASE, PL011_BASE, PL011_SIZE, PL031_BASE, PL031_SIZE, PVPANIC_BASE, PVPANIC_SIZE,
    RAM_BASE_GPA, VMAPPLE_AES0_BASE, VMAPPLE_AES1_BASE, VMAPPLE_AES_SIZE,
};
use nai_snapshot::CanonicalMemory;
use nai_storage::BlockBackend;
use parking_lot::{Condvar, Mutex};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

// Exact vmapple SPI INTIDs (32 + QEMU irqmap[])
const SPI_UART: u32 = 32 + 1;
const SPI_GPIO: u32 = 32 + 5;
const SPI_IOSFC: u32 = 32 + 0x10;
const SPI_GFX: u32 = 32 + 0x11;
const SPI_AES1: u32 = 32 + 0x12;
const SPI_PCIE_BASE: u32 = 32 + 0x20;
const MSI_SPI_OFFSET: u32 = 0x30; // INTID 80..207
const MSI_SPI_COUNT: u32 = 128;

const PCIE_MMIO_WINDOW_SIZE: u64 = RAM_BASE_GPA - PCIE_MMIO_BASE; // 0xB000_0000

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
    pub root_blk_backend: Arc<VirtioBlkBackend>,
    pub net_backend: Arc<VirtioNetBackend>,
    pub net_dev: Arc<VirtioPciDevice>,
    pub balloon_backend: Option<Arc<VirtioBalloonBackend>>,
    pub balloon_dev: Option<Arc<VirtioPciDevice>>,
    pub reclaim: Arc<MemoryReclaimCoordinator>,
    pub input_kbd: Option<VirtioInputHandle>,
    pub input_ptr: Option<VirtioInputHandle>,
    pub root_disk: Arc<dyn BlockBackend>,
    pub aux_disk: Option<Arc<dyn BlockBackend>>,
    pub aux_disk_path: Option<std::path::PathBuf>,
    pub data_disks: Vec<AttachedDataDisk>,
    pub virtio_fs: Vec<AttachedVirtioFs>,
    pub mount_slots_meta: Vec<SnapshotMountSlot>,
    pub pci_devices: Vec<Arc<VirtioPciDevice>>,
    pub xhci: Option<Arc<XhciPciDevice>>,
    pub snd_backend: Option<Arc<VirtioSndBackend>>,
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
        restored_devices: Option<&DeviceStates>,
        attachments: MachineAttachments,
    ) -> Result<Self> {
        let restored_gpu = restored_devices.and_then(|d| d.gpu.as_ref());
        let attach_balloon = if has_parent_snapshot {
            let has_b = restored_devices.is_some_and(|d| d.balloon.is_some());
            if !has_b && config.memory_reclaim.mode == nai_protocol::MemoryReclaimMode::Balloon {
                anyhow::bail!(
                    "cannot force --memory-reclaim balloon when restoring a legacy snapshot without a VirtIO Balloon PCI device"
                );
            }
            has_b
        } else {
            config.memory_reclaim.mode.attaches_balloon_on_cold_boot()
        };
        let restored_hvc_observed = restored_devices
            .is_some_and(|d| d.hvc_observed || d.balloon.as_ref().is_some_and(|b| b.hvc_observed));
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

        let effective_dax = match config.dax_mode {
            nai_protocol::DaxMode::Disabled => None,
            nai_protocol::DaxMode::Auto => config.dax_file.clone().or_else(|| {
                std::env::var_os("NAIOS_DAX_FILE")
                    .filter(|p| !p.is_empty())
                    .map(std::path::PathBuf::from)
            }),
        };
        let memory = Arc::new(MachineMemory::new_with_dax(
            ram,
            effective_dax.as_deref(),
            memory::DYLD_DAX_BASE_GPA,
        )?);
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
        let aux_disk_for_machine = aux_disk.clone();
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
            let (width, height, display_hidpi) = match restored_gpu {
                Some(gs)
                    if config.display_width.is_none()
                        && config.display_height.is_none()
                        && !config.display_hidpi =>
                {
                    let w = if gs.display_width > 0 {
                        gs.display_width
                    } else if gs.display_hidpi {
                        2560
                    } else {
                        1280
                    };
                    let h = if gs.display_height > 0 {
                        gs.display_height
                    } else if gs.display_hidpi {
                        1600
                    } else {
                        800
                    };
                    (w, h, gs.display_hidpi)
                }
                _ => {
                    let hidpi = config.display_hidpi;
                    let logical_w = config.display_width.unwrap_or(1280);
                    let logical_h = config.display_height.unwrap_or(800);
                    let (pw, ph) = nai_gpu::logical_to_physical_dims(logical_w, logical_h, hidpi);
                    (pw, ph, hidpi)
                }
            };
            let subsystem = ParavirtGpuSubsystem::new(
                memory.ram.guest_base(),
                memory.ram.size(),
                memory.ram.hva_ptr() as *mut std::ffi::c_void,
                Arc::clone(&irq),
                SPI_GFX,
                SPI_IOSFC,
                width,
                height,
                display_hidpi,
                restored_gpu,
            )
            .context("initialize ParavirtualizedGraphics subsystem for macos-gui")?;
            let process_isolation = subsystem.process_isolation_enabled();
            if process_isolation {
                // Keep remote ParavirtualizedGraphicsGPUTask xpc_shmem mappings coherent with
                // guest RAM on snapshot forks: anonymous holes still reclaim via
                // MADV_FREE_REUSABLE, while file-backed COW segments skip VM_FLAGS_OVERWRITE.
                memory.set_allow_cow_overwrite(false);
            }
            bus.register(APV_GFX_BASE, APV_GFX_SIZE, subsystem.gfx_mmio());
            bus.register(APV_IOSFC_BASE, APV_IOSFC_SIZE, subsystem.iosfc_mmio());
            tracing::info!(
                width,
                height,
                hidpi = display_hidpi,
                restored = restored_gpu.is_some(),
                process_isolation,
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

        let mut add_virtio =
            |backend: Arc<dyn nai_devices::VirtioBackend>| -> Arc<VirtioPciDevice> {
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
        let root_blk_backend = Arc::new(VirtioBlkBackend::new(
            Arc::clone(&root_disk),
            AppleBlkVariant::Root,
            "nai-root",
        ));
        add_virtio(root_blk_backend.clone());

        // 3. virtio-net (NO VIRTIO_NET_F_CTRL_VQ!)
        let net_backend = Arc::new(VirtioNetBackend::new(GUEST_FIXED_MAC, net_channel));
        let net_dev = add_virtio(net_backend.clone());

        // 3b. Optional 2-queue virtio-balloon (0x1af4:0x1045) for Stock macOS memory reclaim
        let (balloon_backend, balloon_dev) = if attach_balloon {
            let discard_sink: Arc<dyn MemoryDiscardSink> = Arc::new(HvfMemoryDiscardSink {
                memory: Arc::clone(&memory),
                vm: Arc::clone(&vm),
            });
            let backend = Arc::new(VirtioBalloonBackend::new(
                memory.ram.guest_base(),
                memory.ram.size(),
                discard_sink,
            ));
            let dev = add_virtio(backend.clone());
            tracing::info!(
                balloon_slot = dev.dev_index,
                mode = config.memory_reclaim.mode.as_str(),
                "registered 2-queue virtio-balloon (0x1af4:0x1045)"
            );
            (Some(backend), Some(dev))
        } else {
            (None, None)
        };

        // 4b. Standard 4-queue virtio-snd audio output device (0x1af4:0x1059, Subsystem 0x0019)
        //     for macOS `AppleVirtIOSound` + host A/V MP4 recording (`macos-gui` profile).
        let snd_backend =
            if config.profile == MachineProfile::MacosGui && restored_devices.is_none() {
                let backend = Arc::new(VirtioSndBackend::new());
                let dev = add_virtio(backend.clone());
                tracing::info!(
                    snd_slot = dev.dev_index,
                    "registered 4-queue virtio-snd audio output device (0x1af4:0x1059)"
                );
                Some(backend)
            } else {
                None
            };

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
                        uid: spec.uid,
                        gid: spec.gid,
                        no_owners: spec.no_owners,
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
                        no_owners: false,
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

        // 5b. Virtual PCIe xHCI USB 3.0 controller + UVC 1.1 Bulk IN camera (`macos-gui` profile).
        //     Starts with Port 1 disconnected (0 idle overhead, 0 dirty pages) until a camera
        //     source is attached via CLI `--camera` or live `camera_attach` RPC.
        let xhci = if config.profile == MachineProfile::MacosGui {
            let align = XHCI_BAR0_SIZE - 1;
            next_bar = (next_bar + align) & !align;
            let spi = SPI_PCIE_BASE + ((next_dev as u32) & 0x0f);
            let serial = format!(
                "NAICAM-{}",
                config
                    .vm_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .take(12)
                    .collect::<String>()
            );
            let dev = Arc::new(XhciPciDevice::new(
                next_dev,
                next_bar,
                memory.clone(),
                Arc::clone(&irq),
                spi,
                serial,
            ));
            tracing::info!(
                xhci_slot = dev.dev_index,
                bar0 = format_args!("0x{:x}", next_bar),
                "registered PCIe xHCI USB 3.0 virtual UVC camera controller (0x1b36:0x000d)"
            );
            let _ = (next_bar + XHCI_BAR0_SIZE, next_dev + 1);
            Some(dev)
        } else {
            None
        };

        let mut all_pci_devices: Vec<Arc<dyn PciDevice>> = pci_devices
            .iter()
            .map(|d| d.clone() as Arc<dyn PciDevice>)
            .collect();
        if let Some(ref x) = xhci {
            all_pci_devices.push(x.clone() as Arc<dyn PciDevice>);
        }

        // Verify total MSI-X vectors stay within GICv2m's 64-SPI pool
        let total_msix: usize = all_pci_devices.iter().map(|d| d.msix_vectors()).sum();
        ensure!(
            total_msix <= MSI_SPI_COUNT as usize,
            "PCIe MSI-X vector budget exceeded: {} vectors requested across {} devices (max {})",
            total_msix,
            all_pci_devices.len(),
            MSI_SPI_COUNT
        );

        // 6. vsock kept internal unless enabled
        let vsock = Arc::new(VirtioVsockBackend::new(3));

        let ecam = Arc::new(PciEcam::new(all_pci_devices.clone()));
        let mmio_window = Arc::new(PciMmioWindow::new(PCIE_MMIO_BASE, all_pci_devices));
        bus.register(PCIE_ECAM_BASE, PCIE_ECAM_SIZE, ecam);
        bus.register(PCIE_MMIO_BASE, PCIE_MMIO_WINDOW_SIZE, mmio_window);

        let vcpu_count = config.cpus.max(1) as usize;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let control = Arc::new(LiveControl::new(vcpu_count, Arc::clone(&shutdown_flag)));
        let aux_disk_path = config.aux_disk.clone();

        let balloon_pair = balloon_backend
            .as_ref()
            .zip(balloon_dev.as_ref())
            .map(|(b, d)| (Arc::clone(b), Arc::clone(d)));
        let reclaim = MemoryReclaimCoordinator::new(
            config.profile,
            memory.ram.size(),
            &config.memory_reclaim,
            has_parent_snapshot,
            restored_hvc_observed,
            balloon_pair,
        );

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
            root_blk_backend,
            net_backend,
            net_dev,
            balloon_backend,
            balloon_dev,
            reclaim,
            input_kbd,
            input_ptr,
            root_disk,
            aux_disk: aux_disk_for_machine,
            aux_disk_path,
            data_disks,
            virtio_fs,
            mount_slots_meta,
            pci_devices,
            xhci,
            snd_backend,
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

    /// Pump ready virtual UVC camera NV12 frames into the guest xHCI Bulk IN ring.
    pub fn pump_camera(&self) -> usize {
        self.xhci.as_ref().map(|x| x.pump_frames()).unwrap_or(0)
    }

    /// Return the native Apple Virtual Platform HID Trackpad handle when attached (`macos-gui`).
    pub fn input_trackpad(&self) -> Option<&VirtioInputHandle> {
        self.input_kbd.as_ref().filter(|h| h.has_avp_trackpad())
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
}
