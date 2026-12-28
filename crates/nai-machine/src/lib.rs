//! ARM64 NaiVirt and Vmapple builders with a shared multi-vCPU HVF execution engine
//! (with `ISV=0` MMIO decoding, PSCI PAC inheritance, and live pause/snapshot/resume barrier).

pub mod adt;
#[cfg(feature = "apfs-ring")]
pub mod apfs_ring;
mod boot;
pub mod display;
mod machine;
pub mod macho;
mod memory;
mod naivirt;
pub use machine::{Machine, MachineContext, MemoryLayout};
pub use naivirt::NaiVirt;
pub use vmapple::Vmapple;
pub mod reclaim;
mod snapshot;
mod vcpu;
mod vcpu_sched;
mod vmapple;

pub use boot::{
    encode_xnu_boot_args, encode_xnu_boot_args_with_video, BootHandover, XNU_BOOT_ARGS_SIZE,
};
pub use display::{BootVideoConfig, DirectKernelDisplay, DisplayBackend, DisplayViewerGuardHandle};
pub use memory::{LiveControl, MachineMemory};
pub use reclaim::{HostPressureLevel, MemoryReclaimCoordinator};

use anyhow::{ensure, Context, Result};
use memory::{HvfIrqSink, HvfMemoryDiscardSink, SecondaryStart};
use nai_devices::bus::{MachineState, PciSlot};
use nai_devices::{
    AppleBlkVariant, AvpHidKeyboardBackend, DeviceStates, GicV2m, IrqSink, MemoryDiscardSink,
    MmioBus, NetFrameChannel, PciDevice, PciEcam, PciMmioWindow, Pl011Uart, Pl031Rtc, PvPanic,
    SerialHidFallback, VirtioBalloonBackend, VirtioBlkBackend, VirtioFsBackend, VirtioGpuBackend,
    VirtioInputBackend, VirtioInputHandle, VirtioInputKind, VirtioNetBackend, VirtioPciDevice,
    VirtioSndBackend, VirtioVsockBackend, XhciPciDevice, XHCI_BAR0_SIZE,
};
use nai_gpu::{GpuDisplayStats, ParavirtGpuSubsystem, SoftwareDisplayRing};
use nai_hvf::{GicConfig, HvfVm, VcpuState};
use nai_protocol::{
    DiskMountSpec, FsCacheMode, FsXattrMode, LaunchConfig, MountSlotKind, SnapshotMountSlot,
};
use nai_snapshot::CanonicalMemory;
use nai_storage::BlockBackend;
use parking_lot::{Condvar, Mutex};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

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

/// Complete ARM64 virtual machine instance inside `nai-vmm`.
pub struct VmMachine<M: Machine> {
    pub config: LaunchConfig,
    pub vm: Arc<HvfVm>,
    pub memory: Arc<MachineMemory>,
    pub bus: Arc<MmioBus>,
    pub uart: Arc<Pl011Uart>,
    board: M,
    operation: Mutex<()>,
    pub display: Option<DisplayBackend>,
    pub pvpanic: Arc<PvPanic>,
    pub vsock: Arc<VirtioVsockBackend>,
    pub root_blk_backend: Arc<VirtioBlkBackend>,
    pub net_backend: Option<Arc<VirtioNetBackend>>,
    net_dev: Option<Arc<VirtioPciDevice>>,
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
    pci_slots: Vec<PciSlot>,
    pub pci_devices: Vec<Arc<VirtioPciDevice>>,
    pub xhci: Option<Arc<XhciPciDevice>>,
    pub snd_backend: Option<Arc<VirtioSndBackend>>,
    pub shutdown_flag: Arc<AtomicBool>,
    pub control: Arc<LiveControl>,
    vcpu_states: Arc<Mutex<Vec<Option<VcpuState>>>>,
    secondary_starts: Arc<(Mutex<Vec<Option<SecondaryStart>>>, Condvar)>,
}

impl<M: Machine> VmMachine<M> {
    /// Build an ARM64 machine using the supplied `CanonicalMemory`, block devices,
    /// userspace `smoltcp` network channel, and optional extra mount attachments.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        config: LaunchConfig,
        ram: CanonicalMemory,
        root_disk: Arc<dyn BlockBackend>,
        aux_disk: Option<Arc<dyn BlockBackend>>,
        net_channel: Arc<dyn NetFrameChannel>,
        serial_sink: Option<Box<dyn Write + Send>>,
        restored_devices: Option<&DeviceStates>,
        attachments: MachineAttachments,
    ) -> Result<Self> {
        config.validate_bindings().map_err(anyhow::Error::msg)?;
        config
            .vm
            .devices
            .validate_for_machine(M::KIND)
            .map_err(anyhow::Error::msg)?;
        let layout = M::LAYOUT;
        ensure!(
            config.vm.machine.machine_type() == M::KIND,
            "machine type mismatch"
        );
        ensure!(
            ram.guest_base() == layout.ram_base,
            "RAM base does not match machine"
        );
        tracing::info!(machine=?M::KIND, ram_base=layout.ram_base, ram_size=ram.size(), "machine memory layout");
        let has_parent_snapshot = config.restore_from().is_some();
        ensure!(
            has_parent_snapshot == restored_devices.is_some(),
            "launch source and saved devices disagree"
        );
        let attach_balloon = config
            .runtime
            .memory_reclaim
            .mode
            .attaches_balloon_on_cold_boot();
        if let Some(devices) = restored_devices {
            ensure!(
                devices.balloon.is_some() == attach_balloon,
                "snapshot balloon topology mismatch"
            );
        }
        let restored_hvc_observed = restored_devices
            .is_some_and(|d| d.hvc_observed || d.balloon.as_ref().is_some_and(|b| b.hvc_observed));
        let mut hvf_vm = HvfVm::create().context("hv_vm_create")?;
        hvf_vm
            .init_gic(GicConfig {
                distributor_base: layout.gic_dist,
                redistributor_base: layout.gic_redist,
                msi_region_base: Some(layout.msi),
                msi_intid_base: layout.msi_spi_offset + 32,
                msi_intid_count: layout.msi_count,
            })
            .context("init native HVF GICv3")?;
        let vm = Arc::new(hvf_vm);

        let effective_dax = match config.runtime.dax_mode {
            nai_protocol::DaxMode::Disabled => None,
            nai_protocol::DaxMode::Auto => config.runtime.dax_file.clone().or_else(|| {
                std::env::var_os("NAIOS_DAX_FILE")
                    .filter(|p| !p.is_empty())
                    .map(std::path::PathBuf::from)
            }),
        };

        let memory = Arc::new(MachineMemory::new_with_options(
            ram,
            effective_dax.as_deref(),
            layout.dax,
            M::REGIONS,
        )?);
        memory.map_into_vm(&vm)?;

        let irq: Arc<dyn IrqSink> = Arc::new(HvfIrqSink {
            vm: Arc::clone(&vm),
        });

        let mut bus = MmioBus::new();

        // Shared ARM64 platform devices
        let uart = Arc::new(Pl011Uart::new(
            Arc::clone(&irq),
            layout.uart_intid,
            serial_sink,
        ));
        let pl031 = Arc::new(Pl031Rtc::new());
        let pvpanic = Arc::new(PvPanic::new());
        let gicv2m = Arc::new(GicV2m::new(
            layout.msi,
            layout.msi_spi_offset,
            layout.msi_count,
            Arc::clone(&irq),
        ));
        bus.register(layout.msi, layout.msi_size, gicv2m);
        bus.register(layout.uart, layout.uart_size, uart.clone());
        bus.register(layout.rtc, layout.rtc_size, pl031);
        bus.register(layout.pvpanic, layout.pvpanic_size, pvpanic.clone());
        let aux_disk_for_machine = aux_disk.clone();
        let mut board = MachineContext {
            uart: &uart,
            config: &config.vm,
            bus: &mut bus,
            memory: &memory,
            irq: &irq,
            root_disk: &root_disk,
            aux_disk: aux_disk.clone(),
        };
        let hardware = M::build(&mut board, restored_devices.map(|d| &d.machine))?;
        // PCIe Virtio devices (ascending slots 1..N, dynamic BAR0 routed via PciMmioWindow).
        let mut pci_devices: Vec<Arc<VirtioPciDevice>> = Vec::new();
        let mut pci_slots = Vec::new();
        let mut next_bar = layout.pci_mmio;
        let mut next_dev: u8 = 1;

        let mut add_virtio =
            |id: &str, backend: Arc<dyn nai_devices::VirtioBackend>| -> Arc<VirtioPciDevice> {
                // Route each slot to the machine’s legacy PCI interrupt range
                // across the 16 non-overlapping legacy PCIe SPIs `0x40..0x4f` (before MSI base `0x50`).
                let spi = layout.pci_intid + ((next_dev as u32) & 0x0f);
                let dev = Arc::new(VirtioPciDevice::new(
                    next_dev,
                    next_bar,
                    backend,
                    memory.clone(),
                    Arc::clone(&irq),
                    spi,
                ));
                pci_slots.push(PciSlot::capture(id, dev.as_ref(), spi));
                pci_devices.push(dev.clone());
                next_bar += VirtioPciDevice::BAR0_SIZE;
                next_dev += 1;
                dev
            };

        let root_blk_backend = M::attach_disks(&board, &mut add_virtio);
        add_virtio("root", root_blk_backend.clone());

        // 3. virtio-net (NO VIRTIO_NET_F_CTRL_VQ!)
        let (net_backend, net_dev) = if let Some(nic) = config.vm.network_interfaces.first() {
            let backend = Arc::new(VirtioNetBackend::new(nic.mac(), net_channel));
            let dev = add_virtio(&format!("net:{}", nic.id), backend.clone());
            (Some(backend), Some(dev))
        } else {
            (None, None)
        };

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
            let dev = add_virtio("balloon", backend.clone());
            tracing::info!(
                balloon_slot = dev.dev_index,
                mode = config.runtime.memory_reclaim.mode.as_str(),
                "registered 2-queue virtio-balloon (0x1af4:0x1045)"
            );
            (Some(backend), Some(dev))
        } else {
            (None, None)
        };

        // 4b. Standard 4-queue virtio-snd audio device (0x1af4:0x1059, Subsystem 0x0019)
        //     for macOS `AppleVirtIOSound` + host A/V MP4 recording.
        let snd_backend = if let Some(audio) = config.vm.devices.get(nai_protocol::Device::Audio) {
            let backend = Arc::new(VirtioSndBackend::with_directions(
                audio.input.unwrap_or(false),
                audio.output.unwrap_or(true),
            )?);
            let dev = add_virtio("audio", backend.clone());
            backend.bind(&dev)?;
            tracing::info!(
                snd_slot = dev.dev_index,
                "registered 4-queue virtio-snd audio device (0x1af4:0x1059)"
            );
            Some(backend)
        } else {
            None
        };

        let machine::Console {
            input_kbd,
            input_ptr,
            display,
        } = if config.vm.devices.display() {
            hardware.attach_console(&board, &mut add_virtio)?
        } else {
            machine::Console::default()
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
                    let dev = add_virtio(&format!("disk:{serial}"), blk_backend);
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
                    let dev = add_virtio(&format!("fs:{tag}"), fs_backend.clone());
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

        // 5b. Virtual PCIe xHCI USB 3.0 controller + UVC 1.1 Bulk IN camera.
        //     Starts with Port 1 disconnected (0 idle overhead, 0 dirty pages) until a camera
        //     source is attached via CLI `--camera` or live `camera_attach` RPC.
        let xhci = if config.vm.devices.has(nai_protocol::Device::Camera) {
            let align = XHCI_BAR0_SIZE - 1;
            next_bar = (next_bar + align) & !align;
            let spi = layout.pci_intid + ((next_dev as u32) & 0x0f);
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
            pci_slots.push(PciSlot::capture("xhci", dev.as_ref(), spi));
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

        ensure!(
            all_pci_devices.len() <= 31,
            "PCI bus 0 exceeds 31 device slots"
        );
        // Check the machine's GICv2m vector pool.
        let total_msix: usize = all_pci_devices.iter().map(|d| d.msix_vectors()).sum();
        ensure!(
            total_msix <= layout.msi_count as usize,
            "PCIe MSI-X vector budget exceeded: {} vectors requested across {} devices (max {})",
            total_msix,
            all_pci_devices.len(),
            layout.msi_count
        );

        // 6. vsock kept internal unless enabled
        let vsock = Arc::new(VirtioVsockBackend::new(3));

        let ecam = Arc::new(PciEcam::new(all_pci_devices.clone()));
        let mmio_window = Arc::new(PciMmioWindow::new(layout.pci_mmio, all_pci_devices));
        bus.register(layout.ecam, layout.ecam_size, ecam);
        bus.register(layout.pci_mmio, layout.pci_mmio_size, mmio_window);

        let vcpu_count = config.vm.cpus.max(1) as usize;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let control = Arc::new(LiveControl::new(vcpu_count, Arc::clone(&shutdown_flag)));
        let aux_disk_path = config.vm.machine.aux_disk().cloned();

        let balloon_pair = balloon_backend
            .as_ref()
            .zip(balloon_dev.as_ref())
            .map(|(b, d)| (Arc::clone(b), Arc::clone(d)));
        let reclaim = MemoryReclaimCoordinator::new(
            config.vm.devices.display(),
            memory.ram.size(),
            &config.runtime.memory_reclaim,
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
            board: hardware,
            operation: Mutex::new(()),
            display,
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
            pci_slots,
            pci_devices,
            xhci,
            snd_backend,
            shutdown_flag,
            control,
            vcpu_states: Arc::new(Mutex::new(vec![None; vcpu_count])),
            secondary_starts: Arc::new((Mutex::new(vec![None; vcpu_count]), Condvar::new())),
        })
    }

    /// Pump incoming host->guest Ethernet frames from `smoltcp` into `virtio-net` RX ring.
    pub fn pump_net_rx(&self) -> usize {
        self.net_dev.as_ref().map_or(0, |dev| dev.pump_rx())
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

    /// Capture the current virtual display frame as a PNG file.
    pub fn capture_screenshot_png(&self, path: &Path) -> Result<(u32, u32)> {
        let display = self
            .display
            .as_ref()
            .context("screenshot requires a display")?;
        display.capture_screenshot_png(&self.memory.ram, path)
    }

    /// Pump linear boot framebuffer to live viewers when DirectKernel GUI is still on boot FB.
    pub fn pump_display(&self) -> bool {
        self.display
            .as_ref()
            .is_some_and(|d| d.pump_linear_fb_if_viewed(&self.memory.ram))
    }

    /// Return current virtual display dimensions and frame counters (`None` for `macos-headless`).
    pub fn display_stats(&self) -> Option<GpuDisplayStats> {
        self.display.as_ref().map(|d| d.stats())
    }
}
