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
        ctx: &MachineContext<'_>,
        add_virtio: &mut machine::AddVirtio<'_>,
    ) -> Result<machine::Console> {
        let scale = if ctx.config.devices.hidpi() { 2 } else { 1 };
        let (logical_w, logical_h) = ctx.config.devices.display_size();
        let (phys_w, phys_h) =
            nai_gpu::logical_to_physical_dims_scaled(logical_w, logical_h, scale);
        let ptr_backend = Arc::new(VirtioInputBackend::new(VirtioInputKind::Tablet));
        let ptr_dev = add_virtio("pointer", ptr_backend.clone());
        let serial_hid = SerialHidFallback::new(Arc::clone(ctx.uart), phys_w, phys_h);
        let kbd_backend = Arc::new(VirtioInputBackend::new(VirtioInputKind::Keyboard));
        let kbd_dev = add_virtio("keyboard", kbd_backend.clone());
        tracing::info!(
                    kbd_slot = kbd_dev.dev_index,
                    ptr_slot = ptr_dev.dev_index,
                    "registered standard virtio-input keyboard and tablet (0x1af4:0x1052) with PDSerialHID fallback for DirectKernel GUI"
                );
        let (input_kbd, input_ptr) = (
            Some(
                VirtioInputHandle::new(kbd_backend, kbd_dev)
                    .with_serial_hid(Arc::clone(&serial_hid)),
            ),
            Some(VirtioInputHandle::new(ptr_backend, ptr_dev).with_serial_hid(serial_hid)),
        );
        let ring = SoftwareDisplayRing::new(phys_w, phys_h, scale)
            .context("initialize SoftwareDisplayRing for DirectKernel GUI")?;
        let enable_virtio_gpu = ctx.config.devices.virtio_gpu_2d();
        let (virtio_gpu, virtio_gpu_pci) = if enable_virtio_gpu {
            let sink = display::RingGpuSink::new(Arc::clone(&ring));
            let vgpu_backend = Arc::new(VirtioGpuBackend::new(phys_w, phys_h, sink));
            let vgpu_dev = add_virtio("display", vgpu_backend.clone());
            (Some(vgpu_backend), Some(vgpu_dev))
        } else {
            (None, None)
        };

        // Reserve linear boot framebuffer at top of guest RAM (below 16 KiB `/pram`).
        let row_bytes = phys_w.saturating_mul(4);
        let fb_bytes = macho::align_up_16k((row_bytes as u64).saturating_mul(phys_h as u64));
        let ram_end = ctx.memory.ram.guest_base() + ctx.memory.ram.size();
        let fb_pa = (ram_end
            .saturating_sub(boot::DIRECT_KERNEL_PRAM_SIZE)
            .saturating_sub(fb_bytes))
            & !(16384 - 1);
        let boot_video = BootVideoConfig {
            base_pa: fb_pa,
            width: phys_w,
            height: phys_h,
            row_bytes,
            depth: 32,
        };
        tracing::info!(
            virtio_gpu_slot = virtio_gpu_pci.as_ref().map(|d| d.dev_index),
            mode = if enable_virtio_gpu {
                "virtio-gpu+linear"
            } else {
                "linear-gop"
            },
            width = phys_w,
            height = phys_h,
            fb_pa = format_args!("{fb_pa:#x}"),
            "registered DirectKernel GUI display"
        );
        let display = Some(DisplayBackend::DirectKernel(Arc::new(
            DirectKernelDisplay {
                ring,
                virtio_gpu,
                virtio_gpu_pci,
                boot_video,
            },
        )));
        Ok(machine::Console {
            input_kbd,
            input_ptr,
            display,
        })
    }
    fn boot(vm: &VmMachine<Self>) -> Result<BootHandover> {
        vm.boot_direct_kernel()
    }
}
