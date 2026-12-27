//! Core MMIO bus, IRQ sink, and guest physical memory traits for `nai-devices`.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Guest physical memory access interface passed to DMA-capable devices (`bdif`, `virtio-*`, `aes`).
pub trait GuestMemory: Send + Sync {
    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()>;
    fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()>;

    /// Optional zero-copy host virtual address translation for a contiguous guest physical range.
    ///
    /// SAFETY: Callers MUST treat the returned pointer as raw guest RAM subject to concurrent vCPU
    /// access (use raw pointers with OS syscalls such as `pread`/`pwrite`, never construct Rust
    /// `&[u8]`/`&mut [u8]` references to it).
    fn translate_hva(&self, _gpa: u64, _len: usize) -> Option<*mut u8> {
        None
    }

    fn read_u16(&self, gpa: u64) -> Result<u16> {
        let mut b = [0u8; 2];
        self.read_bytes(gpa, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&self, gpa: u64) -> Result<u32> {
        let mut b = [0u8; 4];
        self.read_bytes(gpa, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&self, gpa: u64) -> Result<u64> {
        let mut b = [0u8; 8];
        self.read_bytes(gpa, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn write_u16(&self, gpa: u64, v: u16) -> Result<()> {
        self.write_bytes(gpa, &v.to_le_bytes())
    }

    fn write_u32(&self, gpa: u64, v: u32) -> Result<()> {
        self.write_bytes(gpa, &v.to_le_bytes())
    }

    fn write_u64(&self, gpa: u64, v: u64) -> Result<()> {
        self.write_bytes(gpa, &v.to_le_bytes())
    }
}

/// Interrupt injection sink backed by HVF native GICv3.
pub trait IrqSink: Send + Sync {
    /// Assert/deassert a Shared Peripheral Interrupt (SPI intid >= 32).
    fn set_spi(&self, intid: u32, level: bool);
    /// Inject a Message Signaled Interrupt.
    fn send_msi(&self, address: u64, intid: u32);
}

/// No-op IRQ sink useful for unit testing.
pub struct NullIrqSink;
impl IrqSink for NullIrqSink {
    fn set_spi(&self, _intid: u32, _level: bool) {}
    fn send_msi(&self, _address: u64, _intid: u32) {}
}

/// Pluggable host physical memory discard/reuse sink for `virtio-balloon`.
pub trait MemoryDiscardSink: Send + Sync {
    /// Discard a batch of 16 KiB-aligned guest `(gpa, len)` ranges, returning reclaimed private bytes.
    fn discard_guest_batch(&self, ranges: &mut Vec<(u64, u64)>) -> u64;
    /// Notify the host that deflated 16 KiB anonymous guest pages are back in use (`MADV_FREE_REUSE`).
    fn reuse_guest_pages(&self, _gpas_16k: &[u64]) {}
}

/// Negotiated VirtIO-Net offload capabilities reported to `nai-net` on `DRIVER_OK` or snapshot restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetOffloadCaps {
    /// Guest negotiated `VIRTIO_NET_F_CSUM` (TX frames may arrive with `VIRTIO_NET_HDR_F_NEEDS_CSUM`).
    pub csum: bool,
    /// Guest negotiated `VIRTIO_NET_F_GUEST_CSUM` (RX frames may be sent with `VIRTIO_NET_HDR_F_NEEDS_CSUM`).
    pub guest_csum: bool,
    /// Effective virtual link L3 MTU negotiated via `VIRTIO_NET_F_MTU` (default 1500).
    pub mtu: u16,
    /// Guest negotiated `VIRTIO_NET_F_GUEST_TSO4` (RX supports `VIRTIO_NET_HDR_GSO_TCPV4` super-frames).
    pub guest_tso4: bool,
    /// Guest negotiated `VIRTIO_NET_F_HOST_TSO4` (TX may deliver `VIRTIO_NET_HDR_GSO_TCPV4` super-frames).
    pub host_tso4: bool,
}

impl Default for NetOffloadCaps {
    fn default() -> Self {
        Self {
            csum: false,
            guest_csum: false,
            mtu: 1500,
            guest_tso4: false,
            host_tso4: false,
        }
    }
}

/// Pluggable Ethernet frame channel between `VirtioNet` and `nai-net`'s userspace network engine.
pub trait NetFrameChannel: Send + Sync {
    /// Guest transmitted an Ethernet frame (without virtio_net_hdr).
    fn send_from_guest(&self, frame: &[u8]);
    /// Guest transmitted an Ethernet frame together with its 12-byte `virtio_net_hdr_v1`.
    fn send_from_guest_with_hdr(&self, _hdr: [u8; 12], frame: &[u8]) {
        self.send_from_guest(frame);
    }
    /// Poll for an inbound Ethernet frame destined for the guest (without virtio_net_hdr).
    fn recv_for_guest(&self) -> Option<Vec<u8>>;
    /// Poll for an inbound Ethernet frame together with its 12-byte `virtio_net_hdr_v1`.
    fn recv_for_guest_with_hdr(&self) -> Option<([u8; 12], Vec<u8>)> {
        self.recv_for_guest().map(|frame| ([0u8; 12], frame))
    }
    /// Block until at least one inbound frame is ready for the guest, `timeout` elapses,
    /// or `notify_shutdown()` is called.
    fn wait_for_guest(&self, timeout: std::time::Duration) {
        std::thread::sleep(timeout.min(std::time::Duration::from_micros(500)));
    }
    /// Wake any thread blocked in `wait_for_guest()` during VM shutdown.
    fn notify_shutdown(&self) {}
    /// Notify the network engine of the VirtIO-Net offload features negotiated by the guest.
    fn on_negotiated_offloads(&self, _caps: NetOffloadCaps) {}
    /// Current monotonic inbound ephemeral source-port cursor (host NAT -> guest TCP).
    /// Persisted in `vmstate.bin` so COW-forked VMs never collide with guest `TIME_WAIT` sockets.
    fn next_ephemeral_port(&self) -> Option<u16> {
        None
    }
    /// Restore the inbound ephemeral source-port cursor from `vmstate.bin` on snapshot restore.
    fn set_next_ephemeral_port(&self, _port: u16) {}
}

/// Memory-mapped I/O device interface.
pub trait MmioDevice: Send + Sync {
    fn name(&self) -> &'static str;
    fn read(&self, offset: u64, size: u8) -> u64;
    fn write(&self, offset: u64, size: u8, value: u64);
}

/// Registered MMIO region on the machine bus.
pub struct MmioEntry {
    pub base: u64,
    pub size: u64,
    pub device: Arc<dyn MmioDevice>,
}

/// Simple sorted MMIO address dispatcher.
#[derive(Default)]
pub struct MmioBus {
    entries: Vec<MmioEntry>,
}

impl MmioBus {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn register(&mut self, base: u64, size: u64, device: Arc<dyn MmioDevice>) {
        self.entries.push(MmioEntry { base, size, device });
        self.entries.sort_by_key(|e| e.base);
    }

    pub fn find(&self, gpa: u64) -> Option<(&Arc<dyn MmioDevice>, u64)> {
        for e in &self.entries {
            if gpa >= e.base && gpa < e.base + e.size {
                return Some((&e.device, gpa - e.base));
            }
        }
        None
    }

    pub fn read(&self, gpa: u64, size: u8) -> u64 {
        if let Some((dev, off)) = self.find(gpa) {
            dev.read(off, size)
        } else {
            tracing::trace!(
                gpa = format_args!("0x{gpa:016x}"),
                size,
                "unmapped MMIO read"
            );
            0
        }
    }

    pub fn write(&self, gpa: u64, size: u8, value: u64) {
        if let Some((dev, off)) = self.find(gpa) {
            dev.write(off, size, value);
        } else {
            tracing::trace!(
                gpa = format_args!("0x{gpa:016x}"),
                size,
                value = format_args!("0x{value:x}"),
                "unmapped MMIO write"
            );
        }
    }
}

/// Serialized Apple ParavirtualizedGraphics state (`PGDevice` + `PGIOSurfaceHostDevice`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GpuSnapshotState {
    pub pg_device_state: Vec<u8>,
    pub iosurface_state: Vec<u8>,
    pub display_width: u32,
    pub display_height: u32,
    #[serde(default)]
    pub display_hidpi: bool,
    /// Display backing scale factor (0 = infer from `display_hidpi`, 1..=3 = explicit scale).
    #[serde(default)]
    pub display_scale: u32,
}

impl GpuSnapshotState {
    /// Effective display scale factor (1..=3), preserving compatibility with snapshots that only set `display_hidpi`.
    pub fn effective_display_scale(&self) -> u32 {
        if self.display_scale >= 1 {
            self.display_scale.clamp(1, 3)
        } else if self.display_hidpi {
            2
        } else {
            1
        }
    }
}

/// Immutable bus assignment. Guest BAR writes are saved separately in the device state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PciSlot {
    pub id: String,
    pub dev_index: u8,
    pub vendor_device: u32,
    pub reset_bar0: u64,
    pub bar0_size: u64,
    pub spi: u32,
    pub msix_vectors: usize,
    pub state_version: u32,
}

impl PciSlot {
    pub fn capture(id: &str, dev: &dyn crate::PciDevice, spi: u32) -> Self {
        Self {
            id: id.to_owned(),
            dev_index: dev.dev_index(),
            vendor_device: dev.config_read(0, 4) as u32,
            reset_bar0: dev.current_bar0_base(),
            bar0_size: dev.bar0_size(),
            spi,
            msix_vectors: dev.msix_vectors(),
            state_version: 1,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MachineState {
    NaiVirtArm64V1,
    VmappleV1 {
        rtc: i64,
        aes: crate::aes::AesState,
        pvg: Option<GpuSnapshotState>,
    },
}

/// Aggregate deterministic device state serialized into `vmstate.bin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceStates {
    pub pci_slots: Vec<PciSlot>,
    pub audio: Option<crate::virtio::PcmStreamState>,
    pub pl011: Option<crate::platform::Pl011State>,
    pub machine: MachineState,
    pub virtio_queues: Vec<crate::virtio::VirtioPciSnapshot>,
    #[serde(default)]
    pub virtio_fs: Vec<crate::virtio_fs::VirtioFsSnapshot>,
    #[serde(default)]
    pub xhci: Option<crate::usb::XhciSnapshot>,
    #[serde(default)]
    pub balloon: Option<crate::virtio::VirtioBalloonSnapshot>,
    /// Whether custom naiOS XNU `hvc #0x4e42` was observed before snapshotting
    /// (preserves `Auto` -> `Hvc` arbitration across COW forks).
    #[serde(default)]
    pub hvc_observed: bool,
}
