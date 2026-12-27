//! Minimal PCIe xHCI 1.0 Host Controller (`XhciPciDevice`) with 1 USB 3.0 Root Hub Port
//! wired to our virtual `UvcCamera`.
//!
//! Matches stock macOS `AppleUSBXHCIPCI.kext` via PCI Class `0x0C0330` (xHCI),
//! exposes MSI-X (2 vectors) + PCIe Endpoint Capability + `SBRN = 0x30`,
//! and provides a mandatory USB 3.0 Supported Protocol Extended Capability at BAR0 `+0x0800`.

use crate::bus::{GuestMemory, IrqSink, MmioDevice};
use crate::usb::uvc::{
    CameraSourceSpec, CameraStatus, ControlResult, UsbSetupPacket, UvcCamera, UVC_BULK_IN_DCI,
};
use crate::virtio::PciDevice;
use anyhow::Result;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub const XHCI_BAR0_SIZE: u64 = 0x1_0000; // 64 KiB
                                          // macOS AppleUSBXHCI::start requires >= 3 interrupters; expose 4.
const XHCI_MSIX_VECTORS: usize = 4;
const XHCI_MAX_SLOTS: usize = 8;
const XHCI_MAX_DCI: usize = 32;

// BAR0 region offsets
const CAP_LEN: u64 = 0x0040;
const OP_BASE: u64 = CAP_LEN;
const XECP_BASE: u64 = 0x0800; // Extended Capabilities (xECP = 0x0200 dwords)
const RTS_BASE: u64 = 0x1000; // Runtime Registers
const DB_BASE: u64 = 0x2000; // Doorbell Array
const MSIX_TABLE_OFFSET: u64 = 0x8000;
const MSIX_PBA_OFFSET: u64 = 0x9000;

// PCI capability offsets (strictly ascending as required by macOS IOPCIFamily)
const PCI_CAP_MSIX_OFF: usize = 0x40; // 12 bytes
const PCI_CAP_PCIE_OFF: usize = 0x50; // 36 bytes

// USBCMD bits
const USBCMD_RS: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBCMD_INTE: u32 = 1 << 2;

// USBSTS bits
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_HSE: u32 = 1 << 2;
const USBSTS_EINT: u32 = 1 << 3;
const USBSTS_PCD: u32 = 1 << 4;
const USBSTS_SRE: u32 = 1 << 10;

// PORTSC bits
const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_PLS_SHIFT: u32 = 5;
const PORTSC_PLS_MASK: u32 = 0xF << PORTSC_PLS_SHIFT;
const PORTSC_PP: u32 = 1 << 9;
const PORTSC_SPEED_SHIFT: u32 = 10;
const PORTSC_SPEED_SS: u32 = 4 << PORTSC_SPEED_SHIFT; // SuperSpeed (5 Gbps)
const PORTSC_LWS: u32 = 1 << 16;
const PORTSC_CSC: u32 = 1 << 17;
const PORTSC_PEC: u32 = 1 << 18;
const PORTSC_WRC: u32 = 1 << 19;
const PORTSC_OCC: u32 = 1 << 20;
const PORTSC_PRC: u32 = 1 << 21;
const PORTSC_PLC: u32 = 1 << 22;
const PORTSC_CEC: u32 = 1 << 23;
const PORTSC_WPR: u32 = 1 << 31;
const PORTSC_RW1C_MASK: u32 =
    PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;

const PLS_U0: u32 = 0;
const PLS_RX_DETECT: u32 = 5;

// TRB types
const TRB_NORMAL: u32 = 1;
const TRB_SETUP_STAGE: u32 = 2;
const TRB_DATA_STAGE: u32 = 3;
const TRB_STATUS_STAGE: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_EVENT_DATA: u32 = 7;
const TRB_NOOP_TRANSFER: u32 = 8;

const TRB_CMD_ENABLE_SLOT: u32 = 9;
const TRB_CMD_DISABLE_SLOT: u32 = 10;
const TRB_CMD_ADDRESS_DEVICE: u32 = 11;
const TRB_CMD_CONFIGURE_EP: u32 = 12;
const TRB_CMD_EVALUATE_CTX: u32 = 13;
const TRB_CMD_RESET_EP: u32 = 14;
const TRB_CMD_STOP_EP: u32 = 15;
const TRB_CMD_SET_TR_DEQUEUE: u32 = 16;
const TRB_CMD_RESET_DEVICE: u32 = 17;
const TRB_CMD_NOOP: u32 = 23;

const TRB_EVT_TRANSFER: u32 = 32;
const TRB_EVT_CMD_COMPLETION: u32 = 33;
const TRB_EVT_PORT_STATUS_CHANGE: u32 = 34;

// Completion codes
const CC_SUCCESS: u8 = 1;
const CC_STALL_ERROR: u8 = 6;
const CC_NO_SLOTS_ERROR: u8 = 9;
const CC_SLOT_NOT_ENABLED: u8 = 11;
const CC_SHORT_PACKET: u8 = 13;
const CC_CONTEXT_STATE_ERROR: u8 = 19;

// Slot / Endpoint states
const EP_STATE_DISABLED: u32 = 0;
const EP_STATE_RUNNING: u32 = 1;
const EP_STATE_STOPPED: u32 = 3;

const SLOT_STATE_DEFAULT: u32 = 1;
const SLOT_STATE_ADDRESSED: u32 = 2;
const SLOT_STATE_CONFIGURED: u32 = 3;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct MsixEntry {
    addr: u64,
    data: u32,
    vector_ctrl: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct Trb {
    param: u64,
    status: u32,
    control: u32,
}

impl Trb {
    fn read_from(mem: &dyn GuestMemory, gpa: u64) -> Result<Self> {
        let mut buf = [0u8; 16];
        mem.read_bytes(gpa, &mut buf)?;
        Ok(Self {
            param: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            status: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            control: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
        })
    }

    fn write_to(&self, mem: &dyn GuestMemory, gpa: u64) -> Result<()> {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&self.param.to_le_bytes());
        buf[8..12].copy_from_slice(&self.status.to_le_bytes());
        buf[12..16].copy_from_slice(&self.control.to_le_bytes());
        mem.write_bytes(gpa, &buf)
    }

    fn cycle(&self) -> bool {
        (self.control & 1) != 0
    }

    fn trb_type(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    fn toggle_cycle(&self) -> bool {
        (self.control & (1 << 1)) != 0
    }

    fn isp(&self) -> bool {
        (self.control & (1 << 2)) != 0
    }

    fn chain(&self) -> bool {
        (self.control & (1 << 4)) != 0
    }

    fn ioc(&self) -> bool {
        (self.control & (1 << 5)) != 0
    }

    fn idt(&self) -> bool {
        (self.control & (1 << 6)) != 0
    }

    fn transfer_len(&self) -> usize {
        (self.status & 0x1_FFFF) as usize
    }

    fn interrupter_target(&self) -> usize {
        ((self.status >> 22) & 0x3FF) as usize
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EpRingState {
    enabled: bool,
    state: u32,
    dequeue_ptr: u64,
    dcs: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SlotState {
    enabled: bool,
    addressed: bool,
    endpoints: Vec<EpRingState>,
}

impl SlotState {
    fn new_empty() -> Self {
        Self {
            enabled: false,
            addressed: false,
            endpoints: vec![EpRingState::default(); XHCI_MAX_DCI],
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InterrupterState {
    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    // Producer tracking inside ERST
    seg_index: u32,
    trb_index: u32,
    pcs: bool,
}

/// Serializable snapshot state of `XhciPciDevice` stored inside `DeviceStates`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct XhciSnapshot {
    pub dev_index: u8,
    pub pci_command: u16,
    pub bar0: u64,
    pub msix_ctrl: u16,
    msix_table: Vec<MsixEntry>,
    pub usbcmd: u32,
    pub usbsts: u32,
    pub dnctrl: u32,
    pub crcr: u64,
    pub cmd_dequeue: u64,
    pub cmd_ccs: bool,
    pub dcbaap: u64,
    pub config: u32,
    pub portsc: u32,
    pub portpmsc: u32,
    #[serde(default)]
    intrs: Vec<InterrupterState>,
    slots: Vec<SlotState>,
}

struct PendingControl {
    setup: UsbSetupPacket,
    data_out: Vec<u8>,
    executed: bool,
    stalled: bool,
}

struct XhciInner {
    // PCIe config space
    pci_command: u16,
    bar0: u64,
    bar0_probe_lo: bool,
    bar0_probe_hi: bool,
    msix_ctrl: u16,
    msix_table: [MsixEntry; XHCI_MSIX_VECTORS],

    // xHCI Operational registers
    usbcmd: u32,
    usbsts: u32,
    dnctrl: u32,
    crcr: u64,
    cmd_dequeue: u64,
    cmd_ccs: bool,
    dcbaap: u64,
    config: u32,
    portsc: u32,
    portpmsc: u32,

    // Runtime Interrupters (0..XHCI_MSIX_VECTORS)
    intrs: [InterrupterState; XHCI_MSIX_VECTORS],

    // USB slots (1-indexed; slot 0 unused)
    slots: Vec<SlotState>,
    pending_ctrl: Option<PendingControl>,
    legacy_irq_asserted: bool,

    // Virtual UVC camera
    camera: UvcCamera,
    boot_instant: Instant,
}

impl XhciInner {
    fn new(bar0: u64, serial: String, product_name: String) -> Self {
        let mut s = Self {
            pci_command: 0x0006, // Memory Space + Bus Master
            bar0,
            bar0_probe_lo: false,
            bar0_probe_hi: false,
            msix_ctrl: (XHCI_MSIX_VECTORS as u16) - 1,
            msix_table: [MsixEntry::default(); XHCI_MSIX_VECTORS],
            usbcmd: 0,
            usbsts: USBSTS_HCH,
            dnctrl: 0,
            crcr: 0,
            cmd_dequeue: 0,
            cmd_ccs: true,
            dcbaap: 0,
            config: 0,
            portsc: PORTSC_PP | (PLS_RX_DETECT << PORTSC_PLS_SHIFT),
            portpmsc: 0,
            intrs: std::array::from_fn(|_| InterrupterState {
                pcs: true,
                ..Default::default()
            }),
            slots: (0..=XHCI_MAX_SLOTS)
                .map(|_| SlotState::new_empty())
                .collect(),
            pending_ctrl: None,
            legacy_irq_asserted: false,
            camera: UvcCamera::new(serial, product_name),
            boot_instant: Instant::now(),
        };
        s.sync_portsc_attached(false);
        s
    }

    fn hc_reset(&mut self) {
        self.usbcmd = 0;
        self.usbsts = USBSTS_HCH;
        self.dnctrl = 0;
        self.crcr = 0;
        self.cmd_dequeue = 0;
        self.cmd_ccs = true;
        self.dcbaap = 0;
        self.config = 0;
        self.portpmsc = 0;
        self.intrs = std::array::from_fn(|_| InterrupterState {
            pcs: true,
            ..Default::default()
        });
        for slot in &mut self.slots {
            *slot = SlotState::new_empty();
        }
        self.pending_ctrl = None;
        self.camera.reset();
        self.sync_portsc_attached(false);
    }

    fn sync_portsc_attached(&mut self, mark_change: bool) {
        if self.camera.is_attached() {
            let mut v = PORTSC_PP
                | PORTSC_CCS
                | PORTSC_PED
                | PORTSC_SPEED_SS
                | (PLS_U0 << PORTSC_PLS_SHIFT);
            if mark_change {
                v |= PORTSC_CSC;
            }
            self.portsc = v;
        } else {
            let mut v = PORTSC_PP | (PLS_RX_DETECT << PORTSC_PLS_SHIFT);
            if mark_change {
                v |= PORTSC_CSC;
            }
            self.portsc = v;
        }
    }

    fn is_running(&self) -> bool {
        (self.usbcmd & USBCMD_RS) != 0 && (self.usbsts & USBSTS_HCH) == 0
    }

    fn msix_enabled(&self) -> bool {
        (self.msix_ctrl & 0x8000) != 0 && (self.msix_ctrl & 0x4000) == 0
    }
}

/// PCIe xHCI Host Controller hosting a virtual USB 3.0 UVC 1.1 Bulk camera.
pub struct XhciPciDevice {
    pub dev_index: u8,
    pub bar0_size: u64,
    bar0_atomic: AtomicU64,
    mem: Arc<dyn GuestMemory>,
    irq: Arc<dyn IrqSink>,
    legacy_spi: u32,
    inner: Mutex<XhciInner>,
}

impl XhciPciDevice {
    pub fn new(
        dev_index: u8,
        bar0: u64,
        mem: Arc<dyn GuestMemory>,
        irq: Arc<dyn IrqSink>,
        legacy_spi: u32,
        serial: String,
    ) -> Self {
        Self {
            dev_index,
            bar0_size: XHCI_BAR0_SIZE,
            bar0_atomic: AtomicU64::new(bar0),
            mem,
            irq,
            legacy_spi,
            inner: Mutex::new(XhciInner::new(
                bar0,
                serial,
                "nai Virtual Camera".to_string(),
            )),
        }
    }

    /// Dynamically attach (or hot-swap) a virtual camera source and optional bitmap label.
    /// Emits a USB 3.0 Root Hub `Port Status Change Event` if the controller is running.
    pub fn attach_camera(
        &self,
        spec: CameraSourceSpec,
        label: Option<&str>,
    ) -> Result<CameraStatus> {
        let mut st = self.inner.lock();
        let was_attached = st.camera.is_attached();
        if was_attached {
            // Briefly disconnect so macOS re-enumerates fresh descriptors if resolution changed
            st.camera.detach();
            st.sync_portsc_attached(true);
            if st.is_running() {
                st.usbsts |= USBSTS_PCD;
                self.push_port_status_change_locked(&mut st, 1);
            }
        }
        st.camera.attach(spec, label)?;
        st.sync_portsc_attached(true);
        if st.is_running() {
            st.usbsts |= USBSTS_PCD;
            self.push_port_status_change_locked(&mut st, 1);
        }
        let status = st.camera.status();
        tracing::info!(
            width = status.width,
            height = status.height,
            fps = status.fps,
            label = ?status.label,
            source = ?status.source,
            "virtual UVC camera attached to xHCI port 1"
        );
        Ok(status)
    }

    /// Update the per-VM bitmap label overlay on the fly without disconnecting USB.
    pub fn set_label(&self, label: Option<&str>) -> CameraStatus {
        let mut st = self.inner.lock();
        st.camera.set_label(label);
        st.camera.status()
    }

    /// Dynamically unplug the virtual camera from xHCI Port 1 (0 overhead when detached).
    pub fn detach_camera(&self) -> CameraStatus {
        let mut st = self.inner.lock();
        if st.camera.is_attached() {
            st.camera.detach();
            st.sync_portsc_attached(true);
            if st.is_running() {
                st.usbsts |= USBSTS_PCD;
                self.push_port_status_change_locked(&mut st, 1);
            }
            tracing::info!("virtual UVC camera detached from xHCI port 1");
        }
        st.camera.status()
    }

    pub fn camera_status(&self) -> CameraStatus {
        self.inner.lock().camera.status()
    }

    /// Pump pending Bulk IN video frames into Guest RAM whenever a frame is ready and the
    /// Guest has queued Bulk IN TDs on EP 1 IN (`DCI 3`).
    /// Returns the number of Bulk IN TDs completed (0 when idle -> caller sleeps).
    pub fn pump_frames(&self) -> usize {
        let mut st = self.inner.lock();
        if !st.is_running() || !st.camera.is_streaming() || !st.camera.frame_ready() {
            return 0;
        }
        self.process_bulk_in_locked(&mut st)
    }

    pub fn save_state(&self) -> XhciSnapshot {
        let st = self.inner.lock();
        XhciSnapshot {
            dev_index: self.dev_index,
            pci_command: st.pci_command,
            bar0: st.bar0,
            msix_ctrl: st.msix_ctrl,
            msix_table: st.msix_table.to_vec(),
            usbcmd: st.usbcmd,
            usbsts: st.usbsts,
            dnctrl: st.dnctrl,
            crcr: st.crcr,
            cmd_dequeue: st.cmd_dequeue,
            cmd_ccs: st.cmd_ccs,
            dcbaap: st.dcbaap,
            config: st.config,
            portsc: st.portsc,
            portpmsc: st.portpmsc,
            intrs: st.intrs.to_vec(),
            slots: st.slots.clone(),
        }
    }

    pub fn restore_state(&self, snap: &XhciSnapshot) {
        let mut st = self.inner.lock();
        st.pci_command = snap.pci_command;
        st.bar0 = snap.bar0;
        self.bar0_atomic.store(snap.bar0, Ordering::Release);
        st.msix_ctrl = snap.msix_ctrl;
        for (i, e) in snap.msix_table.iter().enumerate().take(XHCI_MSIX_VECTORS) {
            st.msix_table[i] = *e;
        }
        st.usbcmd = snap.usbcmd;
        st.usbsts = snap.usbsts;
        st.dnctrl = snap.dnctrl;
        st.crcr = snap.crcr;
        st.cmd_dequeue = snap.cmd_dequeue;
        st.cmd_ccs = snap.cmd_ccs;
        st.dcbaap = snap.dcbaap;
        st.config = snap.config;
        st.portsc = snap.portsc;
        st.portpmsc = snap.portpmsc;
        for (i, intr) in snap.intrs.iter().enumerate().take(XHCI_MSIX_VECTORS) {
            st.intrs[i] = intr.clone();
        }
        if snap.slots.len() == XHCI_MAX_SLOTS + 1 {
            st.slots = snap.slots.clone();
        }
        st.pending_ctrl = None;
        // On snapshot restore, if no camera is currently attached on this forked instance
        // but the parent snapshot had a connected port, cleanly unplug it via hotplug event.
        if !st.camera.is_attached() && (st.portsc & PORTSC_CCS) != 0 {
            st.sync_portsc_attached(true);
            if st.is_running() {
                st.usbsts |= USBSTS_PCD;
                self.push_port_status_change_locked(&mut st, 1);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Interrupt & Event Ring Delivery
    // -------------------------------------------------------------------------

    fn fire_interrupt_locked(&self, st: &mut XhciInner, intr_idx: usize) {
        let idx = intr_idx.min(XHCI_MSIX_VECTORS - 1);
        st.usbsts |= USBSTS_EINT;
        st.intrs[idx].iman |= 1; // IP = 1
        if (st.usbcmd & USBCMD_INTE) == 0 || (st.intrs[idx].iman & 2) == 0 {
            return;
        }
        if st.msix_enabled() {
            let entry = st.msix_table[idx];
            if entry.addr != 0 && (entry.vector_ctrl & 1) == 0 {
                self.irq.send_msi(entry.addr, entry.data);
                return;
            }
            // Fall back to vector 0 if this interrupter's MSI-X entry isn't programmed
            let e0 = st.msix_table[0];
            if e0.addr != 0 && (e0.vector_ctrl & 1) == 0 {
                self.irq.send_msi(e0.addr, e0.data);
                return;
            }
        }
        if (st.pci_command & (1 << 10)) == 0 {
            st.legacy_irq_asserted = true;
            self.irq.set_spi(self.legacy_spi, true);
        }
    }

    fn maybe_clear_legacy_irq_locked(&self, st: &mut XhciInner) {
        if st.legacy_irq_asserted && st.intrs.iter().all(|i| (i.iman & 1) == 0) {
            st.legacy_irq_asserted = false;
            self.irq.set_spi(self.legacy_spi, false);
        }
    }

    fn push_event_locked(&self, st: &mut XhciInner, evt: Trb) {
        self.push_event_to_locked(st, 0, evt);
    }

    fn push_event_to_locked(&self, st: &mut XhciInner, intr_idx: usize, mut evt: Trb) {
        let idx = if intr_idx < XHCI_MSIX_VECTORS
            && st.intrs[intr_idx].erstba != 0
            && st.intrs[intr_idx].erstsz != 0
        {
            intr_idx
        } else {
            0
        };
        if st.intrs[idx].erstba == 0 || st.intrs[idx].erstsz == 0 {
            return;
        }
        let seg_entry_gpa = st.intrs[idx].erstba + (st.intrs[idx].seg_index as u64) * 16;
        let Ok(seg_base) = self.mem.read_u64(seg_entry_gpa) else {
            return;
        };
        let Ok(seg_size_raw) = self.mem.read_u32(seg_entry_gpa + 8) else {
            return;
        };
        let seg_size = (seg_size_raw & 0xFFFF).max(1);
        let trb_gpa = (seg_base & !0x3F) + (st.intrs[idx].trb_index as u64) * 16;

        // Stamp Producer Cycle State (PCS) into bit 0 of control
        evt.control = (evt.control & !1) | if st.intrs[idx].pcs { 1 } else { 0 };
        if evt.write_to(self.mem.as_ref(), trb_gpa).is_err() {
            return;
        }

        st.intrs[idx].trb_index += 1;
        if st.intrs[idx].trb_index >= seg_size {
            st.intrs[idx].trb_index = 0;
            st.intrs[idx].seg_index += 1;
            if st.intrs[idx].seg_index >= st.intrs[idx].erstsz {
                st.intrs[idx].seg_index = 0;
                st.intrs[idx].pcs = !st.intrs[idx].pcs;
            }
        }

        self.fire_interrupt_locked(st, idx);
    }

    fn push_cmd_completion_locked(&self, st: &mut XhciInner, cmd_gpa: u64, cc: u8, slot_id: u8) {
        let evt = Trb {
            param: cmd_gpa,
            status: (cc as u32) << 24,
            control: (TRB_EVT_CMD_COMPLETION << 10) | ((slot_id as u32) << 24),
        };
        self.push_event_locked(st, evt);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_transfer_event_locked(
        &self,
        st: &mut XhciInner,
        intr_idx: usize,
        trb_gpa_or_data: u64,
        residual: u32,
        cc: u8,
        slot_id: u8,
        dci: u8,
        event_data: bool,
    ) {
        let evt = Trb {
            param: trb_gpa_or_data,
            status: (residual & 0x00FF_FFFF) | ((cc as u32) << 24),
            control: (TRB_EVT_TRANSFER << 10)
                | if event_data { 1 << 2 } else { 0 }
                | ((dci as u32) << 16)
                | ((slot_id as u32) << 24),
        };
        self.push_event_to_locked(st, intr_idx, evt);
    }

    fn push_port_status_change_locked(&self, st: &mut XhciInner, port_id: u8) {
        let evt = Trb {
            param: (port_id as u64) << 24,
            status: (CC_SUCCESS as u32) << 24,
            control: TRB_EVT_PORT_STATUS_CHANGE << 10,
        };
        self.push_event_locked(st, evt);
    }

    // -------------------------------------------------------------------------
    // Command Ring Processing
    // -------------------------------------------------------------------------

    fn process_command_ring_locked(&self, st: &mut XhciInner) {
        if !st.is_running() || st.cmd_dequeue == 0 {
            return;
        }
        for _ in 0..256 {
            let cmd_gpa = st.cmd_dequeue;
            let Ok(trb) = Trb::read_from(self.mem.as_ref(), cmd_gpa) else {
                break;
            };
            if trb.cycle() != st.cmd_ccs {
                break;
            }
            let ty = trb.trb_type();
            if ty == TRB_LINK {
                st.cmd_dequeue = trb.param & !0xF;
                if trb.toggle_cycle() {
                    st.cmd_ccs = !st.cmd_ccs;
                }
                continue;
            }
            st.cmd_dequeue += 16;

            let slot_id = ((trb.control >> 24) & 0xFF) as u8;
            match ty {
                TRB_CMD_ENABLE_SLOT => {
                    if let Some(id) = (1..=XHCI_MAX_SLOTS).find(|&i| !st.slots[i].enabled) {
                        st.slots[id] = SlotState::new_empty();
                        st.slots[id].enabled = true;
                        self.push_cmd_completion_locked(st, cmd_gpa, CC_SUCCESS, id as u8);
                    } else {
                        self.push_cmd_completion_locked(st, cmd_gpa, CC_NO_SLOTS_ERROR, 0);
                    }
                }
                TRB_CMD_DISABLE_SLOT => {
                    if (1..=XHCI_MAX_SLOTS).contains(&(slot_id as usize)) {
                        st.slots[slot_id as usize] = SlotState::new_empty();
                        st.camera.reset();
                        self.push_cmd_completion_locked(st, cmd_gpa, CC_SUCCESS, slot_id);
                    } else {
                        self.push_cmd_completion_locked(st, cmd_gpa, CC_SLOT_NOT_ENABLED, slot_id);
                    }
                }
                TRB_CMD_ADDRESS_DEVICE => {
                    let bsr = (trb.control & (1 << 9)) != 0;
                    let cc = self.handle_address_device_locked(st, slot_id, trb.param, bsr);
                    self.push_cmd_completion_locked(st, cmd_gpa, cc, slot_id);
                }
                TRB_CMD_CONFIGURE_EP => {
                    let dc = (trb.control & (1 << 9)) != 0;
                    let cc = self.handle_configure_ep_locked(st, slot_id, trb.param, dc);
                    self.push_cmd_completion_locked(st, cmd_gpa, cc, slot_id);
                }
                TRB_CMD_EVALUATE_CTX => {
                    let cc = self.handle_evaluate_ctx_locked(st, slot_id, trb.param);
                    self.push_cmd_completion_locked(st, cmd_gpa, cc, slot_id);
                }
                TRB_CMD_RESET_EP | TRB_CMD_STOP_EP => {
                    let dci = ((trb.control >> 16) & 0x1F) as usize;
                    let cc = self.handle_ep_state_cmd_locked(st, slot_id, dci, EP_STATE_STOPPED);
                    if dci == UVC_BULK_IN_DCI as usize {
                        // Do not drop configuration, just pause if stopped
                    }
                    self.push_cmd_completion_locked(st, cmd_gpa, cc, slot_id);
                }
                TRB_CMD_SET_TR_DEQUEUE => {
                    let dci = ((trb.control >> 16) & 0x1F) as usize;
                    let cc = self.handle_set_tr_dequeue_locked(st, slot_id, dci, trb.param);
                    self.push_cmd_completion_locked(st, cmd_gpa, cc, slot_id);
                }
                TRB_CMD_RESET_DEVICE => {
                    if (1..=XHCI_MAX_SLOTS).contains(&(slot_id as usize))
                        && st.slots[slot_id as usize].enabled
                    {
                        st.camera.reset();
                        for dci in 2..XHCI_MAX_DCI {
                            st.slots[slot_id as usize].endpoints[dci] = EpRingState::default();
                        }
                        self.set_output_slot_state(st, slot_id, SLOT_STATE_DEFAULT, 0);
                        self.push_cmd_completion_locked(st, cmd_gpa, CC_SUCCESS, slot_id);
                    } else {
                        self.push_cmd_completion_locked(st, cmd_gpa, CC_SLOT_NOT_ENABLED, slot_id);
                    }
                }
                TRB_CMD_NOOP => {
                    self.push_cmd_completion_locked(st, cmd_gpa, CC_SUCCESS, 0);
                }
                other => {
                    tracing::debug!(trb_type = other, slot_id, "xHCI: unhandled command TRB");
                    self.push_cmd_completion_locked(st, cmd_gpa, CC_SUCCESS, slot_id);
                }
            }
        }
    }

    fn output_dev_ctx_gpa(&self, st: &XhciInner, slot_id: u8) -> Option<u64> {
        if st.dcbaap == 0 || slot_id == 0 || (slot_id as usize) > XHCI_MAX_SLOTS {
            return None;
        }
        let gpa = self.mem.read_u64(st.dcbaap + (slot_id as u64) * 8).ok()?;
        (gpa != 0).then_some(gpa & !0x3F)
    }

    fn set_output_slot_state(&self, st: &XhciInner, slot_id: u8, slot_state: u32, usb_addr: u8) {
        if let Some(out_ctx) = self.output_dev_ctx_gpa(st, slot_id) {
            if let Ok(mut dw3) = self.mem.read_u32(out_ctx + 12) {
                dw3 = (dw3 & !(0x1F << 27)) | ((slot_state & 0x1F) << 27);
                dw3 = (dw3 & !0xFF) | (usb_addr as u32);
                let _ = self.mem.write_u32(out_ctx + 12, dw3);
            }
        }
    }

    fn set_output_ep_state(&self, st: &XhciInner, slot_id: u8, dci: usize, ep_state: u32) {
        if dci == 0 || dci >= XHCI_MAX_DCI {
            return;
        }
        if let Some(out_ctx) = self.output_dev_ctx_gpa(st, slot_id) {
            let ep_off = (dci as u64) * 32;
            if let Ok(mut dw0) = self.mem.read_u32(out_ctx + ep_off) {
                dw0 = (dw0 & !0x7) | (ep_state & 0x7);
                let _ = self.mem.write_u32(out_ctx + ep_off, dw0);
            }
        }
    }

    fn handle_address_device_locked(
        &self,
        st: &mut XhciInner,
        slot_id: u8,
        input_ctx_gpa: u64,
        bsr: bool,
    ) -> u8 {
        let idx = slot_id as usize;
        if idx == 0 || idx > XHCI_MAX_SLOTS || !st.slots[idx].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        let Some(out_ctx) = self.output_dev_ctx_gpa(st, slot_id) else {
            return CC_CONTEXT_STATE_ERROR;
        };
        let mut slot_ctx = [0u8; 32];
        let mut ep0_ctx = [0u8; 32];
        if self
            .mem
            .read_bytes(input_ctx_gpa + 32, &mut slot_ctx)
            .is_err()
            || self
                .mem
                .read_bytes(input_ctx_gpa + 64, &mut ep0_ctx)
                .is_err()
        {
            return CC_CONTEXT_STATE_ERROR;
        }
        // Extract EP0 TR Dequeue Pointer (bytes 8..16 of EP0 context)
        let deq_raw = u64::from_le_bytes(ep0_ctx[8..16].try_into().unwrap());
        st.slots[idx].endpoints[1] = EpRingState {
            enabled: true,
            state: EP_STATE_RUNNING,
            dequeue_ptr: deq_raw & !0xF,
            dcs: (deq_raw & 1) != 0,
        };
        st.slots[idx].addressed = !bsr;

        // Write Output Slot Context + Output EP0 Context
        let _ = self.mem.write_bytes(out_ctx, &slot_ctx);
        let _ = self.mem.write_bytes(out_ctx + 32, &ep0_ctx);
        let state = if bsr {
            SLOT_STATE_DEFAULT
        } else {
            SLOT_STATE_ADDRESSED
        };
        let addr = if bsr { 0 } else { slot_id };
        self.set_output_slot_state(st, slot_id, state, addr);
        self.set_output_ep_state(st, slot_id, 1, EP_STATE_RUNNING);
        CC_SUCCESS
    }

    fn handle_configure_ep_locked(
        &self,
        st: &mut XhciInner,
        slot_id: u8,
        input_ctx_gpa: u64,
        deconfigure: bool,
    ) -> u8 {
        let idx = slot_id as usize;
        if idx == 0 || idx > XHCI_MAX_SLOTS || !st.slots[idx].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        let Some(out_ctx) = self.output_dev_ctx_gpa(st, slot_id) else {
            return CC_CONTEXT_STATE_ERROR;
        };
        if deconfigure {
            for dci in 2..XHCI_MAX_DCI {
                st.slots[idx].endpoints[dci] = EpRingState::default();
                self.set_output_ep_state(st, slot_id, dci, EP_STATE_DISABLED);
            }
            self.set_output_slot_state(st, slot_id, SLOT_STATE_ADDRESSED, slot_id);
            return CC_SUCCESS;
        }

        let Ok(drop_flags) = self.mem.read_u32(input_ctx_gpa) else {
            return CC_CONTEXT_STATE_ERROR;
        };
        let Ok(add_flags) = self.mem.read_u32(input_ctx_gpa + 4) else {
            return CC_CONTEXT_STATE_ERROR;
        };

        // Copy updated Slot Context if A0 is set
        if (add_flags & 1) != 0 {
            let mut slot_ctx = [0u8; 32];
            if self
                .mem
                .read_bytes(input_ctx_gpa + 32, &mut slot_ctx)
                .is_ok()
            {
                let _ = self.mem.write_bytes(out_ctx, &slot_ctx);
            }
        }

        for dci in 2..XHCI_MAX_DCI {
            if (drop_flags & (1 << dci)) != 0 {
                st.slots[idx].endpoints[dci] = EpRingState::default();
                self.set_output_ep_state(st, slot_id, dci, EP_STATE_DISABLED);
            }
            if (add_flags & (1 << dci)) != 0 {
                let mut ep_ctx = [0u8; 32];
                let in_off = ((dci + 1) as u64) * 32;
                let out_off = (dci as u64) * 32;
                if self
                    .mem
                    .read_bytes(input_ctx_gpa + in_off, &mut ep_ctx)
                    .is_ok()
                {
                    let deq_raw = u64::from_le_bytes(ep_ctx[8..16].try_into().unwrap());
                    st.slots[idx].endpoints[dci] = EpRingState {
                        enabled: true,
                        state: EP_STATE_RUNNING,
                        dequeue_ptr: deq_raw & !0xF,
                        dcs: (deq_raw & 1) != 0,
                    };
                    let _ = self.mem.write_bytes(out_ctx + out_off, &ep_ctx);
                    self.set_output_ep_state(st, slot_id, dci, EP_STATE_RUNNING);
                }
            }
        }
        self.set_output_slot_state(st, slot_id, SLOT_STATE_CONFIGURED, slot_id);
        CC_SUCCESS
    }

    fn handle_evaluate_ctx_locked(
        &self,
        st: &mut XhciInner,
        slot_id: u8,
        input_ctx_gpa: u64,
    ) -> u8 {
        let idx = slot_id as usize;
        if idx == 0 || idx > XHCI_MAX_SLOTS || !st.slots[idx].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        let Some(out_ctx) = self.output_dev_ctx_gpa(st, slot_id) else {
            return CC_CONTEXT_STATE_ERROR;
        };
        let Ok(add_flags) = self.mem.read_u32(input_ctx_gpa + 4) else {
            return CC_CONTEXT_STATE_ERROR;
        };
        if (add_flags & 1) != 0 {
            // Update Max Exit Latency (dw1 bits 15:0) in Output Slot Context
            if let (Ok(in_dw1), Ok(mut out_dw1)) = (
                self.mem.read_u32(input_ctx_gpa + 32 + 4),
                self.mem.read_u32(out_ctx + 4),
            ) {
                out_dw1 = (out_dw1 & !0xFFFF) | (in_dw1 & 0xFFFF);
                let _ = self.mem.write_u32(out_ctx + 4, out_dw1);
            }
        }
        if (add_flags & 2) != 0 {
            // Update EP0 Max Packet Size (dw1 bits 31:16)
            if let (Ok(in_dw1), Ok(mut out_dw1)) = (
                self.mem.read_u32(input_ctx_gpa + 64 + 4),
                self.mem.read_u32(out_ctx + 32 + 4),
            ) {
                out_dw1 = (out_dw1 & 0xFFFF) | (in_dw1 & 0xFFFF_0000);
                let _ = self.mem.write_u32(out_ctx + 32 + 4, out_dw1);
            }
        }
        CC_SUCCESS
    }

    fn handle_ep_state_cmd_locked(
        &self,
        st: &mut XhciInner,
        slot_id: u8,
        dci: usize,
        new_state: u32,
    ) -> u8 {
        let idx = slot_id as usize;
        if idx == 0 || idx > XHCI_MAX_SLOTS || !st.slots[idx].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        if dci == 0 || dci >= XHCI_MAX_DCI {
            return CC_CONTEXT_STATE_ERROR;
        }
        st.slots[idx].endpoints[dci].state = new_state;
        self.set_output_ep_state(st, slot_id, dci, new_state);
        CC_SUCCESS
    }

    /// A doorbell moves a Stopped endpoint back to Running (xHCI 1.x, Endpoint Context state
    /// machine). macOS relies on this when an app reopens the camera: it queues new buffers and
    /// rings the doorbell without sending Set TR Dequeue Pointer or Configure Endpoint first.
    fn restart_stopped_ep_locked(&self, st: &mut XhciInner, slot_id: u8, dci: usize) {
        let Some(ep) = st
            .slots
            .get_mut(slot_id as usize)
            .filter(|slot| slot.enabled)
            .and_then(|slot| slot.endpoints.get_mut(dci))
        else {
            return;
        };
        if ep.enabled && ep.state == EP_STATE_STOPPED {
            ep.state = EP_STATE_RUNNING;
            self.set_output_ep_state(st, slot_id, dci, EP_STATE_RUNNING);
        }
    }

    fn handle_set_tr_dequeue_locked(
        &self,
        st: &mut XhciInner,
        slot_id: u8,
        dci: usize,
        new_deq: u64,
    ) -> u8 {
        let idx = slot_id as usize;
        if idx == 0 || idx > XHCI_MAX_SLOTS || !st.slots[idx].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        if dci == 0 || dci >= XHCI_MAX_DCI {
            return CC_CONTEXT_STATE_ERROR;
        }
        let ep = &mut st.slots[idx].endpoints[dci];
        ep.dequeue_ptr = new_deq & !0xF;
        ep.dcs = (new_deq & 1) != 0;
        ep.state = EP_STATE_RUNNING;
        if let Some(out_ctx) = self.output_dev_ctx_gpa(st, slot_id) {
            let ep_off = (dci as u64) * 32;
            let _ = self.mem.write_u64(out_ctx + ep_off + 8, new_deq & !0xE);
            self.set_output_ep_state(st, slot_id, dci, EP_STATE_RUNNING);
        }
        CC_SUCCESS
    }

    // -------------------------------------------------------------------------
    // EP0 Control Transfer Ring
    // -------------------------------------------------------------------------

    fn process_ep0_locked(&self, st: &mut XhciInner, slot_id: u8) {
        let idx = slot_id as usize;
        if idx == 0 || idx > XHCI_MAX_SLOTS || !st.slots[idx].enabled {
            return;
        }
        for _ in 0..256 {
            let (deq, dcs) = {
                let ep = &st.slots[idx].endpoints[1];
                if !ep.enabled || ep.dequeue_ptr == 0 {
                    break;
                }
                (ep.dequeue_ptr, ep.dcs)
            };
            let Ok(trb) = Trb::read_from(self.mem.as_ref(), deq) else {
                break;
            };
            if trb.cycle() != dcs {
                break;
            }
            let ty = trb.trb_type();
            if ty == TRB_LINK {
                let ep = &mut st.slots[idx].endpoints[1];
                ep.dequeue_ptr = trb.param & !0xF;
                if trb.toggle_cycle() {
                    ep.dcs = !ep.dcs;
                }
                continue;
            }
            st.slots[idx].endpoints[1].dequeue_ptr = deq + 16;

            match ty {
                TRB_SETUP_STAGE => {
                    let setup = UsbSetupPacket::from_le_u64(trb.param);
                    st.pending_ctrl = Some(PendingControl {
                        setup,
                        data_out: Vec::new(),
                        executed: false,
                        stalled: false,
                    });
                }
                TRB_DATA_STAGE | TRB_NORMAL => {
                    let len = trb.transfer_len();
                    let Some(mut pending) = st.pending_ctrl.take() else {
                        continue;
                    };
                    if pending.setup.is_in() {
                        match st.camera.handle_control(pending.setup, &[]) {
                            ControlResult::DataIn(bytes) => {
                                let copy_len = bytes.len().min(len);
                                if copy_len > 0 && !trb.idt() {
                                    let _ = self.mem.write_bytes(trb.param, &bytes[..copy_len]);
                                }
                                let residual = (len - copy_len) as u32;
                                pending.executed = true;
                                if trb.ioc() || (residual > 0 && trb.isp()) {
                                    let cc = if residual > 0 {
                                        CC_SHORT_PACKET
                                    } else {
                                        CC_SUCCESS
                                    };
                                    self.push_transfer_event_locked(
                                        st,
                                        trb.interrupter_target(),
                                        deq,
                                        residual,
                                        cc,
                                        slot_id,
                                        1,
                                        false,
                                    );
                                }
                            }
                            ControlResult::Ack => {
                                pending.executed = true;
                                if trb.ioc() {
                                    self.push_transfer_event_locked(
                                        st,
                                        trb.interrupter_target(),
                                        deq,
                                        len as u32,
                                        CC_SHORT_PACKET,
                                        slot_id,
                                        1,
                                        false,
                                    );
                                }
                            }
                            ControlResult::Stall => {
                                pending.executed = true;
                                pending.stalled = true;
                                self.push_transfer_event_locked(
                                    st,
                                    trb.interrupter_target(),
                                    deq,
                                    len as u32,
                                    CC_STALL_ERROR,
                                    slot_id,
                                    1,
                                    false,
                                );
                            }
                        }
                    } else {
                        // Host-to-Device Data OUT stage
                        if len > 0 {
                            if trb.idt() {
                                let b = trb.param.to_le_bytes();
                                pending.data_out.extend_from_slice(&b[..len.min(8)]);
                            } else {
                                let mut buf = vec![0u8; len];
                                if self.mem.read_bytes(trb.param, &mut buf).is_ok() {
                                    pending.data_out.extend_from_slice(&buf);
                                }
                            }
                        }
                        if trb.ioc() {
                            self.push_transfer_event_locked(
                                st,
                                trb.interrupter_target(),
                                deq,
                                0,
                                CC_SUCCESS,
                                slot_id,
                                1,
                                false,
                            );
                        }
                    }
                    st.pending_ctrl = Some(pending);
                }
                TRB_STATUS_STAGE => {
                    let mut cc = CC_SUCCESS;
                    if let Some(pending) = st.pending_ctrl.take() {
                        if pending.stalled
                            || (!pending.executed
                                && matches!(
                                    st.camera.handle_control(pending.setup, &pending.data_out),
                                    ControlResult::Stall
                                ))
                        {
                            cc = CC_STALL_ERROR;
                        }
                    }
                    if trb.ioc() || cc != CC_SUCCESS {
                        self.push_transfer_event_locked(
                            st,
                            trb.interrupter_target(),
                            deq,
                            0,
                            cc,
                            slot_id,
                            1,
                            false,
                        );
                    }
                }
                TRB_EVENT_DATA => {
                    if trb.ioc() {
                        self.push_transfer_event_locked(
                            st,
                            trb.interrupter_target(),
                            trb.param,
                            0,
                            CC_SUCCESS,
                            slot_id,
                            1,
                            true,
                        );
                    }
                }
                TRB_NOOP_TRANSFER if trb.ioc() => {
                    self.push_transfer_event_locked(
                        st,
                        trb.interrupter_target(),
                        deq,
                        0,
                        CC_SUCCESS,
                        slot_id,
                        1,
                        false,
                    );
                }
                _ => {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // EP1 IN (DCI 3) Bulk Transfer Ring — Single-Copy NV12 Video DMA
    // -------------------------------------------------------------------------

    fn process_bulk_in_locked(&self, st: &mut XhciInner) -> usize {
        // Locate the active configured slot with EP 1 IN (DCI 3) enabled
        let Some(slot_id) = (1..=XHCI_MAX_SLOTS).find(|&i| {
            st.slots[i].enabled
                && st.slots[i].endpoints[UVC_BULK_IN_DCI as usize].enabled
                && st.slots[i].endpoints[UVC_BULK_IN_DCI as usize].state == EP_STATE_RUNNING
        }) else {
            return 0;
        };

        let mut completed = 0usize;
        for _ in 0..8 {
            if !st.camera.frame_ready() {
                break;
            }
            // Peek one complete TD (chain of Normal TRBs, plus optional Event Data TRB)
            let ep = &st.slots[slot_id].endpoints[UVC_BULK_IN_DCI as usize];
            let mut cur_deq = ep.dequeue_ptr;
            let mut cur_dcs = ep.dcs;
            if cur_deq == 0 {
                break;
            }

            let mut segments: Vec<(u64, usize)> = Vec::new();
            let mut total_cap = 0usize;
            let mut last_trb_gpa = 0u64;
            let mut last_intr_target = 0usize;
            let mut event_data_param: Option<u64> = None;
            let mut want_ioc = false;
            let mut want_isp = false;
            let mut found_td = false;

            for _ in 0..1024 {
                let Ok(trb) = Trb::read_from(self.mem.as_ref(), cur_deq) else {
                    break;
                };
                if trb.cycle() != cur_dcs {
                    break;
                }
                let ty = trb.trb_type();
                if ty == TRB_LINK {
                    cur_deq = trb.param & !0xF;
                    if trb.toggle_cycle() {
                        cur_dcs = !cur_dcs;
                    }
                    continue;
                }
                let trb_gpa = cur_deq;
                cur_deq += 16;

                match ty {
                    TRB_NORMAL => {
                        let len = trb.transfer_len();
                        if len > 0 && !trb.idt() {
                            segments.push((trb.param, len));
                            total_cap += len;
                        }
                        last_trb_gpa = trb_gpa;
                        last_intr_target = trb.interrupter_target();
                        want_ioc |= trb.ioc();
                        want_isp |= trb.isp();
                        if !trb.chain() {
                            found_td = true;
                            break;
                        }
                    }
                    TRB_EVENT_DATA => {
                        event_data_param = Some(trb.param);
                        last_trb_gpa = trb_gpa;
                        last_intr_target = trb.interrupter_target();
                        want_ioc |= trb.ioc();
                        want_isp |= trb.isp();
                        if !trb.chain() {
                            found_td = true;
                            break;
                        }
                    }
                    TRB_NOOP_TRANSFER => {
                        last_trb_gpa = trb_gpa;
                        last_intr_target = trb.interrupter_target();
                        want_ioc |= trb.ioc();
                        found_td = true;
                        break;
                    }
                    _ => {
                        last_trb_gpa = trb_gpa;
                        found_td = true;
                        break;
                    }
                }
            }

            if !found_td {
                break;
            }

            // Fill guest scatter-gather DMA buffers directly from UVC payload
            let mut seg_idx = 0usize;
            let mut seg_off = 0usize;
            let mem = self.mem.as_ref();
            let fill_res = st.camera.fill_bulk_in_payload(total_cap, |mut src| {
                while !src.is_empty() && seg_idx < segments.len() {
                    let (gpa, seg_len) = segments[seg_idx];
                    let avail = seg_len - seg_off;
                    let n = src.len().min(avail);
                    if let Some(hva) = mem.translate_hva(gpa + seg_off as u64, n) {
                        unsafe {
                            std::ptr::copy_nonoverlapping(src.as_ptr(), hva, n);
                        }
                    } else {
                        mem.write_bytes(gpa + seg_off as u64, &src[..n])?;
                    }
                    src = &src[n..];
                    seg_off += n;
                    if seg_off >= seg_len {
                        seg_idx += 1;
                        seg_off = 0;
                    }
                }
                Ok(())
            });

            let Ok(Some((written, _is_eof))) = fill_res else {
                break;
            };

            // Commit ring advancement
            let ep = &mut st.slots[slot_id].endpoints[UVC_BULK_IN_DCI as usize];
            ep.dequeue_ptr = cur_deq;
            ep.dcs = cur_dcs;

            let residual = total_cap.saturating_sub(written) as u32;
            let cc = if residual > 0 {
                CC_SHORT_PACKET
            } else {
                CC_SUCCESS
            };
            if want_ioc || (residual > 0 && want_isp) {
                let (param, is_ed) = match event_data_param {
                    Some(p) => (p, true),
                    None => (last_trb_gpa, false),
                };
                self.push_transfer_event_locked(
                    st,
                    last_intr_target,
                    param,
                    residual,
                    cc,
                    slot_id as u8,
                    UVC_BULK_IN_DCI,
                    is_ed,
                );
            }
            completed += 1;
        }
        completed
    }

    // -------------------------------------------------------------------------
    // PCI Configuration Space Helpers
    // -------------------------------------------------------------------------

    fn build_config_space(st: &XhciInner) -> [u8; 256] {
        let mut cfg = [0u8; 256];
        // Vendor 0x1B36 (RedHat/QEMU generic), Device 0x000D (xHCI)
        cfg[0x00..0x02].copy_from_slice(&0x1B36u16.to_le_bytes());
        cfg[0x02..0x04].copy_from_slice(&0x000Du16.to_le_bytes());
        cfg[0x04..0x06].copy_from_slice(&st.pci_command.to_le_bytes());
        // Status: Capabilities List (bit 4)
        cfg[0x06..0x08].copy_from_slice(&0x0010u16.to_le_bytes());
        // Rev 0x00, ProgIF 0x30 (xHCI), SubClass 0x03 (USB), Class 0x0C (Serial Bus).
        // Note: AppleUSBXHCIPCI.kext uses IOPCIClassMatch="0x0c033000" (no &mask),
        // which matches the full 32-bit PCI reg 0x08 including Revision ID = 0x00!
        cfg[0x08..0x0C].copy_from_slice(&0x0C03_3000u32.to_le_bytes());
        // Header Type 0x00
        cfg[0x0E] = 0x00;
        // BAR0: 64-bit non-prefetchable MMIO
        let bar_lo = if st.bar0_probe_lo {
            (!(XHCI_BAR0_SIZE - 1) as u32) | 0x04
        } else {
            ((st.bar0 as u32) & !0xF) | 0x04
        };
        let bar_hi = if st.bar0_probe_hi {
            0xFFFF_FFFFu32
        } else {
            (st.bar0 >> 32) as u32
        };
        cfg[0x10..0x14].copy_from_slice(&bar_lo.to_le_bytes());
        cfg[0x14..0x18].copy_from_slice(&bar_hi.to_le_bytes());
        // Subsystem IDs
        cfg[0x2C..0x2E].copy_from_slice(&0x1AF4u16.to_le_bytes());
        cfg[0x2E..0x30].copy_from_slice(&0x1100u16.to_le_bytes());
        // Capabilities Pointer -> 0x40
        cfg[0x34] = PCI_CAP_MSIX_OFF as u8;
        // Interrupt Line = 0, Interrupt Pin = 1 (INTA#)
        cfg[0x3C] = 0;
        cfg[0x3D] = 1;

        // Cap 1 @ 0x40: MSI-X (ID 0x11), next -> 0x50
        cfg[PCI_CAP_MSIX_OFF] = 0x11;
        cfg[PCI_CAP_MSIX_OFF + 1] = PCI_CAP_PCIE_OFF as u8;
        cfg[PCI_CAP_MSIX_OFF + 2..PCI_CAP_MSIX_OFF + 4]
            .copy_from_slice(&st.msix_ctrl.to_le_bytes());
        cfg[PCI_CAP_MSIX_OFF + 4..PCI_CAP_MSIX_OFF + 8]
            .copy_from_slice(&(MSIX_TABLE_OFFSET as u32).to_le_bytes());
        cfg[PCI_CAP_MSIX_OFF + 8..PCI_CAP_MSIX_OFF + 12]
            .copy_from_slice(&(MSIX_PBA_OFFSET as u32).to_le_bytes());

        // Cap 2 @ 0x50: PCI Express Endpoint (ID 0x10), next -> 0x00
        cfg[PCI_CAP_PCIE_OFF] = 0x10;
        cfg[PCI_CAP_PCIE_OFF + 1] = 0x00;
        cfg[PCI_CAP_PCIE_OFF + 2..PCI_CAP_PCIE_OFF + 4].copy_from_slice(&0x0002u16.to_le_bytes());
        // Link Capabilities (x1 Gen2) & Link Status (x1 Gen2 active)
        cfg[PCI_CAP_PCIE_OFF + 0x0C..PCI_CAP_PCIE_OFF + 0x10]
            .copy_from_slice(&0x0000_0012u32.to_le_bytes());
        cfg[PCI_CAP_PCIE_OFF + 0x12..PCI_CAP_PCIE_OFF + 0x14]
            .copy_from_slice(&0x0012u16.to_le_bytes());

        // xHCI PCI config registers: SBRN (0x60) = USB 3.0, FLADJ (0x61) = 0x20
        cfg[0x60] = 0x30;
        cfg[0x61] = 0x20;
        cfg
    }
}

impl PciDevice for XhciPciDevice {
    fn dev_index(&self) -> u8 {
        self.dev_index
    }

    fn config_read(&self, reg: u64, size: u8) -> u64 {
        let st = self.inner.lock();
        let cfg = Self::build_config_space(&st);
        let off = reg as usize;
        if off >= cfg.len() {
            return 0;
        }
        let mut val = 0u64;
        for i in 0..size as usize {
            if off + i < cfg.len() {
                val |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        val
    }

    fn config_write(&self, reg: u64, size: u8, value: u64) {
        let mut st = self.inner.lock();
        match reg {
            0x04 => {
                if size >= 2 {
                    st.pci_command = value as u16;
                }
            }
            0x10 => {
                let v = value as u32;
                if v == 0xFFFF_FFFF {
                    st.bar0_probe_lo = true;
                } else {
                    st.bar0_probe_lo = false;
                    let mask = !(XHCI_BAR0_SIZE - 1);
                    st.bar0 = (st.bar0 & 0xFFFF_FFFF_0000_0000) | ((v as u64) & mask);
                    self.bar0_atomic.store(st.bar0, Ordering::Release);
                }
            }
            0x14 => {
                let v = value as u32;
                if v == 0xFFFF_FFFF {
                    st.bar0_probe_hi = true;
                } else {
                    st.bar0_probe_hi = false;
                    st.bar0 = (st.bar0 & 0x0000_0000_FFFF_FFFF) | ((v as u64) << 32);
                    self.bar0_atomic.store(st.bar0, Ordering::Release);
                }
            }
            r if r == (PCI_CAP_MSIX_OFF as u64) + 2 => {
                let ctrl = value as u16;
                st.msix_ctrl = (st.msix_ctrl & 0x07FF) | (ctrl & 0xC000);
            }
            r if r == (PCI_CAP_MSIX_OFF as u64) && size == 4 => {
                let ctrl = (value >> 16) as u16;
                st.msix_ctrl = (st.msix_ctrl & 0x07FF) | (ctrl & 0xC000);
            }
            _ => {}
        }
    }

    fn current_bar0_base(&self) -> u64 {
        self.bar0_atomic.load(Ordering::Acquire)
    }

    fn bar0_size(&self) -> u64 {
        self.bar0_size
    }

    fn msix_vectors(&self) -> usize {
        XHCI_MSIX_VECTORS
    }
}

impl MmioDevice for XhciPciDevice {
    fn name(&self) -> &'static str {
        "xhci-uvc"
    }

    fn read(&self, offset: u64, size: u8) -> u64 {
        let st = self.inner.lock();
        // 1. Capability Registers (0x0000..0x0040)
        if offset < OP_BASE {
            let v32 = match offset & !3 {
                0x00 => (0x0100u32 << 16) | (CAP_LEN as u32), // HCIVERSION=1.0, CAPLENGTH=0x40
                0x04 => (1u32 << 24) | ((XHCI_MSIX_VECTORS as u32) << 8) | (XHCI_MAX_SLOTS as u32), // HCSPARAMS1
                0x08 => 4u32 << 4, // HCSPARAMS2: ERST Max = 4 (16 entries), Scratchpads = 0
                0x0C => 0,         // HCSPARAMS3
                0x10 => ((XECP_BASE as u32 / 4) << 16) | 0x0001, // HCCPARAMS1: AC64=1, xECP
                0x14 => DB_BASE as u32, // DBOFF
                0x18 => RTS_BASE as u32, // RTSOFF
                0x1C => 0,         // HCCPARAMS2
                _ => 0,
            };
            let shift = ((offset & 3) * 8) as u32;
            let mask = if size >= 8 {
                u64::MAX
            } else {
                (1u64 << (size * 8)) - 1
            };
            return ((v32 as u64) >> shift) & mask;
        }

        // 2. Operational Registers (0x0040..0x0460)
        if offset < XECP_BASE {
            let op = offset - OP_BASE;
            return match op {
                0x00 => st.usbcmd as u64,
                0x04 => st.usbsts as u64,
                0x08 => 0x0000_0001, // PAGESIZE = 4 KiB
                0x14 => st.dnctrl as u64,
                0x18 => {
                    // CRCR: only CRR (bit 3) is readable
                    if st.is_running() {
                        1 << 3
                    } else {
                        0
                    }
                }
                0x1C => 0,
                0x30 => {
                    if size == 8 {
                        st.dcbaap
                    } else {
                        st.dcbaap & 0xFFFF_FFFF
                    }
                }
                0x34 => st.dcbaap >> 32,
                0x38 => st.config as u64,
                0x400 => st.portsc as u64,
                0x404 => st.portpmsc as u64,
                0x408 => 0, // PORTLI
                0x40C => 0, // PORTHLPMC
                _ => 0,
            };
        }

        // 3. Extended Capabilities @ 0x0800 (USB 3.0 Supported Protocol)
        if (XECP_BASE..XECP_BASE + 0x10).contains(&offset) {
            return match offset - XECP_BASE {
                0x00 => 0x0300_0002, // CapID=2, Next=0, Minor=0, Major=3
                0x04 => 0x2042_5355, // "USB "
                0x08 => 0x0000_0101, // PortOffset=1, PortCount=1
                0x0C => 0x0000_0000, // SlotType=0
                _ => 0,
            };
        }

        // 4. Runtime Registers @ 0x1000
        if (RTS_BASE..DB_BASE).contains(&offset) {
            let rt = offset - RTS_BASE;
            if rt == 0x00 {
                // MFINDEX: 125 us microframes (14-bit counter)
                let us = st.boot_instant.elapsed().as_micros() as u64;
                return (us / 125) & 0x3FFF;
            }
            if rt >= 0x20 {
                let idx = ((rt - 0x20) / 0x20) as usize;
                let off = (rt - 0x20) % 0x20;
                if idx < XHCI_MSIX_VECTORS {
                    return read_interrupter(&st.intrs[idx], off, size);
                }
            }
            return 0;
        }

        // 5. MSI-X Table @ 0x8000
        if (MSIX_TABLE_OFFSET..MSIX_TABLE_OFFSET + (XHCI_MSIX_VECTORS as u64) * 16)
            .contains(&offset)
        {
            let rel = (offset - MSIX_TABLE_OFFSET) as usize;
            let idx = rel / 16;
            let field = rel % 16;
            let e = st.msix_table[idx];
            return match field {
                0 => e.addr & 0xFFFF_FFFF,
                4 => e.addr >> 32,
                8 => e.data as u64,
                12 => e.vector_ctrl as u64,
                _ => 0,
            };
        }

        // 6. MSI-X PBA @ 0x9000
        if (MSIX_PBA_OFFSET..MSIX_PBA_OFFSET + 8).contains(&offset) {
            return 0;
        }

        0
    }

    fn write(&self, offset: u64, size: u8, value: u64) {
        let mut st = self.inner.lock();

        // 1. Operational Registers
        if (OP_BASE..XECP_BASE).contains(&offset) {
            let op = offset - OP_BASE;
            match op {
                0x00 => {
                    let v = value as u32;
                    if (v & USBCMD_HCRST) != 0 {
                        st.hc_reset();
                        self.maybe_clear_legacy_irq_locked(&mut st);
                        return;
                    }
                    let was_running = st.is_running();
                    st.usbcmd = v & !USBCMD_HCRST;
                    if (v & USBCMD_RS) != 0 {
                        st.usbsts &= !USBSTS_HCH;
                        if !was_running && st.camera.is_attached() {
                            st.sync_portsc_attached(true);
                            st.usbsts |= USBSTS_PCD;
                            self.push_port_status_change_locked(&mut st, 1);
                        }
                    } else {
                        st.usbsts |= USBSTS_HCH;
                    }
                }
                0x04 => {
                    // RW1C status bits
                    let rw1c =
                        (value as u32) & (USBSTS_HSE | USBSTS_EINT | USBSTS_PCD | USBSTS_SRE);
                    st.usbsts &= !rw1c;
                }
                0x14 => st.dnctrl = value as u32,
                0x18 => {
                    if size == 8 {
                        st.crcr = value;
                        st.cmd_dequeue = value & !0x3F;
                        st.cmd_ccs = (value & 1) != 0;
                    } else {
                        st.crcr = (st.crcr & 0xFFFF_FFFF_0000_0000) | (value & 0xFFFF_FFFF);
                        st.cmd_dequeue = st.crcr & !0x3F;
                        st.cmd_ccs = (st.crcr & 1) != 0;
                    }
                }
                0x1C => {
                    st.crcr = (st.crcr & 0x0000_0000_FFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32);
                    st.cmd_dequeue = st.crcr & !0x3F;
                }
                0x30 => {
                    if size == 8 {
                        st.dcbaap = value & !0x3F;
                    } else {
                        st.dcbaap =
                            (st.dcbaap & 0xFFFF_FFFF_0000_0000) | ((value & 0xFFFF_FFFF) & !0x3F);
                    }
                }
                0x34 => {
                    st.dcbaap = (st.dcbaap & 0x0000_0000_FFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32);
                }
                0x38 => st.config = value as u32 & 0xFF,
                0x400 => {
                    // PORTSC[0]
                    let v = value as u32;
                    // Clear RW1C change bits
                    st.portsc &= !(v & PORTSC_RW1C_MASK);
                    // Writing 1 to PED disables port
                    if (v & PORTSC_PED) != 0 {
                        st.portsc &= !PORTSC_PED;
                    }
                    // Link State Write Strobe
                    if (v & PORTSC_LWS) != 0 {
                        let new_pls = v & PORTSC_PLS_MASK;
                        st.portsc = (st.portsc & !PORTSC_PLS_MASK) | new_pls;
                    }
                    // Port Reset or Warm Port Reset
                    if (v & (PORTSC_PR | PORTSC_WPR)) != 0 {
                        st.camera.reset();
                        if st.camera.is_attached() {
                            st.portsc = (st.portsc & !(PORTSC_PLS_MASK | PORTSC_PR | PORTSC_WPR))
                                | PORTSC_PP
                                | PORTSC_CCS
                                | PORTSC_PED
                                | PORTSC_SPEED_SS
                                | (PLS_U0 << PORTSC_PLS_SHIFT)
                                | PORTSC_PRC
                                | if (v & PORTSC_WPR) != 0 { PORTSC_WRC } else { 0 };
                        } else {
                            st.portsc = (st.portsc & !(PORTSC_PLS_MASK | PORTSC_PR | PORTSC_WPR))
                                | PORTSC_PP
                                | (PLS_RX_DETECT << PORTSC_PLS_SHIFT)
                                | PORTSC_PRC;
                        }
                        if st.is_running() {
                            st.usbsts |= USBSTS_PCD;
                            self.push_port_status_change_locked(&mut st, 1);
                        }
                    }
                }
                0x404 => st.portpmsc = value as u32,
                _ => {}
            }
            return;
        }

        // 2. Runtime Registers
        if (RTS_BASE..DB_BASE).contains(&offset) {
            let rt = offset - RTS_BASE;
            if rt >= 0x20 {
                let idx = ((rt - 0x20) / 0x20) as usize;
                let off = (rt - 0x20) % 0x20;
                if idx < XHCI_MSIX_VECTORS {
                    write_interrupter(&mut st.intrs[idx], off, size, value);
                    self.maybe_clear_legacy_irq_locked(&mut st);
                }
            }
            return;
        }

        // 3. Doorbell Array @ 0x2000
        if (DB_BASE..DB_BASE + ((XHCI_MAX_SLOTS as u64 + 1) * 4)).contains(&offset) {
            let slot_id = ((offset - DB_BASE) / 4) as u8;
            let target = (value & 0xFF) as u8;
            if slot_id == 0 {
                self.process_command_ring_locked(&mut st);
            } else {
                self.restart_stopped_ep_locked(&mut st, slot_id, target as usize);
                if target == 1 {
                    self.process_ep0_locked(&mut st, slot_id);
                } else if target == UVC_BULK_IN_DCI {
                    self.process_bulk_in_locked(&mut st);
                }
            }
            return;
        }

        // 4. MSI-X Table @ 0x8000
        if (MSIX_TABLE_OFFSET..MSIX_TABLE_OFFSET + (XHCI_MSIX_VECTORS as u64) * 16)
            .contains(&offset)
        {
            let rel = (offset - MSIX_TABLE_OFFSET) as usize;
            let idx = rel / 16;
            let field = rel % 16;
            let e = &mut st.msix_table[idx];
            match field {
                0 => e.addr = (e.addr & 0xFFFF_FFFF_0000_0000) | (value & 0xFFFF_FFFF),
                4 => e.addr = (e.addr & 0x0000_0000_FFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32),
                8 => e.data = value as u32,
                12 => e.vector_ctrl = value as u32,
                _ => {}
            }
        }
    }
}

fn read_interrupter(intr: &InterrupterState, off: u64, size: u8) -> u64 {
    match off {
        0x00 => intr.iman as u64,
        0x04 => intr.imod as u64,
        0x08 => intr.erstsz as u64,
        0x10 => {
            if size == 8 {
                intr.erstba
            } else {
                intr.erstba & 0xFFFF_FFFF
            }
        }
        0x14 => intr.erstba >> 32,
        0x18 => {
            if size == 8 {
                intr.erdp
            } else {
                intr.erdp & 0xFFFF_FFFF
            }
        }
        0x1C => intr.erdp >> 32,
        _ => 0,
    }
}

fn write_interrupter(intr: &mut InterrupterState, off: u64, size: u8, value: u64) {
    match off {
        0x00 => {
            let v = value as u32;
            // IP (bit 0) is RW1C; IE (bit 1) is RW
            if (v & 1) != 0 {
                intr.iman &= !1;
            }
            intr.iman = (intr.iman & !2) | (v & 2);
        }
        0x04 => intr.imod = value as u32,
        0x08 => intr.erstsz = (value as u32) & 0xFFFF,
        0x10 => {
            if size == 8 {
                intr.erstba = value & !0x3F;
                intr.seg_index = 0;
                intr.trb_index = 0;
                intr.pcs = true;
            } else {
                intr.erstba =
                    (intr.erstba & 0xFFFF_FFFF_0000_0000) | ((value & 0xFFFF_FFFF) & !0x3F);
            }
        }
        0x14 => {
            intr.erstba = (intr.erstba & 0x0000_0000_FFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32);
            intr.seg_index = 0;
            intr.trb_index = 0;
            intr.pcs = true;
        }
        0x18 => {
            // EHB (bit 3) is RW1C
            let ehb_clear = (value & (1 << 3)) != 0;
            let prev_ehb = intr.erdp & (1 << 3);
            if size == 8 {
                intr.erdp = (value & !(1 << 3)) | if ehb_clear { 0 } else { prev_ehb };
            } else {
                let lo = ((value & 0xFFFF_FFFF) & !(1 << 3)) | if ehb_clear { 0 } else { prev_ehb };
                intr.erdp = (intr.erdp & 0xFFFF_FFFF_0000_0000) | lo;
            }
        }
        0x1C => {
            intr.erdp = (intr.erdp & 0x0000_0000_FFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::NullIrqSink;

    const DCBAA: u64 = 0x1000;
    const OUT_CTX: u64 = 0x2000;
    const INPUT_CTX: u64 = 0x3000;
    const CMD_RING: u64 = 0x4000;
    const EP0_RING: u64 = 0x5000;
    const BULK_RING: u64 = 0x6000;
    const CTRL_DATA: u64 = 0x7000;
    const FRAME_BUF: u64 = 0x8000;
    const FRAME_BUF_LEN: u32 = 0x2000;
    const BULK_DCI: u32 = UVC_BULK_IN_DCI as u32;

    struct TestMem(Mutex<Vec<u8>>);

    impl GuestMemory for TestMem {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<()> {
            let start = gpa as usize;
            dst.copy_from_slice(&self.0.lock()[start..start + dst.len()]);
            Ok(())
        }

        fn write_bytes(&self, gpa: u64, src: &[u8]) -> Result<()> {
            let start = gpa as usize;
            self.0.lock()[start..start + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    /// Plays the guest driver: queues TRBs in guest memory and rings doorbells over MMIO.
    struct Guest {
        dev: XhciPciDevice,
        mem: Arc<TestMem>,
        cmd_next: u64,
        ep0_next: u64,
        bulk_next: u64,
    }

    impl Guest {
        /// Boot the controller and enumerate the camera up to a configured Bulk IN endpoint.
        fn with_configured_camera() -> Self {
            let mem = Arc::new(TestMem(Mutex::new(vec![0; 0x1_0000])));
            let dev = XhciPciDevice::new(
                0,
                0x5000_0000,
                mem.clone(),
                Arc::new(NullIrqSink),
                0,
                "test".to_string(),
            );
            // One frame fits in FRAME_BUF.
            let spec = CameraSourceSpec::TestPattern {
                width: 64,
                height: 64,
                fps: 120,
            };
            dev.attach_camera(spec, None).unwrap();

            let mut g = Self {
                dev,
                mem,
                cmd_next: CMD_RING,
                ep0_next: EP0_RING,
                bulk_next: BULK_RING,
            };
            g.mem.write_u64(DCBAA + 8, OUT_CTX).unwrap();
            g.dev.write(OP_BASE + 0x30, 8, DCBAA);
            g.dev.write(OP_BASE + 0x18, 8, CMD_RING | 1);
            g.dev.write(OP_BASE, 4, USBCMD_RS as u64);

            g.command(TRB_CMD_ENABLE_SLOT, 0, 0);
            g.set_input_ep_dequeue(1, EP0_RING);
            g.command(TRB_CMD_ADDRESS_DEVICE, 0, INPUT_CTX);
            g.set_input_ep_dequeue(BULK_DCI, BULK_RING);
            g.mem.write_u32(INPUT_CTX + 4, 1 << BULK_DCI).unwrap();
            g.command(TRB_CMD_CONFIGURE_EP, 0, INPUT_CTX);
            assert_eq!(g.bulk_ep_state(), EP_STATE_RUNNING);
            g
        }

        fn set_input_ep_dequeue(&self, dci: u32, ring: u64) {
            let ep_ctx = INPUT_CTX + (dci as u64 + 1) * 32;
            self.mem.write_u64(ep_ctx + 8, ring | 1).unwrap();
        }

        fn doorbell(&self, slot: u64, target: u32) {
            self.dev.write(DB_BASE + slot * 4, 4, target as u64);
        }

        fn command(&mut self, ty: u32, dci: u32, param: u64) {
            let trb = Trb {
                param,
                status: 0,
                control: (1 << 24) | (dci << 16) | (ty << 10) | 1,
            };
            trb.write_to(self.mem.as_ref(), self.cmd_next).unwrap();
            self.cmd_next += 16;
            self.doorbell(0, 0);
        }

        fn control_out(&mut self, req_type: u8, req: u8, value: u16, index: u16, data: &[u8]) {
            let mut setup = [0u8; 8];
            setup[0] = req_type;
            setup[1] = req;
            setup[2..4].copy_from_slice(&value.to_le_bytes());
            setup[4..6].copy_from_slice(&index.to_le_bytes());
            setup[6..8].copy_from_slice(&(data.len() as u16).to_le_bytes());
            let mut trbs = vec![(u64::from_le_bytes(setup), 8, TRB_SETUP_STAGE)];
            if !data.is_empty() {
                self.mem.write_bytes(CTRL_DATA, data).unwrap();
                trbs.push((CTRL_DATA, data.len() as u32, TRB_DATA_STAGE));
            }
            trbs.push((0, 0, TRB_STATUS_STAGE));
            for (param, status, ty) in trbs {
                let trb = Trb {
                    param,
                    status,
                    control: (ty << 10) | 1,
                };
                trb.write_to(self.mem.as_ref(), self.ep0_next).unwrap();
                self.ep0_next += 16;
            }
            self.doorbell(1, 1);
        }

        /// `VS_COMMIT_CONTROL(SET_CUR)`: the host starts the video stream.
        fn commit_stream(&mut self) {
            self.control_out(0x21, 0x01, 0x0200, 1, &[0; 26]);
        }

        /// `CLEAR_FEATURE(ENDPOINT_HALT)` on EP 1 IN: how macOS ends a bulk video stream.
        fn clear_bulk_halt(&mut self) {
            self.control_out(0x02, 0x01, 0, 0x81, &[]);
        }

        fn queue_bulk_buffer(&mut self) {
            let trb = Trb {
                param: FRAME_BUF,
                status: FRAME_BUF_LEN,
                control: (TRB_NORMAL << 10) | (1 << 5) | 1,
            };
            trb.write_to(self.mem.as_ref(), self.bulk_next).unwrap();
            self.bulk_next += 16;
        }

        fn bulk_ep_state(&self) -> u32 {
            let ep_ctx = OUT_CTX + BULK_DCI as u64 * 32;
            self.mem.read_u32(ep_ctx).unwrap() & 0x7
        }

        fn frames_delivered(&self) -> u64 {
            self.dev.inner.lock().camera.status().frames_delivered
        }
    }

    /// The order macOS uses when an app closes the camera and another open follows: Stop Endpoint,
    /// CLEAR_FEATURE, then a new commit, buffers and a doorbell without Set TR Dequeue Pointer.
    #[test]
    fn camera_streams_again_after_the_guest_reopens_it() {
        let mut g = Guest::with_configured_camera();
        for open in 1..=3 {
            g.commit_stream();
            g.queue_bulk_buffer();
            g.doorbell(1, BULK_DCI);
            assert_eq!(g.frames_delivered(), open, "no frame on open {open}");
            assert_eq!(g.bulk_ep_state(), EP_STATE_RUNNING);

            g.command(TRB_CMD_STOP_EP, BULK_DCI, 0);
            g.clear_bulk_halt();
            assert_eq!(g.bulk_ep_state(), EP_STATE_STOPPED);
        }
    }

    #[test]
    fn stopped_endpoint_sends_nothing_until_its_doorbell_rings() {
        let mut g = Guest::with_configured_camera();
        g.command(TRB_CMD_STOP_EP, BULK_DCI, 0);
        g.commit_stream();
        g.queue_bulk_buffer();
        assert_eq!(g.dev.pump_frames(), 0);
        assert_eq!(g.frames_delivered(), 0);

        g.doorbell(1, BULK_DCI);
        assert_eq!(g.frames_delivered(), 1);
    }

    #[test]
    fn doorbell_does_not_start_a_dropped_endpoint() {
        let mut g = Guest::with_configured_camera();
        g.mem.write_u32(INPUT_CTX, 1 << BULK_DCI).unwrap();
        g.mem.write_u32(INPUT_CTX + 4, 0).unwrap();
        g.command(TRB_CMD_CONFIGURE_EP, 0, INPUT_CTX);
        // macOS also sends Stop Endpoint after it has dropped the endpoint.
        g.command(TRB_CMD_STOP_EP, BULK_DCI, 0);
        g.commit_stream();
        g.queue_bulk_buffer();
        g.doorbell(1, BULK_DCI);
        assert_eq!(g.frames_delivered(), 0);
        assert_ne!(g.bulk_ep_state(), EP_STATE_RUNNING);
    }
}
