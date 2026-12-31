//! `vmapple` / Ambrosia 0.1.3 platform MMIO devices:
//! PL011 UART, PL031 RTC, AVP-RTC, AVP Sealed Regs, GPIO, pvpanic, GICv2m, DMA doorbell.

use crate::bus::{IrqSink, MmioDevice};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// PL011 UART (`0x2001_0000`, 64 KiB).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pl011State {
    pub imsc: u32,
    pub ris: u32,
    pub cr: u32,
    pub lcr_h: u32,
    pub ibrd: u32,
    pub fbrd: u32,
    pub rx_fifo: Vec<u8>,
}

struct Pl011Inner {
    imsc: u32,
    ris: u32,
    cr: u32,
    lcr_h: u32,
    ibrd: u32,
    fbrd: u32,
    rx_fifo: VecDeque<u8>,
    sink: Option<Box<dyn Write + Send>>,
    captured: Vec<u8>,
}

pub struct Pl011Uart {
    inner: Mutex<Pl011Inner>,
    irq: Arc<dyn IrqSink>,
    spi_intid: u32,
}

impl Pl011Uart {
    pub fn new(irq: Arc<dyn IrqSink>, spi_intid: u32, sink: Option<Box<dyn Write + Send>>) -> Self {
        Self {
            inner: Mutex::new(Pl011Inner {
                imsc: 0,
                ris: 0,
                cr: 0x0300, // TXE | RXE
                lcr_h: 0,
                ibrd: 0,
                fbrd: 0,
                rx_fifo: VecDeque::new(),
                sink,
                captured: Vec::new(),
            }),
            irq,
            spi_intid,
        }
    }

    pub fn push_rx(&self, bytes: &[u8]) {
        let mut g = self.inner.lock();
        for &b in bytes {
            g.rx_fifo.push_back(b);
        }
        g.ris |= 1 << 4; // RXRIS
        let level = (g.ris & g.imsc) != 0;
        drop(g);
        self.irq.set_spi(self.spi_intid, level);
    }

    pub fn captured_output(&self) -> Vec<u8> {
        self.inner.lock().captured.clone()
    }

    pub fn save_state(&self) -> Pl011State {
        let g = self.inner.lock();
        Pl011State {
            imsc: g.imsc,
            ris: g.ris,
            cr: g.cr,
            lcr_h: g.lcr_h,
            ibrd: g.ibrd,
            fbrd: g.fbrd,
            rx_fifo: g.rx_fifo.iter().copied().collect(),
        }
    }

    pub fn restore_state(&self, st: &Pl011State) {
        let mut g = self.inner.lock();
        g.imsc = st.imsc;
        g.ris = st.ris;
        g.cr = st.cr;
        g.lcr_h = st.lcr_h;
        g.ibrd = st.ibrd;
        g.fbrd = st.fbrd;
        g.rx_fifo = st.rx_fifo.iter().copied().collect();
        let level = (g.ris & g.imsc) != 0;
        drop(g);
        self.irq.set_spi(self.spi_intid, level);
    }
}

impl MmioDevice for Pl011Uart {
    fn name(&self) -> &'static str {
        "pl011"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        let mut g = self.inner.lock();
        match offset {
            0x000 => {
                // UARTDR
                let val = g.rx_fifo.pop_front().unwrap_or(0) as u64;
                if g.rx_fifo.is_empty() {
                    g.ris &= !(1 << 4);
                    let level = (g.ris & g.imsc) != 0;
                    drop(g);
                    self.irq.set_spi(self.spi_intid, level);
                }
                val
            }
            0x018 => {
                // UARTFR: TXFE (bit 7) always set, RXFE (bit 4) set when empty
                let mut fr = 1u64 << 7;
                if g.rx_fifo.is_empty() {
                    fr |= 1 << 4;
                }
                fr
            }
            0x024 => g.ibrd as u64,
            0x028 => g.fbrd as u64,
            0x02c => g.lcr_h as u64,
            0x030 => g.cr as u64,
            0x038 => g.imsc as u64,
            0x03c => g.ris as u64,
            0x040 => (g.ris & g.imsc) as u64,
            // ARM PL011 PrimeCell ID registers
            0xfe0 => 0x11,
            0xfe4 => 0x10,
            0xfe8 => 0x14,
            0xfec => 0x00,
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        let mut g = self.inner.lock();
        match offset {
            0x000 => {
                let b = (value & 0xff) as u8;
                g.captured.push(b);
                if let Some(sink) = g.sink.as_mut() {
                    let _ = sink.write_all(&[b]);
                    let _ = sink.flush();
                }
                g.ris |= 1 << 5; // TXRIS
            }
            0x024 => g.ibrd = value as u32,
            0x028 => g.fbrd = value as u32,
            0x02c => g.lcr_h = value as u32,
            0x030 => g.cr = value as u32,
            0x038 => g.imsc = value as u32,
            0x044 => g.ris &= !(value as u32), // UARTICR
            _ => {}
        }
        let level = (g.ris & g.imsc) != 0;
        drop(g);
        self.irq.set_spi(self.spi_intid, level);
    }
}

/// PL031 RTC (`0x2005_0000`, 4 KiB).
pub struct Pl031Rtc {
    offset_secs: AtomicI64,
}

impl Pl031Rtc {
    pub fn new() -> Self {
        Self {
            offset_secs: AtomicI64::new(0),
        }
    }

    fn current_secs(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        (now + self.offset_secs.load(Ordering::Relaxed)).max(0) as u64
    }
}

impl Default for Pl031Rtc {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Pl031Rtc {
    fn name(&self) -> &'static str {
        "pl031-rtc"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        match offset {
            0x000 => self.current_secs(),
            0xfe0 => 0x31,
            0xfe4 => 0x10,
            0xfe8 => 0x04,
            0xfec => 0x00,
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        if offset == 0x008 {
            // RTCLR: load register
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            self.offset_secs
                .store((value as i64).saturating_sub(now), Ordering::Relaxed);
        }
    }
}

/// Apple `avp-rtc` (`0x3024_0000`, 4 KiB) with ID register `+0x40 = 0xf001`.
/// Per Ambrosia `docs/machine.md`:
/// - `+0x00`: 64-bit microseconds since Unix epoch
/// - `+0x18`, `+0x20`: 64-bit R/W scratch registers
/// - `+0x30`: pending interrupts (0)
/// - `+0x38`: clear interrupts (write-only)
/// - `+0x40`: ID register (`0xf001`)
pub struct AvpRtc {
    offset_secs: AtomicI64,
    reg_18: AtomicU64,
    reg_20: AtomicU64,
}

impl AvpRtc {
    pub fn new() -> Self {
        Self {
            offset_secs: AtomicI64::new(0),
            reg_18: AtomicU64::new(0),
            reg_20: AtomicU64::new(0),
        }
    }

    pub fn offset_secs(&self) -> i64 {
        self.offset_secs.load(Ordering::Relaxed)
    }

    pub fn set_offset_secs(&self, offset: i64) {
        self.offset_secs.store(offset, Ordering::Relaxed);
    }

    fn now_us(&self) -> u64 {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i128)
            .unwrap_or(0);
        let adj = base + (self.offset_secs.load(Ordering::Relaxed) as i128) * 1_000_000;
        adj.max(0) as u64
    }
}

impl Default for AvpRtc {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for AvpRtc {
    fn name(&self) -> &'static str {
        "avp-rtc"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        match offset {
            0x00 => self.now_us(),
            0x18 => self.reg_18.load(Ordering::Relaxed),
            0x20 => self.reg_20.load(Ordering::Relaxed),
            0x30 => 0,
            0x40 => 0xf001, // Required Apple vmapple AVP-RTC identification register
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        match offset {
            0x18 => self.reg_18.store(value, Ordering::Relaxed),
            0x20 => self.reg_20.store(value, Ordering::Relaxed),
            0x38 => {} // clear interrupts
            _ => {}
        }
    }
}

/// Apple `avp-sealed-registers` (`0x3027_0000`, 4 KiB).
pub struct AvpSealedRegs {
    regs: Mutex<[u32; 16]>,
}

impl AvpSealedRegs {
    pub fn new() -> Self {
        Self {
            regs: Mutex::new([0u32; 16]),
        }
    }
}

impl Default for AvpSealedRegs {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for AvpSealedRegs {
    fn name(&self) -> &'static str {
        "avp-sealed-registers"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        let idx = (offset / 4) as usize;
        let r = self.regs.lock();
        r.get(idx).copied().unwrap_or(0) as u64
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        let idx = (offset / 4) as usize;
        let mut r = self.regs.lock();
        if let Some(slot) = r.get_mut(idx) {
            *slot = value as u32;
        }
    }
}

/// PL061-like GPIO device (`0x2006_0000`, 4 KiB) for power/shutdown button.
pub struct GpioDevice {
    irq: Arc<dyn IrqSink>,
    spi_intid: u32,
    state: Mutex<u32>,
}

impl GpioDevice {
    pub fn new(irq: Arc<dyn IrqSink>, spi_intid: u32) -> Self {
        Self {
            irq,
            spi_intid,
            state: Mutex::new(0),
        }
    }

    pub fn press_power_button(&self) {
        *self.state.lock() |= 1;
        self.irq.set_spi(self.spi_intid, true);
    }
}

impl MmioDevice for GpioDevice {
    fn name(&self) -> &'static str {
        "gpio"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        match offset {
            0x000..=0x3fc => *self.state.lock() as u64,
            0xfe0 => 0x61,
            0xfe4 => 0x10,
            0xfe8 => 0x04,
            0xfec => 0x00,
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        if offset == 0x41c {
            // GPIOIC: interrupt clear
            *self.state.lock() &= !(value as u32);
            self.irq.set_spi(self.spi_intid, false);
        }
    }
}

/// pvpanic (`0x2007_0000`, 2 bytes).
pub struct PvPanic {
    panicked: AtomicBool,
}

impl PvPanic {
    pub fn new() -> Self {
        Self {
            panicked: AtomicBool::new(false),
        }
    }

    pub fn has_panicked(&self) -> bool {
        self.panicked.load(Ordering::Relaxed)
    }
}

impl Default for PvPanic {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for PvPanic {
    fn name(&self) -> &'static str {
        "pvpanic"
    }

    fn read(&self, _offset: u64, _size: u8) -> u64 {
        0x01 // PVPANIC_PANICKED supported
    }

    fn write(&self, _offset: u64, _size: u8, value: u64) {
        if (value & 1) != 0 {
            tracing::error!("guest reported panic via pvpanic MMIO");
            self.panicked.store(true, Ordering::Relaxed);
        }
    }
}

/// GICv2m MSI frame (`0x1fff_0000`, 64 KiB) with `V2M_MSI_TYPER` bit 31 = 1 (`macos-compat=1`).
pub struct GicV2m {
    base_gpa: u64,
    spi_base: u32,
    spi_count: u32,
    irq: Arc<dyn IrqSink>,
}

impl GicV2m {
    pub fn new(base_gpa: u64, spi_base: u32, spi_count: u32, irq: Arc<dyn IrqSink>) -> Self {
        Self {
            base_gpa,
            spi_base,
            spi_count,
            irq,
        }
    }
}

impl MmioDevice for GicV2m {
    fn name(&self) -> &'static str {
        "gicv2m"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        match offset {
            0x008 => {
                // V2M_MSI_TYPER (matches QEMU hw/intc/arm_gicv2m.c):
                // bit 31      = 1 (required by macOS 14+ AppleARMGICv2m driver)
                // bits [25:16] = base SPI INTID (32 + spi_base)
                // bits [9:0]   = SPI count
                (1u64 << 31)
                    | ((((self.spi_base + 32) & 0x3ff) as u64) << 16)
                    | ((self.spi_count & 0x3ff) as u64)
            }
            0xfcc => 0x51u64 << 20, // V2M_MSI_IIDR (Apple/QEMU vmapple GICv2m)
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        if offset == 0x040 {
            // V2M_SETSPI_NS: edge-trigger SPI (value & 0x3ff)
            let intid = (value & 0x3ff) as u32;
            self.irq.send_msi(self.base_gpa + 0x040, intid);
        }
    }
}

/// Ambrosia DMA Config Doorbell (`0x004f_fff8`, 8 bytes).
pub struct DmaConfigDoorbell {
    last_value: AtomicU64,
}

impl DmaConfigDoorbell {
    pub fn new() -> Self {
        Self {
            last_value: AtomicU64::new(0),
        }
    }

    pub fn last_value(&self) -> u64 {
        self.last_value.load(Ordering::Relaxed)
    }
}

impl Default for DmaConfigDoorbell {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for DmaConfigDoorbell {
    fn name(&self) -> &'static str {
        "dma-config-doorbell"
    }

    fn read(&self, _offset: u64, _size: u8) -> u64 {
        self.last_value.load(Ordering::Relaxed)
    }

    fn write(&self, _offset: u64, _size: u8, value: u64) {
        tracing::debug!(
            value = format_args!("0x{value:016x}"),
            "Ambrosia DMA config doorbell write"
        );
        self.last_value.store(value, Ordering::Relaxed);
    }
}
