//! VirtIO 1.2 §5.8 `virtio-input` backend (`0x1af4:0x1052`) for macOS (`AppleVirtIOInput`)
//! and Linux guests: Keyboard (`AppleVirtIOInputKeyboard`) and Absolute Pointer/Tablet
//! (`AppleVirtIOInputMouse` / `EV_ABS` + buttons + scroll wheel).

use crate::bus::GuestMemory;
use crate::virtio::{Descriptor, VirtioBackend, VirtioPciDevice};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;

/// Modern VirtIO PCI device ID for `virtio-input` (`0x1040 + 18`).
/// Matches macOS `AppleVirtIO.kext` `AppleVirtIOInput` (`IOVirtIOPrimaryMatch = 0x00121af4`).
pub const VIRTIO_PCI_DEVICE_INPUT: u16 = 0x1052;

// VirtIO 1.2 §5.8.4 config selectors
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

// Linux evdev event types (`EV_*`)
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_LED: u16 = 0x11;
pub const EV_REP: u16 = 0x14;

pub const SYN_REPORT: u16 = 0x00;

// Linux evdev relative axes (`REL_*`)
pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;

// Linux evdev absolute axes (`ABS_*`)
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

/// Normalized absolute coordinate maximum (`0..=32767`, matches QEMU `virtio-tablet`).
pub const ABS_COORD_MAX: u32 = 32767;

// Linux evdev mouse buttons (`BTN_*`)
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;
pub const BTN_SIDE: u16 = 0x113;
pub const BTN_EXTRA: u16 = 0x114;

// Linux evdev LED codes (`LED_*`)
const LED_NUML: u8 = 0x00;
const LED_CAPSL: u8 = 0x01;
const LED_SCROLLL: u8 = 0x02;

// Linux input bus type
const BUS_VIRTUAL: u16 = 0x0006;

// Common Linux evdev keycodes (`KEY_*`)
pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_KPASTERISK: u16 = 55;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_NUMLOCK: u16 = 69;
pub const KEY_SCROLLLOCK: u16 = 70;
pub const KEY_KP7: u16 = 71;
pub const KEY_KP8: u16 = 72;
pub const KEY_KP9: u16 = 73;
pub const KEY_KPMINUS: u16 = 74;
pub const KEY_KP4: u16 = 75;
pub const KEY_KP5: u16 = 76;
pub const KEY_KP6: u16 = 77;
pub const KEY_KPPLUS: u16 = 78;
pub const KEY_KP1: u16 = 79;
pub const KEY_KP2: u16 = 80;
pub const KEY_KP3: u16 = 81;
pub const KEY_KP0: u16 = 82;
pub const KEY_KPDOT: u16 = 83;
pub const KEY_102ND: u16 = 86;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_KPSLASH: u16 = 98;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;
pub const KEY_MUTE: u16 = 113;
pub const KEY_VOLUMEDOWN: u16 = 114;
pub const KEY_VOLUMEUP: u16 = 115;
pub const KEY_KPEQUAL: u16 = 117;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const KEY_F13: u16 = 183;
pub const KEY_F14: u16 = 184;
pub const KEY_F15: u16 = 185;
pub const KEY_F16: u16 = 186;
pub const KEY_F17: u16 = 187;
pub const KEY_F18: u16 = 188;
pub const KEY_F19: u16 = 189;
pub const KEY_F20: u16 = 190;
const KEY_REPLY: u16 = 232;

/// Single 8-byte VirtIO 1.2 `struct virtio_input_event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

impl VirtioInputEvent {
    pub const fn new(type_: u16, code: u16, value: i32) -> Self {
        Self { type_, code, value }
    }

    pub const fn sync() -> Self {
        Self::new(EV_SYN, SYN_REPORT, 0)
    }

    pub const fn key(code: u16, pressed: bool) -> Self {
        Self::new(EV_KEY, code, if pressed { 1 } else { 0 })
    }

    pub const fn abs(axis: u16, value: i32) -> Self {
        Self::new(EV_ABS, axis, value)
    }

    pub const fn rel(axis: u16, delta: i32) -> Self {
        Self::new(EV_REL, axis, delta)
    }

    pub fn to_le_bytes(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.type_.to_le_bytes());
        out[2..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&(self.value as u32).to_le_bytes());
        out
    }
}

/// Mouse button identity for pointer injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Side,
    Extra,
}

impl MouseButton {
    pub const fn to_evdev(self) -> u16 {
        match self {
            Self::Left => BTN_LEFT,
            Self::Right => BTN_RIGHT,
            Self::Middle => BTN_MIDDLE,
            Self::Side => BTN_SIDE,
            Self::Extra => BTN_EXTRA,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "left" | "l" | "0" | "1" => Some(Self::Left),
            "right" | "r" | "2" => Some(Self::Right),
            "middle" | "m" | "center" | "3" => Some(Self::Middle),
            "side" | "back" | "4" => Some(Self::Side),
            "extra" | "forward" | "5" => Some(Self::Extra),
            _ => None,
        }
    }
}

/// Personality of a `virtio-input` PCI device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioInputKind {
    Keyboard,
    Tablet,
}

struct InputInner {
    select: u8,
    subsel: u8,
    queue: VecDeque<VirtioInputEvent>,
}

/// VirtIO 1.2 `virtio-input` backend (`eventq = 0`, `statusq = 1`).
pub struct VirtioInputBackend {
    kind: VirtioInputKind,
    inner: Mutex<InputInner>,
}

impl VirtioInputBackend {
    const MAX_PENDING_EVENTS: usize = 4096;

    pub fn new(kind: VirtioInputKind) -> Self {
        Self {
            kind,
            inner: Mutex::new(InputInner {
                select: VIRTIO_INPUT_CFG_UNSET,
                subsel: 0,
                queue: VecDeque::with_capacity(256),
            }),
        }
    }

    pub fn kind(&self) -> VirtioInputKind {
        self.kind
    }

    /// Push raw input events into the pending host→guest event buffer.
    pub fn push_events(&self, events: &[VirtioInputEvent]) {
        let mut g = self.inner.lock();
        for &ev in events {
            if g.queue.len() >= Self::MAX_PENDING_EVENTS {
                g.queue.pop_front();
            }
            g.queue.push_back(ev);
        }
    }

    pub fn pending_len(&self) -> usize {
        self.inner.lock().queue.len()
    }

    /// Compute the 136-byte `struct virtio_input_config` for the current `(select, subsel)`.
    fn build_config_page(&self, select: u8, subsel: u8) -> [u8; 136] {
        let mut cfg = [0u8; 136];
        cfg[0] = select;
        cfg[1] = subsel;

        match select {
            VIRTIO_INPUT_CFG_ID_NAME => {
                let name: &[u8] = match self.kind {
                    VirtioInputKind::Keyboard => b"Nai VirtIO Keyboard",
                    VirtioInputKind::Tablet => b"Nai VirtIO Tablet",
                };
                let n = name.len().min(128);
                cfg[2] = n as u8;
                cfg[8..8 + n].copy_from_slice(&name[..n]);
            }
            VIRTIO_INPUT_CFG_ID_SERIAL => {
                let serial: &[u8] = match self.kind {
                    VirtioInputKind::Keyboard => b"nai-kbd-0",
                    VirtioInputKind::Tablet => b"nai-ptr-0",
                };
                let n = serial.len().min(128);
                cfg[2] = n as u8;
                cfg[8..8 + n].copy_from_slice(&serial[..n]);
            }
            VIRTIO_INPUT_CFG_ID_DEVIDS => {
                // On macOS 26/27, AppleVirtIOInputKeyboard hardcodes VendorID=0x05ac (1452)
                // without setting HIDDefaultBehavior, so generic HID Keyboard Driver
                // personalities (which require HIDDefaultBehavior) will not attach.
                // Advertising ProductID=0x0267 (615, Apple Magic Keyboard Gen 2) matches
                // AppleTopCaseHIDEventDriver's AppleHIDKeyboardEventDriverV2 out of the box.
                let (vendor, product, version): (u16, u16, u16) = match self.kind {
                    VirtioInputKind::Keyboard => (0x05ac, 0x0267, 0x0001),
                    VirtioInputKind::Tablet => (0x0627, 0x0003, 0x0002),
                };
                cfg[2] = 8;
                cfg[8..10].copy_from_slice(&BUS_VIRTUAL.to_le_bytes());
                cfg[10..12].copy_from_slice(&vendor.to_le_bytes());
                cfg[12..14].copy_from_slice(&product.to_le_bytes());
                cfg[14..16].copy_from_slice(&version.to_le_bytes());
            }
            VIRTIO_INPUT_CFG_PROP_BITS => {
                // Keep empty (size = 0) like QEMU virtio-keyboard / virtio-tablet.
                cfg[2] = 0;
            }
            VIRTIO_INPUT_CFG_EV_BITS => match (self.kind, subsel as u16) {
                (VirtioInputKind::Keyboard, EV_KEY) => {
                    let bytes = (KEY_REPLY as usize).div_ceil(8);
                    cfg[2] = bytes as u8;
                    for k in KEY_ESC..KEY_REPLY {
                        set_bit(&mut cfg[8..], k as usize);
                    }
                }
                (VirtioInputKind::Keyboard, EV_LED) => {
                    cfg[2] = 1;
                    cfg[8] = (1 << LED_NUML) | (1 << LED_CAPSL) | (1 << LED_SCROLLL);
                }
                (VirtioInputKind::Keyboard, EV_REP) => {
                    cfg[2] = 1;
                }
                (VirtioInputKind::Tablet, EV_KEY) => {
                    let mut max_bit = 0usize;
                    for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
                        set_bit(&mut cfg[8..], btn as usize);
                        max_bit = max_bit.max(btn as usize);
                    }
                    cfg[2] = (max_bit / 8 + 1) as u8;
                }
                (VirtioInputKind::Tablet, EV_ABS) => {
                    cfg[2] = 1;
                    set_bit(&mut cfg[8..], ABS_X as usize);
                    set_bit(&mut cfg[8..], ABS_Y as usize);
                }
                (VirtioInputKind::Tablet, EV_REL) => {
                    cfg[2] = 2;
                    set_bit(&mut cfg[8..], REL_HWHEEL as usize);
                    set_bit(&mut cfg[8..], REL_WHEEL as usize);
                }
                _ => {
                    cfg[2] = 0;
                }
            },
            VIRTIO_INPUT_CFG_ABS_INFO => {
                if self.kind == VirtioInputKind::Tablet
                    && (subsel as u16 == ABS_X || subsel as u16 == ABS_Y)
                {
                    cfg[2] = 20;
                    cfg[8..12].copy_from_slice(&0u32.to_le_bytes()); // min
                    cfg[12..16].copy_from_slice(&ABS_COORD_MAX.to_le_bytes()); // max
                    cfg[16..20].copy_from_slice(&0u32.to_le_bytes()); // fuzz
                    cfg[20..24].copy_from_slice(&0u32.to_le_bytes()); // flat
                    cfg[24..28].copy_from_slice(&0u32.to_le_bytes()); // res
                }
            }
            _ => {
                cfg[2] = 0;
            }
        }
        cfg
    }
}

#[inline]
fn set_bit(bitmap: &mut [u8], bit: usize) {
    let byte = bit / 8;
    let shift = bit % 8;
    if byte < bitmap.len() {
        bitmap[byte] |= 1u8 << shift;
    }
}

impl VirtioBackend for VirtioInputBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_INPUT
    }

    fn pci_class_code(&self) -> u32 {
        0x0980_0000 // Input device controller (Other)
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn num_queues(&self) -> usize {
        2 // queue 0 = eventq (device->driver), queue 1 = statusq (driver->device)
    }

    fn read_config(&self, offset: u64, size: u8) -> u64 {
        let (select, subsel) = {
            let g = self.inner.lock();
            (g.select, g.subsel)
        };
        let cfg = self.build_config_page(select, subsel);
        let off = offset as usize;
        let mut v = 0u64;
        for i in 0..size as usize {
            if off + i < cfg.len() {
                v |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        v
    }

    fn write_config(&self, offset: u64, size: u8, value: u64) {
        let mut g = self.inner.lock();
        for i in 0..size as usize {
            let byte = ((value >> (i * 8)) & 0xff) as u8;
            match offset + i as u64 {
                0 => g.select = byte,
                1 => g.subsel = byte,
                _ => {}
            }
        }
        tracing::trace!(
            kind = ?self.kind,
            select = g.select,
            subsel = g.subsel,
            "virtio-input config select"
        );
    }

    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        match q_idx {
            // Queue 0: eventq (device writes 8-byte `virtio_input_event` into guest buffer)
            0 => {
                let d = chain.first()?;
                if d.len < 8 {
                    return Some(0);
                }
                let ev = {
                    let mut g = self.inner.lock();
                    g.queue.pop_front()?
                };
                if mem.write_bytes(d.addr, &ev.to_le_bytes()).is_err() {
                    return Some(0);
                }
                Some(8)
            }
            // Queue 1: statusq (driver sends LED status updates; consume and acknowledge)
            1 => Some(0),
            _ => Some(0),
        }
    }
}

#[derive(Clone)]
enum InputBackendHandle {
    Virtio(Arc<VirtioInputBackend>),
    AvpHidKeyboard(Arc<crate::avp_hid::AvpHidKeyboardBackend>),
}

/// High-level controller bound to a `VirtioInputBackend` (or `AvpHidKeyboardBackend`) + its
/// PureDarwin `PDSerialHID` (`\x01k ...` / `\x01r ...`) fallback attached to `VirtioInputHandle`
/// for `DirectKernel` GUI guests whose kernel lacks `IOVirtIOInput.kext` (e.g. unmodified
/// official PureDarwin `v2026.12.1` prebuilt KCs). Automatically yields to standard
/// `virtio-input` (`0x1af4:0x1052`) as soon as `VirtioPciDevice::is_driver_ok()` becomes true!
pub struct SerialHidFallback {
    uart: Arc<crate::platform::Pl011Uart>,
    state: Mutex<SerialHidState>,
}

struct SerialHidState {
    width: u32,
    height: u32,
    mods: u8,
    keys: [u8; 6],
    buttons: u8,
    homed: bool,
    cur_x: i32,
    cur_y: i32,
}

impl SerialHidFallback {
    pub fn new(uart: Arc<crate::platform::Pl011Uart>, width: u32, height: u32) -> Arc<Self> {
        Arc::new(Self {
            uart,
            state: Mutex::new(SerialHidState {
                width: width.max(1),
                height: height.max(1),
                mods: 0,
                keys: [0; 6],
                buttons: 0,
                homed: false,
                cur_x: 0,
                cur_y: 0,
            }),
        })
    }

    pub fn set_display_size(&self, width: u32, height: u32) {
        let mut s = self.state.lock();
        s.width = width.max(1);
        s.height = height.max(1);
        s.homed = false;
    }

    pub fn send_events(&self, events: &[VirtioInputEvent]) -> usize {
        let mut s = self.state.lock();
        let mut kbd_dirty = false;
        let mut abs_x: Option<u32> = None;
        let mut abs_y: Option<u32> = None;
        let mut rel_dx: i32 = 0;
        let mut rel_dy: i32 = 0;
        let mut btn_dirty = false;

        for ev in events {
            match ev.type_ {
                EV_ABS => match ev.code {
                    ABS_X => abs_x = Some((ev.value.max(0) as u32).min(ABS_COORD_MAX)),
                    ABS_Y => abs_y = Some((ev.value.max(0) as u32).min(ABS_COORD_MAX)),
                    _ => {}
                },
                EV_REL => match ev.code {
                    REL_X => rel_dx = rel_dx.saturating_add(ev.value),
                    REL_Y => rel_dy = rel_dy.saturating_add(ev.value),
                    _ => {}
                },
                EV_KEY => {
                    let pressed = ev.value != 0;
                    match ev.code {
                        BTN_LEFT => {
                            let next = if pressed {
                                s.buttons | 1
                            } else {
                                s.buttons & !1
                            };
                            if next != s.buttons {
                                s.buttons = next;
                                btn_dirty = true;
                            }
                        }
                        BTN_RIGHT => {
                            let next = if pressed {
                                s.buttons | 2
                            } else {
                                s.buttons & !2
                            };
                            if next != s.buttons {
                                s.buttons = next;
                                btn_dirty = true;
                            }
                        }
                        BTN_MIDDLE => {
                            let next = if pressed {
                                s.buttons | 4
                            } else {
                                s.buttons & !4
                            };
                            if next != s.buttons {
                                s.buttons = next;
                                btn_dirty = true;
                            }
                        }
                        code => {
                            if let Some((0x07, usage_u16)) =
                                crate::avp_hid::evdev_to_hid_usage(code)
                            {
                                let usage = usage_u16 as u8;
                                if (0xE0..=0xE7).contains(&usage) {
                                    let bit = 1u8 << (usage - 0xE0);
                                    if pressed {
                                        s.mods |= bit;
                                    } else {
                                        s.mods &= !bit;
                                    }
                                    kbd_dirty = true;
                                } else if usage != 0 {
                                    if pressed {
                                        if !s.keys.contains(&usage) {
                                            if let Some(slot) = s.keys.iter_mut().find(|k| **k == 0)
                                            {
                                                *slot = usage;
                                            }
                                        }
                                    } else {
                                        for slot in &mut s.keys {
                                            if *slot == usage {
                                                *slot = 0;
                                            }
                                        }
                                    }
                                    kbd_dirty = true;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let mut sent = 0usize;
        if kbd_dirty {
            let line = format!(
                "\x01k {} {} {} {} {} {} {}\n",
                s.mods, s.keys[0], s.keys[1], s.keys[2], s.keys[3], s.keys[4], s.keys[5]
            );
            self.uart.push_rx(line.as_bytes());
            sent += 1;
        }

        if abs_x.is_some() || abs_y.is_some() {
            let w = s.width as i32;
            let h = s.height as i32;
            let target_x = abs_x
                .map(|xn| {
                    (((xn as u64) * (w.saturating_sub(1) as u64) + (ABS_COORD_MAX as u64 / 2))
                        / ABS_COORD_MAX as u64) as i32
                })
                .unwrap_or(s.cur_x);
            let target_y = abs_y
                .map(|yn| {
                    (((yn as u64) * (h.saturating_sub(1) as u64) + (ABS_COORD_MAX as u64 / 2))
                        / ABS_COORD_MAX as u64) as i32
                })
                .unwrap_or(s.cur_y);

            if !s.homed {
                // Slam cursor into top-left corner `(0, 0)` once, pausing briefly so PureDarwin's
                // 8ms `neuswc` HID poll loop drains the multi-step `pushRelative` burst before we
                // send the target offset.
                let home = format!("\x01r {} {} 0\n", -(w + 64), -(h + 64));
                self.uart.push_rx(home.as_bytes());
                std::thread::sleep(std::time::Duration::from_millis(25));
                s.cur_x = 0;
                s.cur_y = 0;
                s.homed = true;
            }
            let dx = target_x - s.cur_x;
            let dy = target_y - s.cur_y;
            s.cur_x = target_x;
            s.cur_y = target_y;
            if dx != 0 || dy != 0 || btn_dirty {
                let line = format!("\x01r {} {} {}\n", dx, dy, s.buttons);
                self.uart.push_rx(line.as_bytes());
                sent += 1;
            }
        } else if rel_dx != 0 || rel_dy != 0 || btn_dirty {
            s.cur_x = (s.cur_x + rel_dx).clamp(0, s.width as i32);
            s.cur_y = (s.cur_y + rel_dy).clamp(0, s.height as i32);
            let line = format!("\x01r {} {} {}\n", rel_dx, rel_dy, s.buttons);
            self.uart.push_rx(line.as_bytes());
            sent += 1;
        }
        sent
    }
}

/// `VirtioPciDevice` so host RPCs and the native Metal window can inject events and immediately trigger IRQ.
#[derive(Clone)]
pub struct VirtioInputHandle {
    backend: InputBackendHandle,
    device: Arc<VirtioPciDevice>,
    serial_hid: Option<Arc<SerialHidFallback>>,
}

impl VirtioInputHandle {
    pub fn new(backend: Arc<VirtioInputBackend>, device: Arc<VirtioPciDevice>) -> Self {
        Self {
            backend: InputBackendHandle::Virtio(backend),
            device,
            serial_hid: None,
        }
    }

    pub fn with_serial_hid(mut self, fallback: Arc<SerialHidFallback>) -> Self {
        self.serial_hid = Some(fallback);
        self
    }

    pub fn new_avp_keyboard(
        backend: Arc<crate::avp_hid::AvpHidKeyboardBackend>,
        device: Arc<VirtioPciDevice>,
    ) -> Self {
        Self {
            backend: InputBackendHandle::AvpHidKeyboard(backend),
            device,
            serial_hid: None,
        }
    }

    pub fn kind(&self) -> VirtioInputKind {
        match &self.backend {
            InputBackendHandle::Virtio(b) => b.kind(),
            InputBackendHandle::AvpHidKeyboard(_) => VirtioInputKind::Keyboard,
        }
    }

    /// Enqueue events + trailing `EV_SYN/SYN_REPORT` and pump `eventq` immediately.
    /// When a `DirectKernel` guest has not initialized `IOVirtIOInput` (`!is_driver_ok()`),
    /// transparently falls back to PureDarwin `PDSerialHID` (`\x01k` / `\x01r`) if attached.
    pub fn send_frame(&self, events: &[VirtioInputEvent]) -> usize {
        if events.is_empty() {
            return 0;
        }
        if !self.device.is_driver_ok() {
            if let Some(ref sh) = self.serial_hid {
                return sh.send_events(events);
            }
        }
        match &self.backend {
            InputBackendHandle::Virtio(b) => {
                let mut frame = Vec::with_capacity(events.len() + 1);
                frame.extend_from_slice(events);
                if frame.last().map(|e| e.type_ != EV_SYN).unwrap_or(true) {
                    frame.push(VirtioInputEvent::sync());
                }
                b.push_events(&frame);
                self.device.pump_rx()
            }
            InputBackendHandle::AvpHidKeyboard(b) => {
                let mut queued = 0usize;
                for ev in events {
                    if ev.type_ == EV_KEY && b.push_evdev_key(ev.code, ev.value != 0) {
                        queued += 1;
                    }
                }
                if queued == 0 {
                    return 0;
                }
                self.device.pump_rx()
            }
        }
    }

    /// Flush any queued events if the guest has newly replenished `eventq`.
    pub fn pump(&self) -> usize {
        let pending = match &self.backend {
            InputBackendHandle::Virtio(b) => b.pending_len(),
            InputBackendHandle::AvpHidKeyboard(b) => b.pending_len(),
        };
        if pending == 0 {
            return 0;
        }
        self.device.pump_rx()
    }

    /// Inject a single keyboard key press or release.
    pub fn send_key(&self, evdev_code: u16, pressed: bool) -> usize {
        self.send_frame(&[VirtioInputEvent::key(evdev_code, pressed)])
    }

    /// Inject a key tap (press + release).
    pub fn send_key_tap(&self, evdev_code: u16) -> usize {
        let a = self.send_key(evdev_code, true);
        let b = self.send_key(evdev_code, false);
        a + b
    }

    /// Inject a key chord like `Cmd+Space` or `Ctrl+C` (press all modifiers, tap key, release modifiers).
    pub fn send_key_combo(&self, modifiers: &[u16], key: u16) -> usize {
        let mut delivered = 0;
        for &m in modifiers {
            delivered += self.send_key(m, true);
        }
        delivered += self.send_key(key, true);
        delivered += self.send_key(key, false);
        for &m in modifiers.iter().rev() {
            delivered += self.send_key(m, false);
        }
        delivered
    }

    /// Move absolute pointer to normalized coordinates `(0..=32767, 0..=32767)`.
    pub fn send_mouse_abs(&self, x_norm: u32, y_norm: u32) -> usize {
        let x = x_norm.min(ABS_COORD_MAX) as i32;
        let y = y_norm.min(ABS_COORD_MAX) as i32;
        self.send_frame(&[
            VirtioInputEvent::abs(ABS_X, x),
            VirtioInputEvent::abs(ABS_Y, y),
        ])
    }

    /// Press or release a mouse button, optionally updating absolute position atomically.
    pub fn send_mouse_button(
        &self,
        button: MouseButton,
        pressed: bool,
        pos_norm: Option<(u32, u32)>,
    ) -> usize {
        let mut evs = Vec::with_capacity(3);
        if let Some((x, y)) = pos_norm {
            evs.push(VirtioInputEvent::abs(ABS_X, x.min(ABS_COORD_MAX) as i32));
            evs.push(VirtioInputEvent::abs(ABS_Y, y.min(ABS_COORD_MAX) as i32));
        }
        evs.push(VirtioInputEvent::key(button.to_evdev(), pressed));
        self.send_frame(&evs)
    }

    /// Scroll vertically (`dy`) and/or horizontally (`dx`). Positive `dy` scrolls up.
    pub fn send_mouse_scroll(&self, dx: i32, dy: i32) -> usize {
        let mut evs = Vec::with_capacity(2);
        if dx != 0 {
            evs.push(VirtioInputEvent::rel(REL_HWHEEL, dx));
        }
        if dy != 0 {
            evs.push(VirtioInputEvent::rel(REL_WHEEL, dy));
        }
        self.send_frame(&evs)
    }

    /// Returns `true` when this handle is backed by `AppleVirtualPlatformHIDBridge`
    /// with a native macOS Virtual Trackpad (`device_index = 1`).
    pub fn has_avp_trackpad(&self) -> bool {
        matches!(self.backend, InputBackendHandle::AvpHidKeyboard(_))
    }

    /// Inject a native macOS trackpad smooth scroll event (line + pixel deltas, phase, momentum).
    pub fn send_scroll_precise(
        &self,
        dx_lines: f64,
        dy_lines: f64,
        dx_pixels: f64,
        dy_pixels: f64,
        phase: crate::avp_hid::GesturePhase,
        momentum: crate::avp_hid::ScrollMomentum,
    ) -> usize {
        match &self.backend {
            InputBackendHandle::AvpHidKeyboard(b) => {
                b.push_scroll_precise(dx_lines, dy_lines, dx_pixels, dy_pixels, phase, momentum);
                self.device.pump_rx()
            }
            InputBackendHandle::Virtio(_) => 0,
        }
    }

    /// Inject a native macOS pinch-to-zoom (`Scale`) gesture event.
    pub fn send_magnify(&self, magnification: f64, phase: crate::avp_hid::GesturePhase) -> usize {
        match &self.backend {
            InputBackendHandle::AvpHidKeyboard(b) => {
                b.push_magnify(magnification, phase);
                self.device.pump_rx()
            }
            InputBackendHandle::Virtio(_) => 0,
        }
    }

    /// Inject a native macOS two-finger rotation (`Rotation`) gesture event (in degrees).
    pub fn send_rotate(&self, rotation_deg: f64, phase: crate::avp_hid::GesturePhase) -> usize {
        match &self.backend {
            InputBackendHandle::AvpHidKeyboard(b) => {
                b.push_rotate(rotation_deg, phase);
                self.device.pump_rx()
            }
            InputBackendHandle::Virtio(_) => 0,
        }
    }

    /// Inject a native macOS two-finger double-tap Smart Zoom (`ZoomToggle`) gesture event.
    pub fn send_smart_magnify(&self) -> usize {
        match &self.backend {
            InputBackendHandle::AvpHidKeyboard(b) => {
                b.push_smart_magnify();
                self.device.pump_rx()
            }
            InputBackendHandle::Virtio(_) => 0,
        }
    }

    /// Inject a native macOS multi-finger swipe (`NavigationSwipe` or `DockSwipe`) gesture event.
    pub fn send_swipe(
        &self,
        kind: crate::avp_hid::SwipeKind,
        direction: crate::avp_hid::SwipeDirection,
        phase: crate::avp_hid::GesturePhase,
        progress: f64,
    ) -> usize {
        match &self.backend {
            InputBackendHandle::AvpHidKeyboard(b) => {
                b.push_swipe(kind, direction, phase, progress);
                self.device.pump_rx()
            }
            InputBackendHandle::Virtio(_) => 0,
        }
    }
}

/// Convert display pixel coordinates `(x, y)` inside `(width, height)` into
/// VirtIO absolute coordinates `(0..=32767, 0..=32767)`.
pub fn pixels_to_abs(x: f64, y: f64, width: u32, height: u32) -> (u32, u32) {
    let w = width.max(1) as f64;
    let h = height.max(1) as f64;
    let nx = ((x / w).clamp(0.0, 1.0) * (ABS_COORD_MAX as f64)).round() as u32;
    let ny = ((y / h).clamp(0.0, 1.0) * (ABS_COORD_MAX as f64)).round() as u32;
    (nx.min(ABS_COORD_MAX), ny.min(ABS_COORD_MAX))
}

/// Map a US-QWERTY ASCII character to `(evdev_keycode, needs_shift)`.
pub fn ascii_char_to_evdev(ch: char) -> Option<(u16, bool)> {
    Some(match ch {
        'a' => (KEY_A, false),
        'b' => (KEY_B, false),
        'c' => (KEY_C, false),
        'd' => (KEY_D, false),
        'e' => (KEY_E, false),
        'f' => (KEY_F, false),
        'g' => (KEY_G, false),
        'h' => (KEY_H, false),
        'i' => (KEY_I, false),
        'j' => (KEY_J, false),
        'k' => (KEY_K, false),
        'l' => (KEY_L, false),
        'm' => (KEY_M, false),
        'n' => (KEY_N, false),
        'o' => (KEY_O, false),
        'p' => (KEY_P, false),
        'q' => (KEY_Q, false),
        'r' => (KEY_R, false),
        's' => (KEY_S, false),
        't' => (KEY_T, false),
        'u' => (KEY_U, false),
        'v' => (KEY_V, false),
        'w' => (KEY_W, false),
        'x' => (KEY_X, false),
        'y' => (KEY_Y, false),
        'z' => (KEY_Z, false),
        'A' => (KEY_A, true),
        'B' => (KEY_B, true),
        'C' => (KEY_C, true),
        'D' => (KEY_D, true),
        'E' => (KEY_E, true),
        'F' => (KEY_F, true),
        'G' => (KEY_G, true),
        'H' => (KEY_H, true),
        'I' => (KEY_I, true),
        'J' => (KEY_J, true),
        'K' => (KEY_K, true),
        'L' => (KEY_L, true),
        'M' => (KEY_M, true),
        'N' => (KEY_N, true),
        'O' => (KEY_O, true),
        'P' => (KEY_P, true),
        'Q' => (KEY_Q, true),
        'R' => (KEY_R, true),
        'S' => (KEY_S, true),
        'T' => (KEY_T, true),
        'U' => (KEY_U, true),
        'V' => (KEY_V, true),
        'W' => (KEY_W, true),
        'X' => (KEY_X, true),
        'Y' => (KEY_Y, true),
        'Z' => (KEY_Z, true),
        '1' => (KEY_1, false),
        '2' => (KEY_2, false),
        '3' => (KEY_3, false),
        '4' => (KEY_4, false),
        '5' => (KEY_5, false),
        '6' => (KEY_6, false),
        '7' => (KEY_7, false),
        '8' => (KEY_8, false),
        '9' => (KEY_9, false),
        '0' => (KEY_0, false),
        '!' => (KEY_1, true),
        '@' => (KEY_2, true),
        '#' => (KEY_3, true),
        '$' => (KEY_4, true),
        '%' => (KEY_5, true),
        '^' => (KEY_6, true),
        '&' => (KEY_7, true),
        '*' => (KEY_8, true),
        '(' => (KEY_9, true),
        ')' => (KEY_0, true),
        '-' => (KEY_MINUS, false),
        '_' => (KEY_MINUS, true),
        '=' => (KEY_EQUAL, false),
        '+' => (KEY_EQUAL, true),
        '[' => (KEY_LEFTBRACE, false),
        '{' => (KEY_LEFTBRACE, true),
        ']' => (KEY_RIGHTBRACE, false),
        '}' => (KEY_RIGHTBRACE, true),
        '\\' => (KEY_BACKSLASH, false),
        '|' => (KEY_BACKSLASH, true),
        ';' => (KEY_SEMICOLON, false),
        ':' => (KEY_SEMICOLON, true),
        '\'' => (KEY_APOSTROPHE, false),
        '"' => (KEY_APOSTROPHE, true),
        '`' => (KEY_GRAVE, false),
        '~' => (KEY_GRAVE, true),
        ',' => (KEY_COMMA, false),
        '<' => (KEY_COMMA, true),
        '.' => (KEY_DOT, false),
        '>' => (KEY_DOT, true),
        '/' => (KEY_SLASH, false),
        '?' => (KEY_SLASH, true),
        ' ' => (KEY_SPACE, false),
        '\t' => (KEY_TAB, false),
        '\n' | '\r' => (KEY_ENTER, false),
        _ => return None,
    })
}

/// Map a human-readable key name (e.g. `"enter"`, `"cmd"`, `"space"`, `"a"`, `"f1"`)
/// to a Linux evdev `KEY_*` code.
pub fn key_name_to_evdev(name: &str) -> Option<u16> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.len() == 1 {
        let ch = lower.chars().next()?;
        if let Some((code, false)) = ascii_char_to_evdev(ch) {
            return Some(code);
        }
    }
    Some(match lower.as_str() {
        "esc" | "escape" => KEY_ESC,
        "enter" | "return" | "ret" => KEY_ENTER,
        "tab" => KEY_TAB,
        "space" | "spc" => KEY_SPACE,
        "backspace" | "bs" | "back" => KEY_BACKSPACE,
        "delete" | "del" | "forwarddelete" => KEY_DELETE,
        "insert" | "ins" => KEY_INSERT,
        "up" | "arrowup" => KEY_UP,
        "down" | "arrowdown" => KEY_DOWN,
        "left" | "arrowleft" => KEY_LEFT,
        "right" | "arrowright" => KEY_RIGHT,
        "home" => KEY_HOME,
        "end" => KEY_END,
        "pageup" | "pgup" => KEY_PAGEUP,
        "pagedown" | "pgdn" => KEY_PAGEDOWN,
        "shift" | "lshift" | "leftshift" => KEY_LEFTSHIFT,
        "rshift" | "rightshift" => KEY_RIGHTSHIFT,
        "ctrl" | "control" | "lctrl" | "leftctrl" => KEY_LEFTCTRL,
        "rctrl" | "rightctrl" => KEY_RIGHTCTRL,
        "alt" | "option" | "opt" | "lalt" | "leftalt" => KEY_LEFTALT,
        "ralt" | "roption" | "rightalt" => KEY_RIGHTALT,
        "cmd" | "command" | "meta" | "super" | "lcmd" | "lmeta" | "leftmeta" => KEY_LEFTMETA,
        "rcmd" | "rcommand" | "rmeta" | "rightmeta" => KEY_RIGHTMETA,
        "capslock" | "caps" => KEY_CAPSLOCK,
        "minus" => KEY_MINUS,
        "equal" | "equals" => KEY_EQUAL,
        "leftbracket" | "lbracket" => KEY_LEFTBRACE,
        "rightbracket" | "rbracket" => KEY_RIGHTBRACE,
        "backslash" => KEY_BACKSLASH,
        "semicolon" => KEY_SEMICOLON,
        "apostrophe" | "quote" => KEY_APOSTROPHE,
        "grave" | "backquote" => KEY_GRAVE,
        "comma" => KEY_COMMA,
        "dot" | "period" => KEY_DOT,
        "slash" => KEY_SLASH,
        "f1" => KEY_F1,
        "f2" => KEY_F2,
        "f3" => KEY_F3,
        "f4" => KEY_F4,
        "f5" => KEY_F5,
        "f6" => KEY_F6,
        "f7" => KEY_F7,
        "f8" => KEY_F8,
        "f9" => KEY_F9,
        "f10" => KEY_F10,
        "f11" => KEY_F11,
        "f12" => KEY_F12,
        "mute" => KEY_MUTE,
        "volumeup" => KEY_VOLUMEUP,
        "volumedown" => KEY_VOLUMEDOWN,
        _ => return None,
    })
}

/// Map a macOS Carbon / AppKit `NSEvent.keyCode` (`kVK_*`) to a Linux evdev `KEY_*` code.
pub fn macos_vk_to_evdev(vk: u16) -> Option<u16> {
    Some(match vk {
        0x00 => KEY_A,
        0x01 => KEY_S,
        0x02 => KEY_D,
        0x03 => KEY_F,
        0x04 => KEY_H,
        0x05 => KEY_G,
        0x06 => KEY_Z,
        0x07 => KEY_X,
        0x08 => KEY_C,
        0x09 => KEY_V,
        0x0a => KEY_102ND, // ISO Section
        0x0b => KEY_B,
        0x0c => KEY_Q,
        0x0d => KEY_W,
        0x0e => KEY_E,
        0x0f => KEY_R,
        0x10 => KEY_Y,
        0x11 => KEY_T,
        0x12 => KEY_1,
        0x13 => KEY_2,
        0x14 => KEY_3,
        0x15 => KEY_4,
        0x16 => KEY_6,
        0x17 => KEY_5,
        0x18 => KEY_EQUAL,
        0x19 => KEY_9,
        0x1a => KEY_7,
        0x1b => KEY_MINUS,
        0x1c => KEY_8,
        0x1d => KEY_0,
        0x1e => KEY_RIGHTBRACE,
        0x1f => KEY_O,
        0x20 => KEY_U,
        0x21 => KEY_LEFTBRACE,
        0x22 => KEY_I,
        0x23 => KEY_P,
        0x24 => KEY_ENTER,
        0x25 => KEY_L,
        0x26 => KEY_J,
        0x27 => KEY_APOSTROPHE,
        0x28 => KEY_K,
        0x29 => KEY_SEMICOLON,
        0x2a => KEY_BACKSLASH,
        0x2b => KEY_COMMA,
        0x2c => KEY_SLASH,
        0x2d => KEY_N,
        0x2e => KEY_M,
        0x2f => KEY_DOT,
        0x30 => KEY_TAB,
        0x31 => KEY_SPACE,
        0x32 => KEY_GRAVE,
        0x33 => KEY_BACKSPACE,
        0x35 => KEY_ESC,
        0x36 => KEY_RIGHTMETA,
        0x37 => KEY_LEFTMETA,
        0x38 => KEY_LEFTSHIFT,
        0x39 => KEY_CAPSLOCK,
        0x3a => KEY_LEFTALT,
        0x3b => KEY_LEFTCTRL,
        0x3c => KEY_RIGHTSHIFT,
        0x3d => KEY_RIGHTALT,
        0x3e => KEY_RIGHTCTRL,
        0x40 => KEY_F17,
        0x41 => KEY_KPDOT,
        0x43 => KEY_KPASTERISK,
        0x45 => KEY_KPPLUS,
        0x47 => KEY_NUMLOCK,
        0x48 => KEY_VOLUMEUP,
        0x49 => KEY_VOLUMEDOWN,
        0x4a => KEY_MUTE,
        0x4b => KEY_KPSLASH,
        0x4c => KEY_KPENTER,
        0x4e => KEY_KPMINUS,
        0x4f => KEY_F18,
        0x50 => KEY_F19,
        0x51 => KEY_KPEQUAL,
        0x52 => KEY_KP0,
        0x53 => KEY_KP1,
        0x54 => KEY_KP2,
        0x55 => KEY_KP3,
        0x56 => KEY_KP4,
        0x57 => KEY_KP5,
        0x58 => KEY_KP6,
        0x59 => KEY_KP7,
        0x5a => KEY_F20,
        0x5b => KEY_KP8,
        0x5c => KEY_KP9,
        0x60 => KEY_F5,
        0x61 => KEY_F6,
        0x62 => KEY_F7,
        0x63 => KEY_F3,
        0x64 => KEY_F8,
        0x65 => KEY_F9,
        0x67 => KEY_F11,
        0x69 => KEY_F13,
        0x6a => KEY_F16,
        0x6b => KEY_F14,
        0x6d => KEY_F10,
        0x6f => KEY_F12,
        0x71 => KEY_F15,
        0x72 => KEY_INSERT,
        0x73 => KEY_HOME,
        0x74 => KEY_PAGEUP,
        0x75 => KEY_DELETE,
        0x76 => KEY_F4,
        0x77 => KEY_END,
        0x78 => KEY_F2,
        0x79 => KEY_PAGEDOWN,
        0x7a => KEY_F1,
        0x7b => KEY_LEFT,
        0x7c => KEY_RIGHT,
        0x7d => KEY_DOWN,
        0x7e => KEY_UP,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_config_queries_report_name_ids_and_ev_bits() {
        let kbd = VirtioInputBackend::new(VirtioInputKind::Keyboard);
        assert_eq!(kbd.pci_device_id(), VIRTIO_PCI_DEVICE_INPUT);
        assert_eq!(kbd.pci_subsystem_device_id(), 18);

        // Query ID_NAME
        kbd.write_config(0, 1, VIRTIO_INPUT_CFG_ID_NAME as u64);
        kbd.write_config(1, 1, 0);
        let size = kbd.read_config(2, 1) as usize;
        assert_eq!(size, b"Nai VirtIO Keyboard".len());
        let mut name = Vec::new();
        for i in 0..size {
            name.push(kbd.read_config(8 + i as u64, 1) as u8);
        }
        assert_eq!(name, b"Nai VirtIO Keyboard");

        // Query EV_KEY bitmap: KEY_A (30) must be set
        kbd.write_config(
            0,
            2,
            ((EV_KEY as u64) << 8) | (VIRTIO_INPUT_CFG_EV_BITS as u64),
        );
        let bm_size = kbd.read_config(2, 1) as usize;
        assert!(bm_size >= 29);
        let byte = kbd.read_config(8 + (KEY_A / 8) as u64, 1) as u8;
        assert_ne!(byte & (1 << (KEY_A % 8)), 0);
    }

    #[test]
    fn tablet_config_queries_report_abs_and_buttons() {
        let tab = VirtioInputBackend::new(VirtioInputKind::Tablet);

        // Query ABS_INFO for ABS_X
        tab.write_config(0, 1, VIRTIO_INPUT_CFG_ABS_INFO as u64);
        tab.write_config(1, 1, ABS_X as u64);
        assert_eq!(tab.read_config(2, 1), 20);
        assert_eq!(tab.read_config(8, 4), 0); // min
        assert_eq!(tab.read_config(12, 4), ABS_COORD_MAX as u64); // max

        // Query EV_KEY for BTN_LEFT (0x110 = 272 -> byte 34, bit 0)
        tab.write_config(0, 1, VIRTIO_INPUT_CFG_EV_BITS as u64);
        tab.write_config(1, 1, EV_KEY as u64);
        let sz = tab.read_config(2, 1) as usize;
        assert!(sz > 34);
        let b = tab.read_config(8 + 34, 1) as u8;
        assert_ne!(b & 1, 0);
    }

    #[test]
    fn key_and_pixel_mappings_cover_common_inputs() {
        assert_eq!(ascii_char_to_evdev('a'), Some((KEY_A, false)));
        assert_eq!(ascii_char_to_evdev('A'), Some((KEY_A, true)));
        assert_eq!(ascii_char_to_evdev('!'), Some((KEY_1, true)));
        assert_eq!(key_name_to_evdev("cmd"), Some(KEY_LEFTMETA));
        assert_eq!(key_name_to_evdev("enter"), Some(KEY_ENTER));
        assert_eq!(macos_vk_to_evdev(0x37), Some(KEY_LEFTMETA));
        assert_eq!(macos_vk_to_evdev(0x24), Some(KEY_ENTER));
        assert_eq!(pixels_to_abs(640.0, 400.0, 1280, 800), (16384, 16384));
    }

    #[test]
    fn serial_hid_fallback_encodes_soh_keyboard_and_relative_mouse_frames() {
        use crate::bus::{MmioDevice, NullIrqSink};
        let uart = Arc::new(crate::platform::Pl011Uart::new(
            Arc::new(NullIrqSink),
            33,
            None,
        ));
        let fb = SerialHidFallback::new(Arc::clone(&uart), 1280, 800);

        // Press LeftShift + 'a' -> SOH k 2 4 0 0 0 0
        fb.send_events(&[VirtioInputEvent::key(KEY_LEFTSHIFT, true)]);
        fb.send_events(&[VirtioInputEvent::key(KEY_A, true)]);
        fb.send_events(&[VirtioInputEvent::key(KEY_A, false)]);
        fb.send_events(&[VirtioInputEvent::key(KEY_LEFTSHIFT, false)]);

        let mut drained = Vec::new();
        while (uart.read(0x18, 4) & (1 << 4)) == 0 {
            drained.push((uart.read(0x00, 4) & 0xff) as u8);
        }
        let text = String::from_utf8(drained).unwrap();
        assert!(text.contains("\x01k 2 0 0 0 0 0 0\n"), "got: {text:?}");
        assert!(text.contains("\x01k 2 4 0 0 0 0 0\n"), "got: {text:?}");
        assert!(text.contains("\x01k 0 0 0 0 0 0 0\n"), "got: {text:?}");

        // Absolute mouse move + left click -> homes once, then exact relative move + button mask
        let (xn, yn) = pixels_to_abs(400.0, 300.0, 1280, 800);
        fb.send_events(&[
            VirtioInputEvent::abs(ABS_X, xn as i32),
            VirtioInputEvent::abs(ABS_Y, yn as i32),
            VirtioInputEvent::key(BTN_LEFT, true),
        ]);
        let mut drained_m = Vec::new();
        while (uart.read(0x18, 4) & (1 << 4)) == 0 {
            drained_m.push((uart.read(0x00, 4) & 0xff) as u8);
        }
        let mtext = String::from_utf8(drained_m).unwrap();
        assert!(mtext.contains("\x01r -1344 -864 0\n"), "got: {mtext:?}");
        assert!(mtext.contains("\x01r 400 300 1\n"), "got: {mtext:?}");
    }
}
