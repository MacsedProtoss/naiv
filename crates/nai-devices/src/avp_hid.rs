//! Apple Virtual Platform HID Bridge (`AppleVirtualPlatformHIDBridge`, PCI `0x106b:0x1a04`).
//!
//! On macOS ARM64 guests (macOS 14+ / 27.x), `AppleVirtIOInputKeyboard` (`0x1af4:0x1052`)
//! creates an `IOHIDInterface` that lacks `ProductID`/`HIDDefaultBehavior` so neither
//! `AppleUserHIDEventDriver` nor `AppleTopCaseHIDEventDriver` binds to it.
//!
//! Instead, Apple's `Virtualization.framework` exposes `AppleVirtualPlatformHIDBridge`
//! (`0x106b:0x1a04`, matched by `AppleVirtualPlatform.kext` via `IOVirtIOPrimaryMatch = 0x1a04106b`),
//! which publishes an `IOHIDEventService` directly to macOS `WindowServer` over two VirtIO queues:
//! - Queue 0 (`eventq`, host -> guest):
//!   - Opcode `1` (Attach): 14-byte header `[device_index: u8, opcode: u8 = 1, vendor_id: u16,
//!     product_id: u16, usage_page: u32, usage: u32]` + optional `IOCFSerialize` properties dict.
//!   - Opcode `2` (Dispatch `IOHIDEvent`): 2-byte header `[device_index: u8, opcode: u8 = 2]` +
//!     serialized `IOHIDEvent` bytes (identical to `IOHIDEventReadBytes(IOHIDEventCreateKeyboardEvent(...))`).
//! - Queue 1 (`cmdq`, guest -> host):
//!   - Opcode `1` (`setProperties`), Opcode `2` (`copyProperty`).

use crate::bus::GuestMemory;
use crate::input::*;
use crate::virtio::{
    Descriptor, PCI_VENDOR_APPLE, VIRTIO_PCI_DEVICE_APPLE_HID, VirtioBackend,
};
use parking_lot::Mutex;
use std::collections::VecDeque;

const AVP_HID_MAX_PENDING: usize = 2048;

const AVP_HID_OP_ATTACH: u8 = 1;
const AVP_HID_OP_EVENT: u8 = 2;

const HID_VENDOR_APPLE: u16 = 0x05ac;
const HID_PRODUCT_AVP_KEYBOARD: u16 = 0x0001;
const HID_PAGE_GENERIC_DESKTOP: u32 = 0x0001;
const HID_USAGE_GD_KEYBOARD: u32 = 0x0006;
const HID_PAGE_KEYBOARD_OR_KEYPAD: u16 = 0x0007;

/// Serialized `IOHIDEvent` keyboard event payload length (matches macOS `IOHIDEventGetDataLength`).
pub const IOHID_KEYBOARD_EVENT_LEN: usize = 60;

struct AvpHidInner {
    attached: bool,
    pending: VecDeque<Vec<u8>>,
}

/// VirtIO backend implementing Apple's `AppleVirtualPlatformHIDBridge` (`0x106b:0x1a04`)
/// with a single virtual Apple keyboard service at `device_index = 0`.
pub struct AvpHidKeyboardBackend {
    inner: Mutex<AvpHidInner>,
}

impl AvpHidKeyboardBackend {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AvpHidInner {
                attached: false,
                pending: VecDeque::with_capacity(256),
            }),
        }
    }

    /// Encode the 14-byte Opcode 1 (Attach) packet for `device_index = 0` (Apple Keyboard).
    pub fn encode_attach_keyboard() -> [u8; 14] {
        let mut msg = [0u8; 14];
        msg[0] = 0; // device_index = 0
        msg[1] = AVP_HID_OP_ATTACH;
        msg[2..4].copy_from_slice(&HID_VENDOR_APPLE.to_le_bytes());
        msg[4..6].copy_from_slice(&HID_PRODUCT_AVP_KEYBOARD.to_le_bytes());
        msg[6..10].copy_from_slice(&HID_PAGE_GENERIC_DESKTOP.to_le_bytes());
        msg[10..14].copy_from_slice(&HID_USAGE_GD_KEYBOARD.to_le_bytes());
        msg
    }

    /// Encode a 60-byte serialized `IOHIDEvent` keyboard payload matching
    /// `IOHIDEventCreateKeyboardEvent(kCFAllocatorDefault, 0, usage_page, usage, down, 0)`.
    pub fn encode_iohid_keyboard_event(usage_page: u16, usage: u16, pressed: bool) -> [u8; IOHID_KEYBOARD_EVENT_LEN] {
        let mut buf = [0u8; IOHID_KEYBOARD_EVENT_LEN];
        // 0..8: timestamp = 0 (guest fills mach_absolute_time)
        // 8..16: sender_id = 0
        // 16..20: header options = 1
        buf[16..20].copy_from_slice(&1u32.to_le_bytes());
        // 20..24: depth = 0
        // 24..28: event_count = 1
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        // --- IOHIDKeyboardEventData (32 bytes at offset 28..60) ---
        // 28..32: size = 32 (0x20)
        buf[28..32].copy_from_slice(&32u32.to_le_bytes());
        // 32..36: type = kIOHIDEventTypeKeyboard (3)
        buf[32..36].copy_from_slice(&3u32.to_le_bytes());
        // 36..40: options = 1
        buf[36..40].copy_from_slice(&1u32.to_le_bytes());
        // 40..44: reserved = 0
        // 44..46: usagePage (u16 LE)
        buf[44..46].copy_from_slice(&usage_page.to_le_bytes());
        // 46..48: usage (u16 LE)
        buf[46..48].copy_from_slice(&usage.to_le_bytes());
        // 48..52: down (u32 LE)
        buf[48..52].copy_from_slice(&(u32::from(pressed)).to_le_bytes());
        // 52..56: flags = 0
        // 56..60: repeat/pressCount = 1
        buf[56..60].copy_from_slice(&1u32.to_le_bytes());
        buf
    }

    /// Encode a 62-byte Queue-0 Opcode 2 (`DispatchEvent`) message for an evdev keycode.
    pub fn encode_evdev_key_message(evdev_code: u16, pressed: bool) -> Option<Vec<u8>> {
        let (usage_page, usage) = evdev_to_hid_usage(evdev_code)?;
        let payload = Self::encode_iohid_keyboard_event(usage_page, usage, pressed);
        let mut msg = Vec::with_capacity(2 + IOHID_KEYBOARD_EVENT_LEN);
        msg.push(0); // device_index = 0
        msg.push(AVP_HID_OP_EVENT);
        msg.extend_from_slice(&payload);
        Some(msg)
    }

    /// Enqueue a keyboard key press/release (translated from Linux evdev keycode to USB HID).
    /// Returns `true` if the keycode was recognized and queued.
    pub fn push_evdev_key(&self, evdev_code: u16, pressed: bool) -> bool {
        let Some(msg) = Self::encode_evdev_key_message(evdev_code, pressed) else {
            return false;
        };
        let mut g = self.inner.lock();
        if g.pending.len() >= AVP_HID_MAX_PENDING {
            g.pending.pop_front();
        }
        g.pending.push_back(msg);
        true
    }

    pub fn pending_len(&self) -> usize {
        self.inner.lock().pending.len()
    }

    pub fn is_attached(&self) -> bool {
        self.inner.lock().attached
    }
}

impl Default for AvpHidKeyboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn write_to_writable_chain(chain: &[Descriptor], mem: &dyn GuestMemory, data: &[u8]) -> Option<u32> {
    let total_cap: usize = chain
        .iter()
        .filter(|d| d.is_write_only())
        .map(|d| d.len as usize)
        .sum();
    if total_cap < data.len() {
        return None;
    }
    let mut off = 0usize;
    for d in chain.iter().filter(|d| d.is_write_only()) {
        if off >= data.len() {
            break;
        }
        let chunk = (d.len as usize).min(data.len() - off);
        if mem.write_bytes(d.addr, &data[off..off + chunk]).is_err() {
            return None;
        }
        off += chunk;
    }
    Some(off as u32)
}

impl VirtioBackend for AvpHidKeyboardBackend {
    fn pci_vendor_id(&self) -> u16 {
        PCI_VENDOR_APPLE
    }

    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_APPLE_HID
    }

    fn pci_class_code(&self) -> u32 {
        // Other input controller
        0x09_80_00
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn num_queues(&self) -> usize {
        // Queue 0: eventq (host -> guest), Queue 1: cmdq (guest -> host)
        2
    }

    fn read_config(&self, _offset: u64, _size: u8) -> u64 {
        0
    }

    fn on_reset(&self) {
        let mut g = self.inner.lock();
        g.attached = false;
        g.pending.clear();
        tracing::debug!("avp-hid: reset");
    }

    fn on_restore_active(&self) {
        let mut g = self.inner.lock();
        g.attached = true;
        tracing::debug!("avp-hid: restored active bridge (attached=true)");
    }

    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        match q_idx {
            // Queue 0: eventq (host -> guest)
            0 => {
                let mut g = self.inner.lock();
                if !g.attached {
                    let attach = Self::encode_attach_keyboard();
                    let written = write_to_writable_chain(chain, mem, &attach)?;
                    g.attached = true;
                    tracing::info!(
                        bytes = written,
                        "avp-hid: attached virtual Apple keyboard (device_index=0)"
                    );
                    return Some(written);
                }
                let msg = g.pending.pop_front()?;
                drop(g);
                write_to_writable_chain(chain, mem, &msg)
            }
            // Queue 1: cmdq (guest -> host: setProperties=1, copyProperty=2)
            1 => {
                if let Some(d) = chain.iter().find(|d| !d.is_write_only() && d.len >= 2) {
                    let mut hdr = [0u8; 2];
                    if mem.read_bytes(d.addr, &mut hdr).is_ok() {
                        tracing::debug!(
                            device_index = hdr[0],
                            opcode = hdr[1],
                            req_len = d.len,
                            "avp-hid: cmdq request"
                        );
                    }
                }
                // Acknowledge command (empty response for absent properties / ok for setProperties)
                Some(0)
            }
            _ => Some(0),
        }
    }
}

/// Map a Linux evdev keycode (`KEY_*`) to `(USB HID Usage Page, USB HID Usage ID)`.
pub fn evdev_to_hid_usage(evdev_code: u16) -> Option<(u16, u16)> {
    let usage: u16 = match evdev_code {
        KEY_A => 0x04,
        KEY_B => 0x05,
        KEY_C => 0x06,
        KEY_D => 0x07,
        KEY_E => 0x08,
        KEY_F => 0x09,
        KEY_G => 0x0a,
        KEY_H => 0x0b,
        KEY_I => 0x0c,
        KEY_J => 0x0d,
        KEY_K => 0x0e,
        KEY_L => 0x0f,
        KEY_M => 0x10,
        KEY_N => 0x11,
        KEY_O => 0x12,
        KEY_P => 0x13,
        KEY_Q => 0x14,
        KEY_R => 0x15,
        KEY_S => 0x16,
        KEY_T => 0x17,
        KEY_U => 0x18,
        KEY_V => 0x19,
        KEY_W => 0x1a,
        KEY_X => 0x1b,
        KEY_Y => 0x1c,
        KEY_Z => 0x1d,
        KEY_1 => 0x1e,
        KEY_2 => 0x1f,
        KEY_3 => 0x20,
        KEY_4 => 0x21,
        KEY_5 => 0x22,
        KEY_6 => 0x23,
        KEY_7 => 0x24,
        KEY_8 => 0x25,
        KEY_9 => 0x26,
        KEY_0 => 0x27,
        KEY_ENTER => 0x28,
        KEY_ESC => 0x29,
        KEY_BACKSPACE => 0x2a,
        KEY_TAB => 0x2b,
        KEY_SPACE => 0x2c,
        KEY_MINUS => 0x2d,
        KEY_EQUAL => 0x2e,
        KEY_LEFTBRACE => 0x2f,
        KEY_RIGHTBRACE => 0x30,
        KEY_BACKSLASH => 0x31,
        KEY_SEMICOLON => 0x33,
        KEY_APOSTROPHE => 0x34,
        KEY_GRAVE => 0x35,
        KEY_COMMA => 0x36,
        KEY_DOT => 0x37,
        KEY_SLASH => 0x38,
        KEY_CAPSLOCK => 0x39,
        KEY_F1 => 0x3a,
        KEY_F2 => 0x3b,
        KEY_F3 => 0x3c,
        KEY_F4 => 0x3d,
        KEY_F5 => 0x3e,
        KEY_F6 => 0x3f,
        KEY_F7 => 0x40,
        KEY_F8 => 0x41,
        KEY_F9 => 0x42,
        KEY_F10 => 0x43,
        KEY_F11 => 0x44,
        KEY_F12 => 0x45,
        KEY_SCROLLLOCK => 0x47,
        KEY_INSERT => 0x49,
        KEY_HOME => 0x4a,
        KEY_PAGEUP => 0x4b,
        KEY_DELETE => 0x4c,
        KEY_END => 0x4d,
        KEY_PAGEDOWN => 0x4e,
        KEY_RIGHT => 0x4f,
        KEY_LEFT => 0x50,
        KEY_DOWN => 0x51,
        KEY_UP => 0x52,
        KEY_NUMLOCK => 0x53,
        KEY_KPSLASH => 0x54,
        KEY_KPASTERISK => 0x55,
        KEY_KPMINUS => 0x56,
        KEY_KPPLUS => 0x57,
        KEY_KPENTER => 0x58,
        KEY_KP1 => 0x59,
        KEY_KP2 => 0x5a,
        KEY_KP3 => 0x5b,
        KEY_KP4 => 0x5c,
        KEY_KP5 => 0x5d,
        KEY_KP6 => 0x5e,
        KEY_KP7 => 0x5f,
        KEY_KP8 => 0x60,
        KEY_KP9 => 0x61,
        KEY_KP0 => 0x62,
        KEY_KPDOT => 0x63,
        KEY_KPEQUAL => 0x67,
        KEY_LEFTCTRL => 0xe0,
        KEY_LEFTSHIFT => 0xe1,
        KEY_LEFTALT => 0xe2,
        KEY_LEFTMETA => 0xe3,
        KEY_RIGHTCTRL => 0xe4,
        KEY_RIGHTSHIFT => 0xe5,
        KEY_RIGHTALT => 0xe6,
        KEY_RIGHTMETA => 0xe7,
        _ => return None,
    };
    Some((HID_PAGE_KEYBOARD_OR_KEYPAD, usage))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestMem(Mutex<Vec<u8>>);
    impl TestMem {
        fn new(size: usize) -> Self {
            Self(Mutex::new(vec![0u8; size]))
        }
    }
    impl GuestMemory for TestMem {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            let g = self.0.lock();
            let off = gpa as usize;
            dst.copy_from_slice(&g[off..off + dst.len()]);
            Ok(())
        }
        fn write_bytes(&self, gpa: u64, src: &[u8]) -> anyhow::Result<()> {
            let mut g = self.0.lock();
            let off = gpa as usize;
            g[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn encode_attach_and_key_event_matches_macos_iohid_wire_format() {
        let attach = AvpHidKeyboardBackend::encode_attach_keyboard();
        assert_eq!(
            attach,
            [0x00, 0x01, 0xac, 0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00]
        );

        let ev_a_down = AvpHidKeyboardBackend::encode_iohid_keyboard_event(0x07, 0x04, true);
        let expected_hex = "000000000000000000000000000000000100000000000000010000002000000003000000010000000000000007000400010000000000000001000000";
        let actual_hex: String = ev_a_down.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual_hex, expected_hex);

        let ev_a_up = AvpHidKeyboardBackend::encode_iohid_keyboard_event(0x07, 0x04, false);
        assert_eq!(u32::from_le_bytes(ev_a_up[48..52].try_into().unwrap()), 0);
    }

    #[test]
    fn backend_attaches_first_then_delivers_keys_and_resets() {
        let mem = TestMem::new(0x10000);
        let backend = AvpHidKeyboardBackend::new();
        assert_eq!(backend.pci_vendor_id(), 0x106b);
        assert_eq!(backend.pci_device_id(), 0x1a04);
        assert_eq!(backend.pci_subsystem_vendor_id(), 0x106b);
        assert_eq!(backend.pci_subsystem_device_id(), 0x1a04);
        assert!(!backend.is_attached());

        let chain = [Descriptor {
            addr: 0x1000,
            len: 256,
            flags: 2, // VRING_DESC_F_WRITE
        }];

        // First queue-0 descriptor triggers Attach
        let n = backend.process_chain(0, &chain, &mem).unwrap();
        assert_eq!(n, 14);
        assert!(backend.is_attached());
        let mut out = [0u8; 14];
        mem.read_bytes(0x1000, &mut out).unwrap();
        assert_eq!(out, AvpHidKeyboardBackend::encode_attach_keyboard());

        // No pending keys -> defers descriptor
        assert_eq!(backend.process_chain(0, &chain, &mem), None);

        // Push 'A' press -> delivers 62-byte opcode=2 message
        assert!(backend.push_evdev_key(KEY_A, true));
        let n2 = backend.process_chain(0, &chain, &mem).unwrap();
        assert_eq!(n2, 62);
        let mut msg = [0u8; 62];
        mem.read_bytes(0x1000, &mut msg).unwrap();
        assert_eq!(msg[0], 0);
        assert_eq!(msg[1], AVP_HID_OP_EVENT);
        assert_eq!(u16::from_le_bytes([msg[46], msg[47]]), 0x07);
        assert_eq!(u16::from_le_bytes([msg[48], msg[49]]), 0x04);

        // Reset clears attached flag; restore_active restores it
        backend.on_reset();
        assert!(!backend.is_attached());
        backend.on_restore_active();
        assert!(backend.is_attached());
    }
}
