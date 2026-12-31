//! Apple Virtual Platform HID Bridge (`AppleVirtualPlatformHIDBridge`, PCI `0x106b:0x1a04`).
//!
//! On macOS ARM64 guests (macOS 14+ / 27.x), `AppleVirtualPlatformHIDBridge` (`0x106b:0x1a04`,
//! matched by `AppleVirtualPlatform.kext` via `IOVirtIOPrimaryMatch = 0x1a04106b`) multiplexes
//! virtual Apple HID devices onto a single VirtIO PCI device using a 1-byte `device_index` prefix,
//! publishing native `IOHIDEventService` instances directly to macOS `WindowServer`:
//! - `device_index = 0`: Virtual Apple Keyboard (`vendor=0x05ac, product=0x0001, page=0x01, usage=0x06`)
//! - `device_index = 1`: Virtual Apple Trackpad (`vendor=0x05ac, product=0x0002, page=0x01, usage=0x02`)
//!   with Apple's `IOCFSerialize` properties dictionary (`HIDScrollResolution = 400.0`,
//!   `HIDSupportsScrollAcceleration = false`, `DeviceUsagePairs = [(1,2),(1,1)]`), supporting native
//!   macOS smooth scrolling (with pixel deltas, gesture phases, momentum, and Digitizer-wrapped
//!   rubber-banding / two-finger swipe), pinch-to-zoom (`Scale`), rotation (`Rotation`),
//!   two-finger double-tap Smart Zoom (`ZoomToggle`), and multi-finger `NavigationSwipe`/`DockSwipe`.
//!
//! Wire protocol over the two VirtIO queues:
//! - Queue 0 (`eventq`, host -> guest):
//!   - Opcode `1` (Attach): 14-byte header `[device_index: u8, opcode: u8 = 1, vendor_id: u16,
//!     product_id: u16, usage_page: u32, usage: u32]` + optional NUL-terminated `IOCFSerialize` dict.
//!   - Opcode `2` (Dispatch `IOHIDEvent`): 2-byte header `[device_index: u8, opcode: u8 = 2]` +
//!     serialized `IOHIDEvent` bytes (bit-identical to macOS `IOHIDEventReadBytes`).
//! - Queue 1 (`cmdq`, guest -> host):
//!   - Opcode `1` (`setProperties`), Opcode `2` (`copyProperty`).

use crate::bus::GuestMemory;
use crate::input::*;
use crate::virtio::{Descriptor, VirtioBackend, PCI_VENDOR_APPLE, VIRTIO_PCI_DEVICE_APPLE_HID};
use parking_lot::Mutex;
use std::collections::VecDeque;

const AVP_HID_MAX_PENDING: usize = 2048;

const AVP_HID_DEV_KEYBOARD: u8 = 0;
const AVP_HID_DEV_TRACKPAD: u8 = 1;

const AVP_HID_OP_ATTACH: u8 = 1;
const AVP_HID_OP_EVENT: u8 = 2;

const HID_VENDOR_APPLE: u16 = 0x05ac;
const HID_PRODUCT_AVP_KEYBOARD: u16 = 0x0001;
const HID_PRODUCT_AVP_TRACKPAD: u16 = 0x0002;
const HID_PAGE_GENERIC_DESKTOP: u32 = 0x0001;
const HID_USAGE_GD_MOUSE: u32 = 0x0002;
const HID_USAGE_GD_KEYBOARD: u32 = 0x0006;
const HID_PAGE_KEYBOARD_OR_KEYPAD: u16 = 0x0007;

// IOHIDEventType constants (from macOS IOKit/hid/IOHIDEventTypes.h)
const IOHID_EVENT_TYPE_KEYBOARD: u32 = 3;
const IOHID_EVENT_TYPE_ROTATION: u32 = 5;
const IOHID_EVENT_TYPE_SCROLL: u32 = 6;
const IOHID_EVENT_TYPE_SCALE: u32 = 7;
const IOHID_EVENT_TYPE_DIGITIZER: u32 = 11;
const IOHID_EVENT_TYPE_NAVIGATION_SWIPE: u32 = 16;
const IOHID_EVENT_TYPE_ZOOM_TOGGLE: u32 = 22;
const IOHID_EVENT_TYPE_DOCK_SWIPE: u32 = 23;

// IOHIDEventOptionBits
const IOHID_EVENT_OPT_IS_PIXEL_UNITS: u32 = 0x0001_0000;
const IOHID_EVENT_DIGITIZER_ROOT_OPT: u32 = 0x0002_0001;
const IOHID_DIGITIZER_TRANSDUCER_HAND: u32 = 3;

/// Exact NUL-terminated `IOCFSerialize` XML plist produced by macOS `Virtualization.framework`
/// (`VzCore::Hardware::AvpHidKeyboard`) for `Virtual Keyboard`.
/// Declaring `SupportsGlobeKey = true` and `HIDKeyboardSupportedModifiers = 0x019e20ff`
/// matches Apple's virtual keyboard so macOS natively exposes Globe/Fn support and renders
/// the Edit menu's `Emoji & Symbols` shortcut with the Globe (`🌐`) glyph.
const KEYBOARD_IOCF_PROPERTIES: &[u8] = concat!(
    r#"<dict>"#,
    r#"<key>Manufacturer</key><string>Apple Inc.</string>"#,
    r#"<key>HIDKeyboardSupportedModifiers</key><integer size="32">0x19e20ff</integer>"#,
    r#"<key>Product</key><string>Virtual Keyboard</string>"#,
    r#"<key>SupportsGlobeKey</key><true/>"#,
    r#"</dict>"#,
    "\0"
)
.as_bytes();

/// Exact NUL-terminated `IOCFSerialize` XML plist produced by macOS `Virtualization.framework`
/// for `Virtual Trackpad` (`HIDScrollResolution = 400 << 16`, `HIDSupportsScrollAcceleration = false`,
/// `DeviceUsagePairs = [(1, 2), (1, 1)]`).
const TRACKPAD_IOCF_PROPERTIES: &[u8] = concat!(
    r#"<dict>"#,
    r#"<key>Manufacturer</key><string>Apple Inc.</string>"#,
    r#"<key>HIDScrollResolution</key><integer size="32">0x1900000</integer>"#,
    r#"<key>Product</key><string>Virtual Trackpad</string>"#,
    r#"<key>HIDSupportsScrollAcceleration</key><false/>"#,
    r#"<key>DeviceUsagePairs</key><array>"#,
    r#"<dict><key>DeviceUsagePage</key><integer ID="0" size="64">0x1</integer>"#,
    r#"<key>DeviceUsage</key><integer size="64">0x2</integer></dict>"#,
    r#"<dict><key>DeviceUsagePage</key><integer IDREF="0"/>"#,
    r#"<key>DeviceUsage</key><integer IDREF="0"/></dict>"#,
    r#"</array></dict>"#,
    "\0"
)
.as_bytes();

/// Serialized `IOHIDEvent` keyboard payload length (matches macOS `IOHIDEventGetDataLength`).
pub const IOHID_KEYBOARD_EVENT_LEN: usize = 60;
/// Serialized `IOHIDEvent` scroll + pixel-unit child payload length.
pub const IOHID_SCROLL_EVENT_LEN: usize = 84;
/// Serialized `IOHIDEvent` Digitizer(Hand) -> Scroll -> PixelScroll payload length.
pub const IOHID_DIGITIZER_SCROLL_EVENT_LEN: usize = 188;
/// Serialized `IOHIDEvent` Scale / Rotation payload length.
pub const IOHID_VECTOR3_EVENT_LEN: usize = 56;
/// Serialized `IOHIDEvent` ZoomToggle payload length.
pub const IOHID_ZOOM_TOGGLE_EVENT_LEN: usize = 44;
/// Serialized `IOHIDEvent` NavigationSwipe / DockSwipe payload length.
pub const IOHID_SWIPE_EVENT_LEN: usize = 68;

/// `IOHIDEventPhaseBits` values (`IOHIDEventSetPhase`, stored at bits 24..31 of event options).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum GesturePhase {
    #[default]
    None = 0x00,
    Began = 0x01,
    Changed = 0x02,
    Ended = 0x04,
    Cancelled = 0x08,
    MayBegin = 0x80,
}

impl GesturePhase {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::Began,
            0x02 => Self::Changed,
            0x04 => Self::Ended,
            0x08 => Self::Cancelled,
            0x80 => Self::MayBegin,
            _ => Self::None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" | "0" => Some(Self::None),
            "began" | "begin" | "start" => Some(Self::Began),
            "changed" | "change" | "move" => Some(Self::Changed),
            "ended" | "end" => Some(Self::Ended),
            "cancelled" | "canceled" | "cancel" => Some(Self::Cancelled),
            "may_begin" | "maybegin" | "may-begin" => Some(Self::MayBegin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Began => "began",
            Self::Changed => "changed",
            Self::Ended => "ended",
            Self::Cancelled => "cancelled",
            Self::MayBegin => "may_begin",
        }
    }
}

/// `IOHIDEventScrollMomentumBits` values (`IOHIDEventSetScrollMomentum`, stored at bits 28..30).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ScrollMomentum {
    #[default]
    None = 0x00,
    Continue = 0x01,
    Start = 0x02,
    End = 0x04,
}

impl ScrollMomentum {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::Continue,
            0x02 => Self::Start,
            0x04 => Self::End,
            _ => Self::None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" | "0" => Some(Self::None),
            "start" | "began" | "begin" => Some(Self::Start),
            "continue" | "changed" => Some(Self::Continue),
            "end" | "ended" => Some(Self::End),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Continue => "continue",
            Self::Start => "start",
            Self::End => "end",
        }
    }
}

/// Multi-finger swipe event class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SwipeKind {
    /// Browser / app navigation swipe (`kIOHIDEventTypeNavigationSwipe = 16`).
    Navigation = 1,
    /// System / Mission Control / Space switching swipe (`kIOHIDEventTypeDockSwipe = 23`).
    Dock = 2,
}

impl SwipeKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Navigation),
            2 => Some(Self::Dock),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "navigation" | "nav" | "1" => Some(Self::Navigation),
            "dock" | "system" | "space" | "spaces" | "mission" | "2" => Some(Self::Dock),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Navigation => "navigation",
            Self::Dock => "dock",
        }
    }
}

/// `IOHIDSwipeMask` direction bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SwipeDirection {
    Up = 0x01,
    Down = 0x02,
    Left = 0x04,
    Right = 0x08,
}

impl SwipeDirection {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Up),
            0x02 => Some(Self::Down),
            0x04 => Some(Self::Left),
            0x08 => Some(Self::Right),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "up" | "u" => Some(Self::Up),
            "down" | "d" => Some(Self::Down),
            "left" | "l" => Some(Self::Left),
            "right" | "r" => Some(Self::Right),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Left => "left",
            Self::Right => "right",
        }
    }
}

#[inline]
fn f64_to_iohid_fixed(val: f64) -> i32 {
    if !val.is_finite() {
        return 0;
    }
    let scaled = (val * 65536.0).round();
    scaled.clamp(i32::MIN as f64, i32::MAX as f64) as i32
}

#[inline]
fn scroll_option_bits(phase: GesturePhase, momentum: ScrollMomentum, pixel_units: bool) -> u32 {
    let mut opts = ((phase as u32) << 24) | ((momentum as u32) << 28);
    if pixel_units {
        opts |= IOHID_EVENT_OPT_IS_PIXEL_UNITS;
    }
    opts
}

struct AvpHidInner {
    attached_keyboard: bool,
    attached_trackpad: bool,
    pending: VecDeque<Vec<u8>>,
}

/// VirtIO backend implementing Apple's `AppleVirtualPlatformHIDBridge` (`0x106b:0x1a04`)
/// with both a virtual Apple Keyboard (`device_index = 0`) and a virtual Apple Trackpad
/// (`device_index = 1`) for native macOS keyboard input and multi-touch trackpad gestures.
pub struct AvpHidBridgeBackend {
    inner: Mutex<AvpHidInner>,
}

/// Backwards-compatible alias for the multi-device AVP HID bridge.
pub type AvpHidKeyboardBackend = AvpHidBridgeBackend;

impl AvpHidBridgeBackend {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AvpHidInner {
                attached_keyboard: false,
                attached_trackpad: false,
                pending: VecDeque::with_capacity(256),
            }),
        }
    }

    /// Encode the Opcode 1 (Attach) packet for `device_index = 0` (Virtual Keyboard)
    /// including the `IOCFSerialize` properties dictionary (`SupportsGlobeKey = true`,
    /// `HIDKeyboardSupportedModifiers = 0x019e20ff`).
    pub fn encode_attach_keyboard() -> Vec<u8> {
        let mut msg = Vec::with_capacity(14 + KEYBOARD_IOCF_PROPERTIES.len());
        msg.push(AVP_HID_DEV_KEYBOARD);
        msg.push(AVP_HID_OP_ATTACH);
        msg.extend_from_slice(&HID_VENDOR_APPLE.to_le_bytes());
        msg.extend_from_slice(&HID_PRODUCT_AVP_KEYBOARD.to_le_bytes());
        msg.extend_from_slice(&HID_PAGE_GENERIC_DESKTOP.to_le_bytes());
        msg.extend_from_slice(&HID_USAGE_GD_KEYBOARD.to_le_bytes());
        msg.extend_from_slice(KEYBOARD_IOCF_PROPERTIES);
        msg
    }

    /// Encode the Opcode 1 (Attach) packet for `device_index = 1` (Virtual Trackpad)
    /// including the `IOCFSerialize` properties dictionary.
    pub fn encode_attach_trackpad() -> Vec<u8> {
        let mut msg = Vec::with_capacity(14 + TRACKPAD_IOCF_PROPERTIES.len());
        msg.push(AVP_HID_DEV_TRACKPAD);
        msg.push(AVP_HID_OP_ATTACH);
        msg.extend_from_slice(&HID_VENDOR_APPLE.to_le_bytes());
        msg.extend_from_slice(&HID_PRODUCT_AVP_TRACKPAD.to_le_bytes());
        msg.extend_from_slice(&HID_PAGE_GENERIC_DESKTOP.to_le_bytes());
        msg.extend_from_slice(&HID_USAGE_GD_MOUSE.to_le_bytes());
        msg.extend_from_slice(TRACKPAD_IOCF_PROPERTIES);
        msg
    }

    /// Encode a 60-byte serialized `IOHIDEvent` keyboard payload matching
    /// `IOHIDEventCreateKeyboardEvent(kCFAllocatorDefault, 0, usage_page, usage, down, 0)`.
    pub fn encode_iohid_keyboard_event(
        usage_page: u16,
        usage: u16,
        pressed: bool,
    ) -> [u8; IOHID_KEYBOARD_EVENT_LEN] {
        let mut buf = [0u8; IOHID_KEYBOARD_EVENT_LEN];
        // Root header (28 bytes)
        buf[16..20].copy_from_slice(&1u32.to_le_bytes());
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        // Sub-event 0: IOHIDKeyboardEventData (32 bytes)
        buf[28..32].copy_from_slice(&32u32.to_le_bytes());
        buf[32..36].copy_from_slice(&IOHID_EVENT_TYPE_KEYBOARD.to_le_bytes());
        buf[36..40].copy_from_slice(&1u32.to_le_bytes());
        buf[44..46].copy_from_slice(&usage_page.to_le_bytes());
        buf[46..48].copy_from_slice(&usage.to_le_bytes());
        buf[48..52].copy_from_slice(&u32::from(pressed).to_le_bytes());
        buf[56..60].copy_from_slice(&1u32.to_le_bytes());
        buf
    }

    /// Encode an 84-byte serialized `IOHIDEvent` pair: a line-unit `Scroll` root with an
    /// appended pixel-unit `Scroll` child (`kIOHIDEventOptionIsPixelUnits = 0x10000`),
    /// matching Apple's `AvpHidTrackpad` scroll wire format.
    pub fn encode_iohid_scroll_event(
        dx_lines: f64,
        dy_lines: f64,
        dx_pixels: f64,
        dy_pixels: f64,
        phase: GesturePhase,
        momentum: ScrollMomentum,
    ) -> [u8; IOHID_SCROLL_EVENT_LEN] {
        let mut buf = [0u8; IOHID_SCROLL_EVENT_LEN];
        let line_opts = scroll_option_bits(phase, momentum, false);
        let pixel_opts = scroll_option_bits(phase, momentum, true);

        // Root header (28 bytes): count = 2
        buf[24..28].copy_from_slice(&2u32.to_le_bytes());

        // Sub-event 0 (28..56): line-unit Scroll, depth = 0
        buf[28..32].copy_from_slice(&28u32.to_le_bytes());
        buf[32..36].copy_from_slice(&IOHID_EVENT_TYPE_SCROLL.to_le_bytes());
        buf[36..40].copy_from_slice(&line_opts.to_le_bytes());
        // depth = 0 at 40..44
        buf[44..48].copy_from_slice(&f64_to_iohid_fixed(dx_lines).to_le_bytes());
        buf[48..52].copy_from_slice(&f64_to_iohid_fixed(dy_lines).to_le_bytes());

        // Sub-event 1 (56..84): pixel-unit Scroll child, depth = 1
        // With `HIDScrollResolution = 400 << 16`, macOS WindowServer multiplies pixel-unit
        // wire deltas (`0x10000`) by 10.0 to produce `kCGScrollWheelEventPointDeltaAxis1/2`
        // / `NSEvent.scrollingDeltaX/Y`, so divide screen points by 10.0 for 1:1 fidelity.
        buf[56..60].copy_from_slice(&28u32.to_le_bytes());
        buf[60..64].copy_from_slice(&IOHID_EVENT_TYPE_SCROLL.to_le_bytes());
        buf[64..68].copy_from_slice(&pixel_opts.to_le_bytes());
        buf[68..72].copy_from_slice(&1u32.to_le_bytes()); // depth = 1
        buf[72..76].copy_from_slice(&f64_to_iohid_fixed(dx_pixels / 10.0).to_le_bytes());
        buf[76..80].copy_from_slice(&f64_to_iohid_fixed(dy_pixels / 10.0).to_le_bytes());

        buf
    }

    /// Encode a 188-byte serialized `IOHIDEvent` tree: `Digitizer(Hand)` -> `Scroll(lines)`
    /// -> `Scroll(pixels)`. Dispatched alongside `encode_iohid_scroll_event` whenever
    /// `phase != GesturePhase::None` to enable native macOS rubber-banding and two-finger
    /// back/forward navigation swipe gestures.
    pub fn encode_iohid_digitizer_scroll_event(
        dx_lines: f64,
        dy_lines: f64,
        dx_pixels: f64,
        dy_pixels: f64,
        phase: GesturePhase,
        momentum: ScrollMomentum,
    ) -> [u8; IOHID_DIGITIZER_SCROLL_EVENT_LEN] {
        let mut buf = [0u8; IOHID_DIGITIZER_SCROLL_EVENT_LEN];
        let line_opts = scroll_option_bits(phase, momentum, false);
        let pixel_opts = scroll_option_bits(phase, momentum, true);

        // Root header (28 bytes): root_options = 0x00020001, count = 3
        buf[16..20].copy_from_slice(&IOHID_EVENT_DIGITIZER_ROOT_OPT.to_le_bytes());
        buf[24..28].copy_from_slice(&3u32.to_le_bytes());

        // Sub-event 0 (28..132): Digitizer(Hand), size = 104 (0x68), depth = 0
        buf[28..32].copy_from_slice(&104u32.to_le_bytes());
        buf[32..36].copy_from_slice(&IOHID_EVENT_TYPE_DIGITIZER.to_le_bytes());
        buf[36..40].copy_from_slice(&IOHID_EVENT_DIGITIZER_ROOT_OPT.to_le_bytes());
        // depth = 0 at 40..44; transducerType = Hand (3) at sub-event +32 = 60..64
        buf[60..64].copy_from_slice(&IOHID_DIGITIZER_TRANSDUCER_HAND.to_le_bytes());

        // Sub-event 1 (132..160): line-unit Scroll, depth = 1
        buf[132..136].copy_from_slice(&28u32.to_le_bytes());
        buf[136..140].copy_from_slice(&IOHID_EVENT_TYPE_SCROLL.to_le_bytes());
        buf[140..144].copy_from_slice(&line_opts.to_le_bytes());
        buf[144..148].copy_from_slice(&1u32.to_le_bytes()); // depth = 1
        buf[148..152].copy_from_slice(&f64_to_iohid_fixed(dx_lines).to_le_bytes());
        buf[152..156].copy_from_slice(&f64_to_iohid_fixed(dy_lines).to_le_bytes());

        // Sub-event 2 (160..188): pixel-unit Scroll, depth = 2 (same 1/10 wire scale)
        buf[160..164].copy_from_slice(&28u32.to_le_bytes());
        buf[164..168].copy_from_slice(&IOHID_EVENT_TYPE_SCROLL.to_le_bytes());
        buf[168..172].copy_from_slice(&pixel_opts.to_le_bytes());
        buf[172..176].copy_from_slice(&2u32.to_le_bytes()); // depth = 2
        buf[176..180].copy_from_slice(&f64_to_iohid_fixed(dx_pixels / 10.0).to_le_bytes());
        buf[180..184].copy_from_slice(&f64_to_iohid_fixed(dy_pixels / 10.0).to_le_bytes());

        buf
    }

    /// Encode a 56-byte serialized `IOHIDEvent` Scale (pinch-to-zoom) payload matching
    /// `IOHIDEventCreateScaleEvent(kCFAllocatorDefault, 0, 0.0, 0.0, magnification, 0)` + phase.
    pub fn encode_iohid_scale_event(
        magnification: f64,
        phase: GesturePhase,
    ) -> [u8; IOHID_VECTOR3_EVENT_LEN] {
        let mut buf = [0u8; IOHID_VECTOR3_EVENT_LEN];
        let opts = (phase as u32) << 24;
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&28u32.to_le_bytes());
        buf[32..36].copy_from_slice(&IOHID_EVENT_TYPE_SCALE.to_le_bytes());
        buf[36..40].copy_from_slice(&opts.to_le_bytes());
        // x=0 at 44..48, y=0 at 48..52, z=magnification at 52..56
        buf[52..56].copy_from_slice(&f64_to_iohid_fixed(magnification).to_le_bytes());
        buf
    }

    /// Encode a 56-byte serialized `IOHIDEvent` Rotation payload matching
    /// `IOHIDEventCreateRotationEvent(kCFAllocatorDefault, 0, 0.0, 0.0, rotation_rad, 0)` + phase.
    /// `rotation_deg` is in AppKit degrees (`NSEvent.rotation`); converted to radians on wire.
    pub fn encode_iohid_rotation_event(
        rotation_deg: f64,
        phase: GesturePhase,
    ) -> [u8; IOHID_VECTOR3_EVENT_LEN] {
        let mut buf = [0u8; IOHID_VECTOR3_EVENT_LEN];
        let opts = (phase as u32) << 24;
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&28u32.to_le_bytes());
        buf[32..36].copy_from_slice(&IOHID_EVENT_TYPE_ROTATION.to_le_bytes());
        buf[36..40].copy_from_slice(&opts.to_le_bytes());
        // x=0 at 44..48, y=0 at 48..52, z=radians at 52..56
        buf[52..56].copy_from_slice(&f64_to_iohid_fixed(rotation_deg.to_radians()).to_le_bytes());
        buf
    }

    /// Encode a 44-byte serialized `IOHIDEvent` ZoomToggle (two-finger double-tap Smart Zoom)
    /// payload matching `IOHIDEventCreateZoomToggleEvent(kCFAllocatorDefault, 0, 0)`.
    pub fn encode_iohid_zoom_toggle_event() -> [u8; IOHID_ZOOM_TOGGLE_EVENT_LEN] {
        let mut buf = [0u8; IOHID_ZOOM_TOGGLE_EVENT_LEN];
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&16u32.to_le_bytes());
        buf[32..36].copy_from_slice(&IOHID_EVENT_TYPE_ZOOM_TOGGLE.to_le_bytes());
        buf
    }

    /// Encode a 68-byte serialized `IOHIDEvent` NavigationSwipe (`type=16`) or DockSwipe
    /// (`type=23`) payload matching macOS `IOHIDEventReadBytes`.
    pub fn encode_iohid_swipe_event(
        kind: SwipeKind,
        direction: SwipeDirection,
        phase: GesturePhase,
        progress: f64,
    ) -> [u8; IOHID_SWIPE_EVENT_LEN] {
        let mut buf = [0u8; IOHID_SWIPE_EVENT_LEN];
        let (ev_type, flavor_motion): (u32, u32) = match kind {
            SwipeKind::Navigation => (IOHID_EVENT_TYPE_NAVIGATION_SWIPE, 0x0005_0000),
            SwipeKind::Dock => (IOHID_EVENT_TYPE_DOCK_SWIPE, 0x0003_0000),
        };
        let opts = (phase as u32) << 24;
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&40u32.to_le_bytes());
        buf[32..36].copy_from_slice(&ev_type.to_le_bytes());
        buf[36..40].copy_from_slice(&opts.to_le_bytes());
        // depth=0 (40..44), x=0 (44..48), y=0 (48..52), progress (52..56)
        buf[52..56].copy_from_slice(&f64_to_iohid_fixed(progress).to_le_bytes());
        // swipeMask (56..60)
        buf[56..60].copy_from_slice(&(direction as u32).to_le_bytes());
        // flavor << 16 | motion (60..64)
        buf[60..64].copy_from_slice(&flavor_motion.to_le_bytes());
        buf
    }

    fn enqueue_message(&self, device_index: u8, payload: &[u8]) {
        let mut msg = Vec::with_capacity(2 + payload.len());
        msg.push(device_index);
        msg.push(AVP_HID_OP_EVENT);
        msg.extend_from_slice(payload);
        let mut g = self.inner.lock();
        if g.pending.len() >= AVP_HID_MAX_PENDING {
            g.pending.pop_front();
        }
        g.pending.push_back(msg);
    }

    /// Encode a 62-byte Queue-0 Opcode 2 (`DispatchEvent`) message for an evdev keycode.
    pub fn encode_evdev_key_message(evdev_code: u16, pressed: bool) -> Option<Vec<u8>> {
        let (usage_page, usage) = evdev_to_hid_usage(evdev_code)?;
        let payload = Self::encode_iohid_keyboard_event(usage_page, usage, pressed);
        let mut msg = Vec::with_capacity(2 + IOHID_KEYBOARD_EVENT_LEN);
        msg.push(AVP_HID_DEV_KEYBOARD);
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

    /// Enqueue a native macOS trackpad smooth scroll event with line + pixel deltas,
    /// gesture phase, and scroll momentum. When `phase != GesturePhase::None`, also emits
    /// the companion `Digitizer(Hand)`-wrapped scroll event just like Apple's `AvpHidTrackpad`.
    pub fn push_scroll_precise(
        &self,
        dx_lines: f64,
        dy_lines: f64,
        dx_pixels: f64,
        dy_pixels: f64,
        phase: GesturePhase,
        momentum: ScrollMomentum,
    ) {
        let scroll = Self::encode_iohid_scroll_event(
            dx_lines, dy_lines, dx_pixels, dy_pixels, phase, momentum,
        );
        self.enqueue_message(AVP_HID_DEV_TRACKPAD, &scroll);
        if phase != GesturePhase::None {
            let dig = Self::encode_iohid_digitizer_scroll_event(
                dx_lines, dy_lines, dx_pixels, dy_pixels, phase, momentum,
            );
            self.enqueue_message(AVP_HID_DEV_TRACKPAD, &dig);
        }
    }

    /// Enqueue a native pinch-to-zoom (`Scale`) gesture event.
    pub fn push_magnify(&self, magnification: f64, phase: GesturePhase) {
        let ev = Self::encode_iohid_scale_event(magnification, phase);
        self.enqueue_message(AVP_HID_DEV_TRACKPAD, &ev);
    }

    /// Enqueue a native two-finger rotation (`Rotation`) gesture event (degrees).
    pub fn push_rotate(&self, rotation_deg: f64, phase: GesturePhase) {
        let ev = Self::encode_iohid_rotation_event(rotation_deg, phase);
        self.enqueue_message(AVP_HID_DEV_TRACKPAD, &ev);
    }

    /// Enqueue a native two-finger double-tap Smart Zoom (`ZoomToggle`) gesture event.
    pub fn push_smart_magnify(&self) {
        let ev = Self::encode_iohid_zoom_toggle_event();
        self.enqueue_message(AVP_HID_DEV_TRACKPAD, &ev);
    }

    /// Enqueue a native multi-finger swipe (`NavigationSwipe` or `DockSwipe`) event.
    pub fn push_swipe(
        &self,
        kind: SwipeKind,
        direction: SwipeDirection,
        phase: GesturePhase,
        progress: f64,
    ) {
        let ev = Self::encode_iohid_swipe_event(kind, direction, phase, progress);
        self.enqueue_message(AVP_HID_DEV_TRACKPAD, &ev);
    }

    /// Enqueue raw serialized `IOHIDEvent` bytes directly on the Virtual Trackpad (`device_index = 1`).
    pub fn push_raw_trackpad_event(&self, iohid_bytes: &[u8]) {
        if !iohid_bytes.is_empty() {
            self.enqueue_message(AVP_HID_DEV_TRACKPAD, iohid_bytes);
        }
    }

    pub fn pending_len(&self) -> usize {
        self.inner.lock().pending.len()
    }

    pub fn is_attached(&self) -> bool {
        let g = self.inner.lock();
        g.attached_keyboard && g.attached_trackpad
    }

    pub fn is_trackpad_attached(&self) -> bool {
        self.inner.lock().attached_trackpad
    }
}

impl Default for AvpHidBridgeBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn write_to_writable_chain(
    chain: &[Descriptor],
    mem: &dyn GuestMemory,
    data: &[u8],
) -> Option<u32> {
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

impl VirtioBackend for AvpHidBridgeBackend {
    fn pci_vendor_id(&self) -> u16 {
        PCI_VENDOR_APPLE
    }

    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_APPLE_HID
    }

    fn pci_class_code(&self) -> u32 {
        // Input controller / Other (PCI Class 0x09, Subclass 0x80, ProgIF 0x00, shifted for 0x08..0x0c)
        0x09_80_00_00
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
        g.attached_keyboard = false;
        g.attached_trackpad = false;
        g.pending.clear();
        tracing::debug!("avp-hid: reset");
    }

    fn on_restore_active(&self) {
        let mut g = self.inner.lock();
        g.attached_keyboard = true;
        g.attached_trackpad = true;
        tracing::debug!("avp-hid: restored active bridge (keyboard=true, trackpad=true)");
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
                if !g.attached_keyboard {
                    let attach = Self::encode_attach_keyboard();
                    let written = write_to_writable_chain(chain, mem, &attach)?;
                    g.attached_keyboard = true;
                    tracing::info!(
                        bytes = written,
                        "avp-hid: attached virtual Apple keyboard (device_index=0)"
                    );
                    return Some(written);
                }
                if !g.attached_trackpad {
                    let attach = Self::encode_attach_trackpad();
                    let written = write_to_writable_chain(chain, mem, &attach)?;
                    g.attached_trackpad = true;
                    tracing::info!(
                        bytes = written,
                        "avp-hid: attached virtual Apple trackpad (device_index=1)"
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

    fn u32_le(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }

    fn i32_le(buf: &[u8], off: usize) -> i32 {
        i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }

    #[test]
    fn encode_attach_and_key_event_matches_macos_iohid_wire_format() {
        let attach_kbd = AvpHidBridgeBackend::encode_attach_keyboard();
        assert_eq!(
            &attach_kbd[..14],
            &[0x00, 0x01, 0xac, 0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00]
        );
        assert_eq!(attach_kbd.len(), 14 + KEYBOARD_IOCF_PROPERTIES.len());
        assert_eq!(*attach_kbd.last().unwrap(), 0u8);

        let attach_tp = AvpHidBridgeBackend::encode_attach_trackpad();
        assert_eq!(
            &attach_tp[..14],
            &[0x01, 0x01, 0xac, 0x05, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
        );
        assert_eq!(attach_tp.len(), 14 + 506);
        assert_eq!(*attach_tp.last().unwrap(), 0u8);

        let ev_a_down = AvpHidBridgeBackend::encode_iohid_keyboard_event(0x07, 0x04, true);
        let expected_hex = "000000000000000000000000000000000100000000000000010000002000000003000000010000000000000007000400010000000000000001000000";
        let actual_hex: String = ev_a_down.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual_hex, expected_hex);

        let ev_a_up = AvpHidBridgeBackend::encode_iohid_keyboard_event(0x07, 0x04, false);
        assert_eq!(u32_le(&ev_a_up, 48), 0);
    }

    #[test]
    fn encode_trackpad_gestures_match_macos_iohid_wire_format() {
        // 1. Scroll + Pixel-unit child (84 bytes)
        let scroll = AvpHidBridgeBackend::encode_iohid_scroll_event(
            1.0,
            -2.0,
            12.5,
            -25.25,
            GesturePhase::Changed,
            ScrollMomentum::Continue,
        );
        assert_eq!(scroll.len(), 84);
        assert_eq!(u32_le(&scroll, 24), 2); // count
        assert_eq!(u32_le(&scroll, 28), 28); // sub0 size
        assert_eq!(u32_le(&scroll, 32), 6); // Scroll
        assert_eq!(u32_le(&scroll, 36), 0x1200_0000); // phase=Changed(0x02) | momentum=Continue(0x01)
        assert_eq!(u32_le(&scroll, 40), 0); // depth 0
        assert_eq!(i32_le(&scroll, 44), 65536); // dx_lines = 1.0
        assert_eq!(i32_le(&scroll, 48), -131072); // dy_lines = -2.0
        assert_eq!(u32_le(&scroll, 56), 28); // sub1 size
        assert_eq!(u32_le(&scroll, 60), 6); // Scroll
        assert_eq!(u32_le(&scroll, 64), 0x1201_0000); // pixel units + phase + momentum
        assert_eq!(u32_le(&scroll, 68), 1); // depth 1
        assert_eq!(i32_le(&scroll, 72), f64_to_iohid_fixed(12.5 / 10.0));
        assert_eq!(i32_le(&scroll, 76), f64_to_iohid_fixed(-25.25 / 10.0));

        // 2. Digitizer(Hand) -> Scroll -> PixelScroll (188 bytes)
        let dig = AvpHidBridgeBackend::encode_iohid_digitizer_scroll_event(
            0.0,
            -1.0,
            0.0,
            -15.0,
            GesturePhase::Began,
            ScrollMomentum::None,
        );
        assert_eq!(dig.len(), 188);
        assert_eq!(u32_le(&dig, 16), 0x0002_0001);
        assert_eq!(u32_le(&dig, 24), 3);
        assert_eq!(u32_le(&dig, 28), 104); // Digitizer size
        assert_eq!(u32_le(&dig, 32), 11); // Digitizer type
        assert_eq!(u32_le(&dig, 60), 3); // Hand transducer
        assert_eq!(u32_le(&dig, 144), 1); // depth 1
        assert_eq!(u32_le(&dig, 172), 2); // depth 2

        // 3. Scale (pinch-to-zoom, 56 bytes)
        let scale = AvpHidBridgeBackend::encode_iohid_scale_event(0.25, GesturePhase::Changed);
        assert_eq!(scale.len(), 56);
        assert_eq!(u32_le(&scale, 32), 7);
        assert_eq!(u32_le(&scale, 36), 0x0200_0000);
        assert_eq!(i32_le(&scale, 52), 16384); // 0.25 * 65536

        // 4. Rotation (56 bytes — input degrees converted to radians on wire)
        let rot = AvpHidBridgeBackend::encode_iohid_rotation_event(-15.5, GesturePhase::Began);
        assert_eq!(rot.len(), 56);
        assert_eq!(u32_le(&rot, 32), 5);
        assert_eq!(u32_le(&rot, 36), 0x0100_0000);
        assert_eq!(
            i32_le(&rot, 52),
            f64_to_iohid_fixed((-15.5f64).to_radians())
        );

        // 5. ZoomToggle (Smart Zoom, 44 bytes)
        let zt = AvpHidBridgeBackend::encode_iohid_zoom_toggle_event();
        assert_eq!(zt.len(), 44);
        assert_eq!(u32_le(&zt, 28), 16);
        assert_eq!(u32_le(&zt, 32), 22);

        // 6. NavigationSwipe & DockSwipe (68 bytes)
        let nav = AvpHidBridgeBackend::encode_iohid_swipe_event(
            SwipeKind::Navigation,
            SwipeDirection::Left,
            GesturePhase::Began,
            1.0,
        );
        assert_eq!(nav.len(), 68);
        assert_eq!(u32_le(&nav, 32), 16);
        assert_eq!(u32_le(&nav, 36), 0x0100_0000);
        assert_eq!(i32_le(&nav, 52), 65536);
        assert_eq!(u32_le(&nav, 56), 4); // Left
        assert_eq!(u32_le(&nav, 60), 0x0005_0000);

        let dock = AvpHidBridgeBackend::encode_iohid_swipe_event(
            SwipeKind::Dock,
            SwipeDirection::Up,
            GesturePhase::Ended,
            1.0,
        );
        assert_eq!(dock.len(), 68);
        assert_eq!(u32_le(&dock, 32), 23);
        assert_eq!(u32_le(&dock, 36), 0x0400_0000);
        assert_eq!(u32_le(&dock, 56), 1); // Up
        assert_eq!(u32_le(&dock, 60), 0x0003_0000);
    }

    #[test]
    fn attaches_keyboard_then_trackpad_then_drains_events() {
        let dev = AvpHidBridgeBackend::new();
        let mem = TestMem::new(4096);
        let chain = [Descriptor {
            addr: 0,
            len: 1024,
            flags: 2, // write-only
        }];

        // 1st eventq descriptor attaches keyboard (device_index = 0)
        assert_eq!(
            dev.process_chain(0, &chain, &mem),
            Some((14 + KEYBOARD_IOCF_PROPERTIES.len()) as u32)
        );
        assert!(!dev.is_attached());
        assert!(!dev.is_trackpad_attached());
        assert_eq!(mem.0.lock()[0], 0); // device_index 0
        assert_eq!(mem.0.lock()[1], AVP_HID_OP_ATTACH);

        // 2nd eventq descriptor attaches trackpad (device_index = 1)
        assert_eq!(dev.process_chain(0, &chain, &mem), Some((14 + 506) as u32));
        assert!(dev.is_attached());
        assert!(dev.is_trackpad_attached());
        assert_eq!(mem.0.lock()[0], 1); // device_index 1
        assert_eq!(mem.0.lock()[1], AVP_HID_OP_ATTACH);

        // 3rd call with empty queue returns None
        assert_eq!(dev.process_chain(0, &chain, &mem), None);

        // Enqueue keyboard event + phased scroll (emits 2 packets) + magnify
        assert!(dev.push_evdev_key(KEY_A, true));
        dev.push_scroll_precise(
            0.0,
            -1.0,
            0.0,
            -10.0,
            GesturePhase::Changed,
            ScrollMomentum::None,
        );
        dev.push_magnify(0.15, GesturePhase::Changed);

        // Drain keyboard event (device_index = 0, len = 62)
        assert_eq!(dev.process_chain(0, &chain, &mem), Some(62));
        assert_eq!(mem.0.lock()[0], 0);
        assert_eq!(mem.0.lock()[1], AVP_HID_OP_EVENT);

        // Drain scroll event (device_index = 1, len = 86)
        assert_eq!(dev.process_chain(0, &chain, &mem), Some(86));
        assert_eq!(mem.0.lock()[0], 1);
        assert_eq!(mem.0.lock()[1], AVP_HID_OP_EVENT);

        // Drain companion digitizer-wrapped scroll event (device_index = 1, len = 190)
        assert_eq!(dev.process_chain(0, &chain, &mem), Some(190));
        assert_eq!(mem.0.lock()[0], 1);
        assert_eq!(mem.0.lock()[1], AVP_HID_OP_EVENT);

        // Drain magnify event (device_index = 1, len = 58)
        assert_eq!(dev.process_chain(0, &chain, &mem), Some(58));
        assert_eq!(mem.0.lock()[0], 1);
        assert_eq!(mem.0.lock()[1], AVP_HID_OP_EVENT);

        assert_eq!(dev.process_chain(0, &chain, &mem), None);
    }
}
