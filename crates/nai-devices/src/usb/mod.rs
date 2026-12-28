//! Virtual USB 3.0 xHCI Host Controller + UVC 1.1 Bulk IN Camera (`NAICAM01` NV12 shm).

pub mod overlay;
pub mod shm;
pub mod uvc;
pub mod xhci;

pub use overlay::LabelOverlay;
pub use shm::{nv12_frame_size, ShmCameraReader, ShmCameraWriter, TestPatternSource};
pub use uvc::{CameraSourceSpec, CameraStatus, UvcCamera};
pub use xhci::{XhciPciDevice, XhciSnapshot, XHCI_BAR0_SIZE, XHCI_MAX_PORTS};
