//! `nai-devices`: `vmapple` / Ambrosia 0.1.3 platform devices, `bdif`, `aes`, PCIe ECAM,
//! and Modern Virtio-PCI (`virtio-blk`, `virtio-net`, `virtio-rng`, `virtio-vsock`).

pub mod aes;
pub mod avp_hid;
pub mod bdif;
pub mod bus;
pub mod input;
pub mod platform;
pub mod virtio;
pub mod virtio_fs;

pub use aes::{Aes256, Aes2Device, AesDevice, AesState};
pub use avp_hid::{
    evdev_to_hid_usage, AvpHidBridgeBackend, AvpHidKeyboardBackend, GesturePhase, ScrollMomentum,
    SwipeDirection, SwipeKind, IOHID_KEYBOARD_EVENT_LEN,
};
pub use bdif::BdifDevice;
pub use bus::{
    DeviceStates, GpuSnapshotState, GuestMemory, IrqSink, MmioBus, MmioDevice, NetFrameChannel,
    NullIrqSink,
};
pub use input::{
    ascii_char_to_evdev, key_name_to_evdev, macos_vk_to_evdev, pixels_to_abs, MouseButton,
    VirtioInputBackend, VirtioInputEvent, VirtioInputHandle, VirtioInputKind, ABS_COORD_MAX,
    VIRTIO_PCI_DEVICE_INPUT,
};
pub use platform::{
    AvpRtc, AvpSealedRegs, DmaConfigDoorbell, GicV2m, GpioDevice, Pl011State, Pl011Uart, Pl031Rtc,
    PvPanic,
};
pub use virtio::{
    AppleBlkVariant, BlkDeviceKind, PciEcam, PciMmioWindow, VirtioBackend, VirtioBlkBackend,
    VirtioNetBackend, VirtioPciDevice, VirtioPciSnapshot, VirtioRngBackend, VirtioVsockBackend,
    VIRTIO_BLK_APPLE_SUBSYS_ID, VIRTIO_NET_F_CTRL_VQ, VIRTIO_PCI_DEVICE_FS,
};
pub use virtio_fs::{SnapshotInode, VirtioFsBackend, VirtioFsSnapshot};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct DummyNet;
    impl NetFrameChannel for DummyNet {
        fn send_from_guest(&self, _frame: &[u8]) {}
        fn recv_for_guest(&self) -> Option<Vec<u8>> {
            None
        }
    }

    struct DummyMem;
    impl GuestMemory for DummyMem {
        fn read_bytes(&self, _gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            dst.fill(0);
            Ok(())
        }
        fn write_bytes(&self, _gpa: u64, _src: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn aes256_cbc_roundtrip() {
        let key = [0x42u8; 32];
        let cipher = Aes256::new(&key);
        let orig = *b"nai-macos-vmapple-aes256-cbc-ok!";
        let iv = [0x11u8; 16];
        let ct = cipher.encrypt_cbc(&iv, &orig);
        assert_ne!(&ct[..], &orig[..]);
        let dec = cipher.decrypt_cbc(&iv, &ct);
        assert_eq!(&dec[..], &orig[..]);
    }

    #[test]
    fn virtio_net_never_exposes_ctrl_vq_and_caps_are_ascending() {
        let backend = Arc::new(VirtioNetBackend::new(
            nai_protocol::GUEST_FIXED_MAC,
            Arc::new(DummyNet),
        ));
        assert_eq!(backend.device_features() & VIRTIO_NET_F_CTRL_VQ, 0);

        let dev = VirtioPciDevice::new(
            1,
            0x5000_0000,
            backend,
            Arc::new(DummyMem),
            Arc::new(NullIrqSink),
            40,
        );

        // Verify capability chain offsets strictly ascend (4 virtio + 1 MSI-X = 5)
        let mut ptr = dev.config_read(0x34, 1) as u64;
        let mut prev = 0u64;
        let mut count = 0;
        while ptr != 0 {
            assert!(ptr > prev, "PCI cap pointer must strictly ascend: {ptr} <= {prev}");
            prev = ptr;
            ptr = dev.config_read(ptr + 1, 1);
            count += 1;
        }
        assert_eq!(count, 5);
    }

    #[test]
    fn gicv2m_typer_sets_macos_compat_bit_31() {
        let v2m = GicV2m::new(0x1fff_0000, 0x30, 64, Arc::new(NullIrqSink));
        let typer = v2m.read(0x008, 4);
        assert_ne!(typer & (1 << 31), 0, "bit 31 must be set for macOS");
        assert_eq!((typer >> 16) & 0x3ff, 0x30 + 32);
        assert_eq!(typer & 0x3ff, 64);
    }

    #[test]
    fn avp_rtc_exposes_f001_id_register() {
        let rtc = AvpRtc::new();
        assert_eq!(rtc.read(0x40, 4), 0xf001);
    }
}
