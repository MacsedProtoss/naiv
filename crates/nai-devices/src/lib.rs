//! `nai-devices`: `vmapple` / Ambrosia 0.1.3 platform devices, `bdif`, `aes`, PCIe ECAM,
//! and Modern Virtio-PCI (`virtio-blk`, `virtio-net`, `virtio-rng`, `virtio-vsock`).

pub mod aes;
pub mod avp_hid;
pub mod bdif;
pub mod bus;
pub mod input;
pub mod platform;
pub mod usb;
pub mod virtio;
pub mod virtio_fs;

pub use aes::{Aes256, Aes2Device, AesDevice, AesState};
pub use avp_hid::{
    evdev_to_hid_usage, AvpHidBridgeBackend, AvpHidKeyboardBackend, GesturePhase, ScrollMomentum,
    SwipeDirection, SwipeKind, IOHID_KEYBOARD_EVENT_LEN,
};
pub use bdif::BdifDevice;
pub use bus::{
    DeviceStates, GpuSnapshotState, GuestMemory, IrqSink, MemoryDiscardSink, MmioBus, MmioDevice,
    NetFrameChannel, NetOffloadCaps, NullIrqSink,
};
pub use input::{
    ascii_char_to_evdev, key_name_to_evdev, macos_vk_to_evdev, pixels_to_abs, MouseButton,
    SerialHidFallback, VirtioInputBackend, VirtioInputEvent, VirtioInputHandle, VirtioInputKind,
    ABS_COORD_MAX, VIRTIO_PCI_DEVICE_INPUT,
};
pub use platform::{
    AvpRtc, AvpSealedRegs, DmaConfigDoorbell, GicV2m, GpioDevice, Pl011State, Pl011Uart, Pl031Rtc,
    PvPanic,
};
pub use usb::{
    nv12_frame_size, CameraSourceSpec, CameraStatus, LabelOverlay, ShmCameraReader,
    ShmCameraWriter, TestPatternSource, UvcCamera, XhciPciDevice, XhciSnapshot, XHCI_BAR0_SIZE,
};
pub use virtio::{
    AppleBlkVariant, BalloonStatsSnapshot, BlkDeviceKind, PciDevice, PciEcam, PciMmioWindow,
    VirtioBackend, VirtioBalloonBackend, VirtioBalloonSnapshot, VirtioBlkBackend, VirtioGpuBackend,
    VirtioGpuDisplaySink, VirtioNetBackend, VirtioNetOffloadConfig, VirtioPciDevice,
    VirtioPciSnapshot, VirtioRngBackend, VirtioSndBackend, VirtioVsockBackend,
    VIRTIO_BLK_APPLE_SUBSYS_ID, VIRTIO_GPU_EVENT_DISPLAY, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_CTRL_VQ,
    VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_MTU,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_PCI_DEVICE_BALLOON,
    VIRTIO_PCI_DEVICE_FS, VIRTIO_PCI_DEVICE_GPU,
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
        let mut ptr = dev.config_read(0x34, 1);
        let mut prev = 0u64;
        let mut count = 0;
        while ptr != 0 {
            assert!(
                ptr > prev,
                "PCI cap pointer must strictly ascend: {ptr} <= {prev}"
            );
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

    #[test]
    fn xhci_pci_caps_are_ascending_and_class_is_xhci() {
        let xhci = XhciPciDevice::new(
            7,
            0x5010_0000,
            Arc::new(DummyMem),
            Arc::new(NullIrqSink),
            48,
            "NAI-TEST-01".to_string(),
        );
        // PCI Class 0x0C, SubClass 0x03, ProgIF 0x30 (xHCI)
        assert_eq!(xhci.config_read(0x08, 4) & 0xFFFF_FF00, 0x0C03_3000);
        // SBRN = 0x30 (USB 3.0)
        assert_eq!(xhci.config_read(0x60, 1), 0x30);
        // Capability chain strictly ascending: MSI-X (0x40) -> PCIe (0x50) -> 0
        let mut ptr = xhci.config_read(0x34, 1);
        let mut prev = 0u64;
        let mut count = 0;
        while ptr != 0 {
            assert!(ptr > prev, "PCI cap pointer must strictly ascend");
            prev = ptr;
            ptr = xhci.config_read(ptr + 1, 1);
            count += 1;
        }
        assert_eq!(count, 2);
        // USB 3.0 Supported Protocol Extended Cap @ 0x0800
        assert_eq!(xhci.read(0x0800, 4), 0x0300_0002);
        assert_eq!(xhci.read(0x0804, 4), 0x2042_5355); // "USB "
    }

    #[test]
    fn uvc_shm_roundtrip_with_distinct_overlays() {
        let dir = std::env::temp_dir();
        let shm_path = dir.join(format!("nai-cam-test-{}.shm", std::process::id()));
        let writer = ShmCameraWriter::create(&shm_path, 320, 240, 30, 3).unwrap();
        let mut tp = TestPatternSource::new(320, 240, 30);
        let (_, frame) = tp.next_frame();
        let seq = writer.write_frame(frame, 1_000_000).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(writer.active_readers(), 0);

        let mut cam_a = UvcCamera::new("SER-A".into(), "Cam A".into());
        let mut cam_b = UvcCamera::new("SER-B".into(), "Cam B".into());
        cam_a
            .attach(
                CameraSourceSpec::Shm {
                    path: shm_path.clone(),
                },
                Some("VM-A"),
            )
            .unwrap();
        cam_b
            .attach(
                CameraSourceSpec::Shm {
                    path: shm_path.clone(),
                },
                Some("VM-B"),
            )
            .unwrap();

        // Trigger VS_COMMIT_CONTROL on both cameras -> active_readers == 2
        let commit_setup = crate::usb::uvc::UsbSetupPacket {
            bm_request_type: 0x21,
            b_request: 0x01,
            w_value: 0x0200,
            w_index: 0x0001,
            w_length: 26,
        };
        assert!(matches!(
            cam_a.handle_control(commit_setup, &[0u8; 26]),
            crate::usb::uvc::ControlResult::Ack
        ));
        assert!(matches!(
            cam_b.handle_control(commit_setup, &[0u8; 26]),
            crate::usb::uvc::ControlResult::Ack
        ));
        assert_eq!(writer.active_readers(), 2);

        let mut out_a = Vec::new();
        let mut out_b = Vec::new();
        let (len_a, eof_a) = cam_a
            .fill_bulk_in_payload(1024 * 1024, |c| {
                out_a.extend_from_slice(c);
                Ok(())
            })
            .unwrap()
            .unwrap();
        let (len_b, eof_b) = cam_b
            .fill_bulk_in_payload(1024 * 1024, |c| {
                out_b.extend_from_slice(c);
                Ok(())
            })
            .unwrap()
            .unwrap();
        assert!(eof_a && eof_b);
        assert_eq!(len_a, nv12_frame_size(320, 240) + 2);
        assert_eq!(len_b, len_a);
        // Same shared shm source, different per-VM bitmap labels -> payloads differ!
        assert_ne!(out_a, out_b);

        cam_a.detach();
        cam_b.detach();
        assert_eq!(writer.active_readers(), 0);
        let _ = std::fs::remove_file(&shm_path);
    }
}
