use super::{
    Descriptor, VirtioBackend, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_GUEST_CSUM,
    VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_MAC, VIRTIO_NET_F_MTU,
    VIRTIO_NET_F_STATUS, VIRTIO_PCI_DEVICE_NET,
};
use crate::bus::{GuestMemory, NetFrameChannel, NetOffloadCaps};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Offload configuration offered by `VirtioNetBackend` to the guest driver.
///
/// Verified against macOS 26.5 KDK `AppleVirtIONetwork` (`0x00a7_1dab`):
/// supports `CSUM`, `GUEST_CSUM`, `MTU`, `GUEST_TSO4`, `HOST_TSO4` without `CTRL_VQ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioNetOffloadConfig {
    pub enable_csum: bool,
    pub enable_tso4: bool,
    /// Optional virtual link MTU advertised via `VIRTIO_NET_F_MTU` (e.g. `16384` or `9000`).
    /// `None` keeps standard 1500 MTU without advertising `VIRTIO_NET_F_MTU`.
    pub mtu: Option<u16>,
}

impl Default for VirtioNetOffloadConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl VirtioNetOffloadConfig {
    /// Load offload settings from environment variables (`NAI_NET_OFFLOAD`, `NAI_NET_MTU`,
    /// `NAI_NET_TSO4`). Defaults to checksum offload enabled with 1500 MTU (override with
    /// `NAI_NET_MTU=16384` and `NAI_NET_TSO4=1` for jumbo/TSO benchmarking).
    pub fn from_env() -> Self {
        let offload_disabled = std::env::var("NAI_NET_OFFLOAD").ok().is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off"
            )
        });
        if offload_disabled {
            return Self {
                enable_csum: false,
                enable_tso4: false,
                mtu: None,
            };
        }
        let mtu = std::env::var("NAI_NET_MTU")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&m| m >= 1500);
        let enable_tso4 = std::env::var("NAI_NET_TSO4")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"));
        Self {
            enable_csum: true,
            enable_tso4,
            mtu,
        }
    }
}

/// `virtio-net` backend — strictly omits `VIRTIO_NET_F_CTRL_VQ` for macOS compatibility.
pub struct VirtioNetBackend {
    mac: [u8; 6],
    channel: Arc<dyn NetFrameChannel>,
    offload: VirtioNetOffloadConfig,
    io_frames: AtomicU64,
}

impl VirtioNetBackend {
    pub fn new(mac: [u8; 6], channel: Arc<dyn NetFrameChannel>) -> Self {
        Self::with_offload(mac, channel, VirtioNetOffloadConfig::default())
    }

    pub fn with_offload(
        mac: [u8; 6],
        channel: Arc<dyn NetFrameChannel>,
        offload: VirtioNetOffloadConfig,
    ) -> Self {
        Self {
            mac,
            channel,
            offload,
            io_frames: AtomicU64::new(0),
        }
    }

    pub fn io_frames(&self) -> u64 {
        self.io_frames.load(Ordering::Relaxed)
    }

    pub fn channel(&self) -> &Arc<dyn NetFrameChannel> {
        &self.channel
    }

    fn report_negotiated(&self, driver_features: u64) {
        let negotiated = driver_features & self.device_features();
        let csum = (negotiated & VIRTIO_NET_F_CSUM) != 0;
        let guest_csum = (negotiated & VIRTIO_NET_F_GUEST_CSUM) != 0;
        let mtu = if (negotiated & VIRTIO_NET_F_MTU) != 0 {
            self.offload.mtu.unwrap_or(1500)
        } else {
            1500
        };
        let guest_tso4 = guest_csum && (negotiated & VIRTIO_NET_F_GUEST_TSO4) != 0;
        let host_tso4 = csum && (negotiated & VIRTIO_NET_F_HOST_TSO4) != 0;
        self.channel.on_negotiated_offloads(NetOffloadCaps {
            csum,
            guest_csum,
            mtu,
            guest_tso4,
            host_tso4,
        });
    }
}

impl VirtioBackend for VirtioNetBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_NET
    }
    fn pci_class_code(&self) -> u32 {
        0x0200_0000 // Ethernet controller
    }
    fn device_features(&self) -> u64 {
        // CRITICAL: NEVER set VIRTIO_NET_F_CTRL_VQ (bit 17)!
        let mut features = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
        if self.offload.enable_csum {
            features |= VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM;
            if self.offload.enable_tso4 {
                features |= VIRTIO_NET_F_GUEST_TSO4 | VIRTIO_NET_F_HOST_TSO4;
            }
        }
        if self.offload.mtu.is_some() {
            features |= VIRTIO_NET_F_MTU;
        }
        debug_assert_eq!(features & VIRTIO_NET_F_CTRL_VQ, 0);
        features
    }
    fn num_queues(&self) -> usize {
        2 // 0 = RX, 1 = TX (no CTRL VQ!)
    }
    fn read_config(&self, offset: u64, size: u8) -> u64 {
        // VirtIO 1.4 struct virtio_net_config:
        // 0..6: mac[6], 6..8: status (1 = LINK_UP), 8..10: max_virtqueue_pairs (1), 10..12: mtu
        let mut cfg = [0u8; 16];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&1u16.to_le_bytes()); // VIRTIO_NET_S_LINK_UP
        cfg[8..10].copy_from_slice(&1u16.to_le_bytes()); // max_virtqueue_pairs
        cfg[10..12].copy_from_slice(&self.offload.mtu.unwrap_or(1500).to_le_bytes());
        let off = offset as usize;
        let mut v = 0u64;
        for i in 0..size as usize {
            if off + i < cfg.len() {
                v |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        v
    }
    fn on_driver_ok(&self, driver_features: u64) {
        self.report_negotiated(driver_features);
    }
    fn on_restore_features(&self, driver_features: u64) {
        self.report_negotiated(driver_features);
    }
    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        const NET_HDR_LEN: usize = 12; // virtio_net_hdr_v1
        if q_idx == 1 {
            // TX: guest -> host userspace network engine (pre-sized single allocation)
            let total_len: usize = chain.iter().map(|d| d.len as usize).sum();
            if total_len <= NET_HDR_LEN {
                return Some(0);
            }
            let mut full = vec![0u8; total_len];
            let mut pos = 0usize;
            for d in chain {
                let len = d.len as usize;
                if mem.read_bytes(d.addr, &mut full[pos..pos + len]).is_ok() {
                    pos += len;
                }
            }
            if pos > NET_HDR_LEN {
                self.io_frames.fetch_add(1, Ordering::Relaxed);
                let mut hdr = [0u8; NET_HDR_LEN];
                hdr.copy_from_slice(&full[..NET_HDR_LEN]);
                tracing::trace!(
                    len = pos - NET_HDR_LEN,
                    flags = hdr[0],
                    gso_type = hdr[1],
                    "virtio-net TX frame from guest"
                );
                self.channel
                    .send_from_guest_with_hdr(hdr, &full[NET_HDR_LEN..pos]);
            }
            Some(0)
        } else {
            // RX: host userspace network engine -> guest
            // Return None if no frame is available so guest RX descriptor stays posted!
            let (hdr, frame) = self.channel.recv_for_guest_with_hdr()?;
            self.io_frames.fetch_add(1, Ordering::Relaxed);
            tracing::trace!(
                len = frame.len(),
                flags = hdr[0],
                gso_type = hdr[1],
                "virtio-net RX frame to guest"
            );
            let total = NET_HDR_LEN + frame.len();
            let mut pos = 0usize;
            for d in chain {
                if !d.is_write_only() || pos >= total {
                    continue;
                }
                let mut d_off = 0usize;
                let d_len = d.len as usize;
                // Write virtio_net_hdr_v1 portion
                if pos < NET_HDR_LEN {
                    let hdr_rem = NET_HDR_LEN - pos;
                    let n = hdr_rem.min(d_len);
                    let _ = mem.write_bytes(d.addr, &hdr[pos..pos + n]);
                    pos += n;
                    d_off += n;
                }
                // Write Ethernet frame payload directly (no temporary merged Vec!)
                if d_off < d_len && pos < total {
                    let frame_off = pos - NET_HDR_LEN;
                    let frame_rem = frame.len() - frame_off;
                    let n = frame_rem.min(d_len - d_off);
                    let _ =
                        mem.write_bytes(d.addr + d_off as u64, &frame[frame_off..frame_off + n]);
                    pos += n;
                }
            }
            Some(pos as u32)
        }
    }
}
