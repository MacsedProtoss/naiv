//! Standard 2-queue Modern VirtIO Traditional Memory Balloon (`0x1af4:0x1045`,
//! Subsystem Device ID `0x0005`) for Stock macOS (`AppleVirtIOBalloon` with
//! Ambrosia `Kernel.Patch`) and future Linux guests.
//!
//! Design invariants:
//! 1. **2 queues only** (`0 = inflateq`, `1 = deflateq`); omits `statsq` (broken
//!    all-zero `appendBytes` bug on Stock macOS 26.5/27.2) and `DEFLATE_ON_OOM`.
//! 2. **4 KiB PFN -> 16 KiB Apple Silicon host-page aggregation** (`BalloonPageTracker`):
//!    only discards a 16 KiB host page once all 4 sub-pages (`mask == 0xF`) are inflated,
//!    and invokes `MemoryDiscardSink::reuse_guest_pages` (`MADV_FREE_REUSE`) on deflate.
//! 3. **`used.len = pfn_bytes`**: `AppleVirtIOBalloon` updates `config.actual` via
//!    `actual ±= used_len >> 2`, while Linux ignores `used.len`.
//! 4. **32-bit MMIO read latch**: `AppleVirtIOPCITransport::getConfig` reads `num_pages`
//!    with four 1-byte `ldrb` traps without checking `config_generation`; latching on
//!    `offset == 0` eliminates torn reads under concurrent host updates.

use super::{
    Descriptor, VirtioBackend, VirtioPciDevice, VIRTIO_BALLOON_F_MUST_TELL_HOST,
    VIRTIO_PCI_DEVICE_BALLOON,
};
use crate::bus::{GuestMemory, MemoryDiscardSink};
use base64::Engine as _;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const BALLOON_PAGE_SIZE: u64 = 4096;
const HOST_PAGE_SIZE: u64 = 16384;

/// Backend-only snapshot state stored in `DeviceStates.balloon` (`vmstate.bin`).
///
/// PCI transport state (`bar0`, MSI-X table, `msix_config_vector`, `config_generation`,
/// virtqueues) lives in `DeviceStates.virtio_queues` (matching `VirtioFsSnapshot`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VirtioBalloonSnapshot {
    pub dev_index: u8,
    pub num_pages: u32,
    pub actual_pages: u32,
    /// RLE-compressed + Base64-encoded 4-bit-per-16KiB subpage bitmap.
    #[serde(default)]
    pub inflated_bitmap_b64: String,
    /// Preserves `Auto -> Hvc` arbitration across COW forks.
    #[serde(default)]
    pub hvc_observed: bool,
}

/// Live counters returned by `VirtioBalloonBackend::stats_snapshot`.
#[derive(Clone, Copy, Debug, Default)]
pub struct BalloonStatsSnapshot {
    pub driver_ok: bool,
    pub num_pages: u32,
    pub actual_pages: u32,
    pub inflated_4k_pages: u64,
    pub inflated_16k_pages: u64,
    pub reclaimed_private_bytes: u64,
    pub inflate_calls: u64,
    pub deflate_calls: u64,
    pub invalid_pfn_count: u64,
}

/// Error returned when a guest PFN lies outside the tracked RAM region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalloonPfnError {
    OutOfRange,
}

impl std::fmt::Display for BalloonPfnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PFN is outside the balloon RAM region")
    }
}

impl std::error::Error for BalloonPfnError {}

/// 4-bit-per-16KiB-page aggregator mapping VirtIO 4 KiB PFNs onto Apple Silicon 16 KiB host pages.
pub struct BalloonPageTracker {
    ram_base: u64,
    ram_size: u64,
    /// Packed nibbles: low nibble = even 16 KiB page, high nibble = odd 16 KiB page.
    nibbles: Vec<u8>,
    inflated_4k_pages: u64,
    inflated_16k_pages: u64,
}

impl BalloonPageTracker {
    pub fn new(ram_base: u64, ram_size: u64) -> Self {
        let num_16k = (ram_size / HOST_PAGE_SIZE) as usize;
        let bytes = num_16k.div_ceil(2);
        Self {
            ram_base,
            ram_size,
            nibbles: vec![0u8; bytes],
            inflated_4k_pages: 0,
            inflated_16k_pages: 0,
        }
    }

    pub fn reset(&mut self) {
        self.nibbles.fill(0);
        self.inflated_4k_pages = 0;
        self.inflated_16k_pages = 0;
    }

    pub fn inflated_4k_pages(&self) -> u64 {
        self.inflated_4k_pages
    }

    pub fn inflated_16k_pages(&self) -> u64 {
        self.inflated_16k_pages
    }

    fn get_nibble(&self, host_pg: usize) -> u8 {
        let b = self.nibbles[host_pg / 2];
        if (host_pg & 1) == 0 {
            b & 0x0f
        } else {
            (b >> 4) & 0x0f
        }
    }

    fn set_nibble(&mut self, host_pg: usize, val: u8) {
        let slot = &mut self.nibbles[host_pg / 2];
        if (host_pg & 1) == 0 {
            *slot = (*slot & 0xf0) | (val & 0x0f);
        } else {
            *slot = (*slot & 0x0f) | ((val & 0x0f) << 4);
        }
    }

    /// Record a 4 KiB PFN as inflated. Returns `Some(gpa_16k)` when all 4 sub-pages
    /// of its 16 KiB host page transition to `0xF`.
    pub fn inflate_pfn(&mut self, pfn: u32) -> Result<Option<u64>, BalloonPfnError> {
        let gpa = (pfn as u64) << 12;
        let off = gpa
            .checked_sub(self.ram_base)
            .ok_or(BalloonPfnError::OutOfRange)?;
        if off
            .checked_add(BALLOON_PAGE_SIZE)
            .is_none_or(|e| e > self.ram_size)
        {
            return Err(BalloonPfnError::OutOfRange);
        }
        let host_pg = (off / HOST_PAGE_SIZE) as usize;
        let sub_bit = 1u8 << ((pfn & 3) as u8);
        let prev = self.get_nibble(host_pg);
        if (prev & sub_bit) != 0 {
            return Ok(None);
        }
        let next = prev | sub_bit;
        self.set_nibble(host_pg, next);
        self.inflated_4k_pages += 1;
        if prev != 0x0f && next == 0x0f {
            self.inflated_16k_pages += 1;
            return Ok(Some(self.ram_base + (host_pg as u64) * HOST_PAGE_SIZE));
        }
        Ok(None)
    }

    /// Record a 4 KiB PFN as deflated. Returns `Some(gpa_16k)` when its 16 KiB host page
    /// transitions out of full `0xF` (triggering `MADV_FREE_REUSE`).
    pub fn deflate_pfn(&mut self, pfn: u32) -> Result<Option<u64>, BalloonPfnError> {
        let gpa = (pfn as u64) << 12;
        let off = gpa
            .checked_sub(self.ram_base)
            .ok_or(BalloonPfnError::OutOfRange)?;
        if off
            .checked_add(BALLOON_PAGE_SIZE)
            .is_none_or(|e| e > self.ram_size)
        {
            return Err(BalloonPfnError::OutOfRange);
        }
        let host_pg = (off / HOST_PAGE_SIZE) as usize;
        let sub_bit = 1u8 << ((pfn & 3) as u8);
        let prev = self.get_nibble(host_pg);
        if (prev & sub_bit) == 0 {
            return Ok(None);
        }
        let next = prev & !sub_bit;
        self.set_nibble(host_pg, next);
        self.inflated_4k_pages = self.inflated_4k_pages.saturating_sub(1);
        if prev == 0x0f && next != 0x0f {
            self.inflated_16k_pages = self.inflated_16k_pages.saturating_sub(1);
            return Ok(Some(self.ram_base + (host_pg as u64) * HOST_PAGE_SIZE));
        }
        Ok(None)
    }

    /// Encode the packed nibble bitmap as RLE + Base64 for compact JSON `vmstate.bin`.
    ///
    /// Wire format before Base64: magic `b"BLR1"` + repeated `(val: u8, run_len: u32 LE)` pairs.
    pub fn encode_rle_b64(&self) -> String {
        let mut rle = Vec::with_capacity(64);
        rle.extend_from_slice(b"BLR1");
        let mut i = 0usize;
        while i < self.nibbles.len() {
            let val = self.nibbles[i];
            let mut run = 1u32;
            while i + (run as usize) < self.nibbles.len()
                && self.nibbles[i + (run as usize)] == val
                && run < u32::MAX
            {
                run += 1;
            }
            rle.push(val);
            rle.extend_from_slice(&run.to_le_bytes());
            i += run as usize;
        }
        base64::engine::general_purpose::STANDARD.encode(rle)
    }

    /// Restore the packed nibble bitmap from an RLE + Base64 snapshot payload and recompute counts.
    pub fn decode_rle_b64(&mut self, b64: &str) -> Result<(), String> {
        if b64.is_empty() {
            self.reset();
            return Ok(());
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("decode balloon bitmap base64: {e}"))?;
        if raw.len() < 4 || &raw[0..4] != b"BLR1" {
            return Err("invalid balloon bitmap RLE magic".to_string());
        }
        let body = &raw[4..];
        if body.len() % 5 != 0 {
            return Err("truncated balloon bitmap RLE stream".to_string());
        }
        self.nibbles.fill(0);
        let mut cursor = 0usize;
        for chunk in body.as_chunks::<5>().0 {
            let val = chunk[0];
            let run = u32::from_le_bytes(chunk[1..5].try_into().unwrap()) as usize;
            let end = cursor.saturating_add(run).min(self.nibbles.len());
            if cursor < end {
                self.nibbles[cursor..end].fill(val);
            }
            cursor = cursor.saturating_add(run);
        }
        self.recompute_counts();
        Ok(())
    }

    fn recompute_counts(&mut self) {
        let num_16k = (self.ram_size / HOST_PAGE_SIZE) as usize;
        let mut c4k = 0u64;
        let mut c16k = 0u64;
        for pg in 0..num_16k {
            let nib = self.get_nibble(pg);
            c4k += nib.count_ones() as u64;
            if nib == 0x0f {
                c16k += 1;
            }
        }
        self.inflated_4k_pages = c4k;
        self.inflated_16k_pages = c16k;
    }
}

struct BalloonInner {
    num_pages: u32,
    latched_num_pages: u32,
    actual: u32,
    driver_ok: bool,
    tracker: BalloonPageTracker,
    reclaimed_private_bytes: u64,
    inflate_calls: u64,
    deflate_calls: u64,
    invalid_pfn_count: u64,
    on_driver_ok_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    on_activity_cb: Option<Arc<dyn Fn(bool, u64) + Send + Sync>>,
}

/// 2-queue Modern VirtIO Traditional Memory Balloon backend (`0x1af4:0x1045`).
pub struct VirtioBalloonBackend {
    discard: Arc<dyn MemoryDiscardSink>,
    inner: Mutex<BalloonInner>,
}

impl VirtioBalloonBackend {
    pub fn new(ram_base: u64, ram_size: u64, discard: Arc<dyn MemoryDiscardSink>) -> Self {
        Self {
            discard,
            inner: Mutex::new(BalloonInner {
                num_pages: 0,
                latched_num_pages: 0,
                actual: 0,
                driver_ok: false,
                tracker: BalloonPageTracker::new(ram_base, ram_size),
                reclaimed_private_bytes: 0,
                inflate_calls: 0,
                deflate_calls: 0,
                invalid_pfn_count: 0,
                on_driver_ok_cb: None,
                on_activity_cb: None,
            }),
        }
    }

    /// Register a callback invoked when the guest driver reaches `DRIVER_OK`.
    pub fn set_on_driver_ok(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.inner.lock().on_driver_ok_cb = Some(cb);
    }

    /// Register a callback invoked after every `inflateq` (`is_inflate = true`) or `deflateq`
    /// (`is_inflate = false`) completion with the new `inflated_4k_pages` total.
    pub fn set_on_activity(&self, cb: Arc<dyn Fn(bool, u64) + Send + Sync>) {
        self.inner.lock().on_activity_cb = Some(cb);
    }

    /// Update `num_pages` (in 4 KiB units) and notify the guest via a VirtIO config-change IRQ.
    pub fn set_target_pages(&self, pci: &VirtioPciDevice, num_pages: u32) -> bool {
        {
            let mut g = self.inner.lock();
            g.num_pages = num_pages;
        }
        pci.notify_config_change()
    }

    /// Silently reset `num_pages` back to the host-tracked `inflated_4k_pages` without firing
    /// an interrupt (used on single-step in-flight timeout to clear stale target deltas).
    pub fn sync_target_to_inflated_silent(&self) -> u32 {
        let mut g = self.inner.lock();
        let cur = g.tracker.inflated_4k_pages().min(u32::MAX as u64) as u32;
        g.num_pages = cur;
        cur
    }

    pub fn stats_snapshot(&self) -> BalloonStatsSnapshot {
        let g = self.inner.lock();
        BalloonStatsSnapshot {
            driver_ok: g.driver_ok,
            num_pages: g.num_pages,
            actual_pages: g.actual,
            inflated_4k_pages: g.tracker.inflated_4k_pages(),
            inflated_16k_pages: g.tracker.inflated_16k_pages(),
            reclaimed_private_bytes: g.reclaimed_private_bytes,
            inflate_calls: g.inflate_calls,
            deflate_calls: g.deflate_calls,
            invalid_pfn_count: g.invalid_pfn_count,
        }
    }

    pub fn save_snapshot(&self, dev_index: u8, hvc_observed: bool) -> VirtioBalloonSnapshot {
        let g = self.inner.lock();
        VirtioBalloonSnapshot {
            dev_index,
            num_pages: g.num_pages,
            actual_pages: g.actual,
            inflated_bitmap_b64: g.tracker.encode_rle_b64(),
            hvc_observed,
        }
    }

    pub fn restore_snapshot(&self, snap: &VirtioBalloonSnapshot) {
        let mut g = self.inner.lock();
        g.num_pages = snap.num_pages;
        g.latched_num_pages = snap.num_pages;
        g.actual = snap.actual_pages;
        if let Err(e) = g.tracker.decode_rle_b64(&snap.inflated_bitmap_b64) {
            tracing::warn!(error = %e, "failed to decode VirtioBalloonSnapshot bitmap; resetting tracker");
            g.tracker.reset();
        }
    }
}

impl VirtioBackend for VirtioBalloonBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_BALLOON
    }

    fn pci_class_code(&self) -> u32 {
        0x0500_0000 // Memory controller
    }

    fn device_features(&self) -> u64 {
        // Only advertise MUST_TELL_HOST (bit 0). Explicitly omit STATS_VQ (broken all-zero
        // appendBytes bug in AppleVirtIO.kext 26.5/27.2) and DEFLATE_ON_OOM (unnegotiated).
        VIRTIO_BALLOON_F_MUST_TELL_HOST
    }

    fn num_queues(&self) -> usize {
        2 // 0 = inflateq, 1 = deflateq
    }

    fn read_config(&self, offset: u64, size: u8) -> u64 {
        let mut g = self.inner.lock();
        // Latch `num_pages` on byte 0 read so AppleVirtIOPCITransport's four 1-byte `ldrb`
        // reads never observe a torn intermediate u32 if host updates `num_pages` concurrently.
        if offset == 0 {
            g.latched_num_pages = g.num_pages;
        }
        let mut cfg = [0u8; 8];
        cfg[0..4].copy_from_slice(&g.latched_num_pages.to_le_bytes());
        cfg[4..8].copy_from_slice(&g.actual.to_le_bytes());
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
        let mut cfg = [0u8; 8];
        cfg[0..4].copy_from_slice(&g.num_pages.to_le_bytes());
        cfg[4..8].copy_from_slice(&g.actual.to_le_bytes());
        let off = offset as usize;
        for i in 0..size as usize {
            let pos = off + i;
            // Only `actual` (bytes 4..8) is guest-writable per VirtIO 1.2 §5.5.4.
            if (4..8).contains(&pos) {
                cfg[pos] = ((value >> (i * 8)) & 0xff) as u8;
            }
        }
        g.actual = u32::from_le_bytes(cfg[4..8].try_into().unwrap());
    }

    fn on_driver_ok(&self, _driver_features: u64) {
        let cb = {
            let mut g = self.inner.lock();
            g.driver_ok = true;
            g.on_driver_ok_cb.clone()
        };
        if let Some(cb) = cb {
            cb();
        }
    }

    fn on_restore_active(&self) {
        self.inner.lock().driver_ok = true;
    }

    fn on_reset(&self) {
        let mut g = self.inner.lock();
        g.driver_ok = false;
        g.actual = 0;
        g.tracker.reset();
    }

    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        let mut raw = Vec::new();
        for d in chain {
            if d.is_write_only() || d.len == 0 {
                continue;
            }
            let start = raw.len();
            raw.resize(start + d.len as usize, 0);
            if mem.read_bytes(d.addr, &mut raw[start..]).is_err() {
                raw.truncate(start);
            }
        }
        let pfn_count = (raw.len() / 4) as u64;
        let pfn_bytes = (pfn_count * 4) as u32;

        match q_idx {
            0 => {
                // inflateq: guest returns 4 KiB PFNs -> aggregate to 16 KiB -> discard
                let mut ranges = Vec::new();
                let mut invalid = 0u64;
                let (cur4k, cb) = {
                    let mut g = self.inner.lock();
                    for chunk in raw.as_chunks::<4>().0 {
                        let pfn = u32::from_le_bytes(*chunk);
                        match g.tracker.inflate_pfn(pfn) {
                            Ok(Some(gpa16k)) => ranges.push((gpa16k, HOST_PAGE_SIZE)),
                            Ok(None) => {}
                            Err(BalloonPfnError::OutOfRange) => invalid += 1,
                        }
                    }
                    g.invalid_pfn_count = g.invalid_pfn_count.saturating_add(invalid);
                    g.inflate_calls = g.inflate_calls.saturating_add(1);
                    (g.tracker.inflated_4k_pages(), g.on_activity_cb.clone())
                };
                if invalid > 0 {
                    tracing::debug!(invalid, "virtio-balloon inflateq ignored out-of-range PFNs");
                }
                let reclaimed = if ranges.is_empty() {
                    0
                } else {
                    self.discard.discard_guest_batch(&mut ranges)
                };
                if reclaimed > 0 {
                    let mut g = self.inner.lock();
                    g.reclaimed_private_bytes = g.reclaimed_private_bytes.saturating_add(reclaimed);
                }
                if let Some(cb) = cb {
                    cb(true, cur4k);
                }
                // Return `pfn_bytes` so AppleVirtIOBalloon's `actual += used_len >> 2` stays in sync.
                Some(pfn_bytes)
            }
            1 => {
                // deflateq: guest reclaims 4 KiB PFNs -> clear subpage bits -> MADV_FREE_REUSE
                let mut reuse_gpas = Vec::new();
                let mut invalid = 0u64;
                let (cur4k, cb) = {
                    let mut g = self.inner.lock();
                    for chunk in raw.as_chunks::<4>().0 {
                        let pfn = u32::from_le_bytes(*chunk);
                        match g.tracker.deflate_pfn(pfn) {
                            Ok(Some(gpa16k)) => reuse_gpas.push(gpa16k),
                            Ok(None) => {}
                            Err(BalloonPfnError::OutOfRange) => invalid += 1,
                        }
                    }
                    g.invalid_pfn_count = g.invalid_pfn_count.saturating_add(invalid);
                    g.deflate_calls = g.deflate_calls.saturating_add(1);
                    (g.tracker.inflated_4k_pages(), g.on_activity_cb.clone())
                };
                if invalid > 0 {
                    tracing::debug!(invalid, "virtio-balloon deflateq ignored out-of-range PFNs");
                }
                if !reuse_gpas.is_empty() {
                    self.discard.reuse_guest_pages(&reuse_gpas);
                }
                if let Some(cb) = cb {
                    cb(false, cur4k);
                }
                Some(pfn_bytes)
            }
            _ => Some(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{IrqSink, MmioDevice, NullIrqSink};
    use crate::virtio::VirtioPciSnapshot;

    struct RecordingDiscard {
        discarded: Mutex<Vec<(u64, u64)>>,
        reused: Mutex<Vec<u64>>,
    }

    impl RecordingDiscard {
        fn new() -> Self {
            Self {
                discarded: Mutex::new(Vec::new()),
                reused: Mutex::new(Vec::new()),
            }
        }
    }

    impl MemoryDiscardSink for RecordingDiscard {
        fn discard_guest_batch(&self, ranges: &mut Vec<(u64, u64)>) -> u64 {
            let total: u64 = ranges.iter().map(|&(_, l)| l).sum();
            self.discarded.lock().extend_from_slice(ranges);
            total
        }
        fn reuse_guest_pages(&self, gpas_16k: &[u64]) {
            self.reused.lock().extend_from_slice(gpas_16k);
        }
    }

    struct VecMem {
        base: u64,
        data: Mutex<Vec<u8>>,
    }

    impl GuestMemory for VecMem {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            let off = (gpa - self.base) as usize;
            let g = self.data.lock();
            dst.copy_from_slice(&g[off..off + dst.len()]);
            Ok(())
        }
        fn write_bytes(&self, gpa: u64, src: &[u8]) -> anyhow::Result<()> {
            let off = (gpa - self.base) as usize;
            let mut g = self.data.lock();
            g[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn tracker_aggregates_4k_pfns_into_16k_pages_and_roundtrips_rle() {
        let base = 0x1_0000_0000u64;
        let size = 1024 * 1024u64; // 1 MiB = 64 x 16 KiB pages
        let mut t = BalloonPageTracker::new(base, size);
        let pfn0 = (base >> 12) as u32;

        // First 3 sub-pages must NOT trigger 16 KiB discard
        assert_eq!(t.inflate_pfn(pfn0), Ok(None));
        assert_eq!(t.inflate_pfn(pfn0 + 1), Ok(None));
        assert_eq!(t.inflate_pfn(pfn0 + 2), Ok(None));
        assert_eq!(t.inflated_4k_pages(), 3);
        assert_eq!(t.inflated_16k_pages(), 0);

        // 4th sub-page completes the 16 KiB host page
        assert_eq!(t.inflate_pfn(pfn0 + 3), Ok(Some(base)));
        assert_eq!(t.inflated_4k_pages(), 4);
        assert_eq!(t.inflated_16k_pages(), 1);

        // Out-of-bounds PFN is rejected cleanly
        assert_eq!(t.inflate_pfn(0), Err(BalloonPfnError::OutOfRange));
        assert_eq!(
            t.inflate_pfn(((base + size) >> 12) as u32),
            Err(BalloonPfnError::OutOfRange)
        );

        // RLE + Base64 roundtrip preserves exact counts and bits
        let enc = t.encode_rle_b64();
        let mut t2 = BalloonPageTracker::new(base, size);
        t2.decode_rle_b64(&enc).unwrap();
        assert_eq!(t2.inflated_4k_pages(), 4);
        assert_eq!(t2.inflated_16k_pages(), 1);

        // Deflating one sub-page triggers MADV_FREE_REUSE on that 16 KiB page
        assert_eq!(t2.deflate_pfn(pfn0 + 1), Ok(Some(base)));
        assert_eq!(t2.inflated_4k_pages(), 3);
        assert_eq!(t2.inflated_16k_pages(), 0);
        // Deflating remaining sub-pages does not re-trigger reuse
        assert_eq!(t2.deflate_pfn(pfn0), Ok(None));
        assert_eq!(t2.deflate_pfn(pfn0 + 2), Ok(None));
        assert_eq!(t2.deflate_pfn(pfn0 + 3), Ok(None));
        assert_eq!(t2.inflated_4k_pages(), 0);
    }

    #[test]
    fn balloon_read_latch_prevents_torn_byte_reads() {
        let base = 0x1_0000_0000u64;
        let sink = Arc::new(RecordingDiscard::new());
        let backend = Arc::new(VirtioBalloonBackend::new(base, 64 * 1024, sink));
        let mem = Arc::new(VecMem {
            base,
            data: Mutex::new(vec![0u8; 64 * 1024]),
        });
        let dev = VirtioPciDevice::new(
            4,
            0x5000_0000,
            backend.clone(),
            mem,
            Arc::new(NullIrqSink),
            68,
        );

        backend.set_target_pages(&dev, 0x0001_0000);
        // Guest starts 4x 1-byte read at offset 0 -> latches 0x0001_0000
        let b0 = backend.read_config(0, 1) as u8;
        let b1 = backend.read_config(1, 1) as u8;
        // Host mutates num_pages mid-read!
        backend.set_target_pages(&dev, 0x0000_FFFF);
        let b2 = backend.read_config(2, 1) as u8;
        let b3 = backend.read_config(3, 1) as u8;
        // Guest still observes atomic snapshot 0x0001_0000 (not torn 0x0000_0000)!
        assert_eq!(u32::from_le_bytes([b0, b1, b2, b3]), 0x0001_0000);
        // Next read starting at offset 0 observes the new value 0x0000_FFFF
        let n0 = backend.read_config(0, 1) as u8;
        let n1 = backend.read_config(1, 1) as u8;
        let n2 = backend.read_config(2, 1) as u8;
        let n3 = backend.read_config(3, 1) as u8;
        assert_eq!(u32::from_le_bytes([n0, n1, n2, n3]), 0x0000_FFFF);
    }

    #[test]
    fn inflate_deflate_process_chain_returns_pfn_bytes_and_triggers_reuse() {
        let base = 0x1_0000_0000u64;
        let sink = Arc::new(RecordingDiscard::new());
        let backend = Arc::new(VirtioBalloonBackend::new(base, 128 * 1024, sink.clone()));
        let mem = VecMem {
            base,
            data: Mutex::new(vec![0u8; 128 * 1024]),
        };
        let pfn_base = (base >> 12) as u32;
        let pfns: [u32; 5] = [pfn_base, pfn_base + 1, pfn_base + 2, pfn_base + 3, 0xDEAD];
        let mut raw = Vec::new();
        for p in pfns {
            raw.extend_from_slice(&p.to_le_bytes());
        }
        mem.write_bytes(base + 0x1000, &raw).unwrap();
        let chain = [Descriptor {
            addr: base + 0x1000,
            len: raw.len() as u32,
            flags: 0,
        }];

        // Inflate: 4 valid PFNs complete 16 KiB page, 1 invalid PFN ignored, used.len == 20 bytes
        assert_eq!(backend.process_chain(0, &chain, &mem), Some(20));
        assert_eq!(*sink.discarded.lock(), vec![(base, 16384)]);
        let st = backend.stats_snapshot();
        assert_eq!(st.inflated_4k_pages, 4);
        assert_eq!(st.inflated_16k_pages, 1);
        assert_eq!(st.invalid_pfn_count, 1);
        assert_eq!(st.reclaimed_private_bytes, 16384);

        // Deflate: clears all 4 valid PFNs, invokes reuse_guest_pages([base]), used.len == 20 bytes
        assert_eq!(backend.process_chain(1, &chain, &mem), Some(20));
        assert_eq!(*sink.reused.lock(), vec![base]);
        let st2 = backend.stats_snapshot();
        assert_eq!(st2.inflated_4k_pages, 0);
        assert_eq!(st2.inflated_16k_pages, 0);
    }

    struct RecordingIrq {
        msis: Mutex<Vec<(u64, u32)>>,
        spis: Mutex<Vec<(u32, bool)>>,
    }

    impl IrqSink for RecordingIrq {
        fn set_spi(&self, intid: u32, level: bool) {
            self.spis.lock().push((intid, level));
        }
        fn send_msi(&self, address: u64, intid: u32) {
            self.msis.lock().push((address, intid));
        }
    }

    #[test]
    fn notify_config_change_guards_driver_ok_and_msix_no_vector() {
        let base = 0x1_0000_0000u64;
        let sink = Arc::new(RecordingDiscard::new());
        let backend = Arc::new(VirtioBalloonBackend::new(base, 64 * 1024, sink));
        let mem = Arc::new(VecMem {
            base,
            data: Mutex::new(vec![0u8; 64 * 1024]),
        });
        let irq = Arc::new(RecordingIrq {
            msis: Mutex::new(Vec::new()),
            spis: Mutex::new(Vec::new()),
        });
        let dev = VirtioPciDevice::new(4, 0x5000_0000, backend, mem, irq.clone(), 68);

        // Before DRIVER_OK -> must NOT fire
        assert!(!dev.notify_config_change());
        assert!(irq.msis.lock().is_empty() && irq.spis.lock().is_empty());

        // Set DRIVER_OK (status = 4) with MSI-X enabled but msix_config_vector == 0xffff
        let msix_off = dev.capability_offsets().last().copied().unwrap() as u64;
        dev.config_write(msix_off + 2, 2, 1 << 15);
        dev.write(0x14, 1, 4);
        assert!(!dev.notify_config_change());
        // Must NOT fall back to legacy SPI when MSI-X is enabled!
        assert!(irq.spis.lock().is_empty());
        assert!(irq.msis.lock().is_empty());

        // Bind config vector 0 and unmask it -> MSI fires
        dev.write(0x4000, 4, 0x1fff_0040);
        dev.write(0x4004, 4, 0);
        dev.write(0x4008, 4, 0x77);
        dev.write(0x400c, 4, 0);
        dev.write(0x10, 2, 0); // msix_config_vector = 0
        assert!(dev.notify_config_change());
        assert_eq!(*irq.msis.lock(), vec![(0x1fff_0040, 0x77)]);

        // Legacy snapshot without msix_config_vector deserializes to 0xffff (NOT 0!)
        let snap_json = r#"{
            "dev_index": 4,
            "bar0_base": 1342177280,
            "status": 4,
            "driver_features": 0,
            "queue_select": 0,
            "msix_enabled": true,
            "msix_func_mask": false,
            "msix_table": [],
            "queues": []
        }"#;
        let parsed: VirtioPciSnapshot = serde_json::from_str(snap_json).unwrap();
        assert_eq!(parsed.msix_config_vector, 0xffff);
        assert_eq!(parsed.config_generation, 0);
    }
}
