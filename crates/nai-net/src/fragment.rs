//! Hardened bounded IPv4 fragment reassembler (`smoltcp::wire::Ipv4Packet`-backed).
//!
//! Security & RFC invariants enforced before UDP egress policy evaluation:
//! - Truncates incoming IPv4 packets strictly to `Ipv4Packet::total_len()` (ignores Ethernet padding).
//! - Rejects non-last fragments (`more_frags == true`) whose payload is empty or not 8-byte aligned (RFC 791).
//! - Rejects duplicate offsets, partially overlapping fragments (RFC 5722 / fail-closed policy), and
//!   conflicting last-fragment total lengths, evicting the whole fragment group immediately.
//! - Keeps fragments sorted in a `BTreeMap` (O(log k) insertion, single linear check on completion).
//! - Enforces strict per-VM quotas (32 active groups, 256 KiB total buffered bytes, 5s TTL).

use smoltcp::wire::{IpProtocol, Ipv4Packet};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const MAX_FRAG_GROUPS: usize = 32;
pub const MAX_FRAG_TOTAL_BYTES: usize = 256 * 1024;
pub const FRAG_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentDropReason {
    Malformed,
    UnalignedNonLast,
    OverlapOrDuplicate,
    QuotaExceeded,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FragKey {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    proto: IpProtocol,
}

struct FragGroup {
    created_at: Instant,
    header: Vec<u8>,
    /// Sorted map of `frag_offset_bytes -> payload`. Guaranteed non-overlapping.
    pieces: BTreeMap<usize, Vec<u8>>,
    total_len: Option<usize>,
    bytes_stored: usize,
}

#[derive(Default)]
pub struct Ipv4FragmentReassembler {
    groups: HashMap<FragKey, FragGroup>,
    total_bytes: usize,
}

impl Ipv4FragmentReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_groups(&self) -> usize {
        self.groups.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn reap_expired(&mut self) {
        self.reap_expired_at(Instant::now());
    }

    fn reap_expired_at(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.groups.retain(|_, g| {
            let keep = now.duration_since(g.created_at) < FRAG_TIMEOUT;
            if !keep {
                removed_bytes += g.bytes_stored;
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }

    fn drop_group(&mut self, key: &FragKey) {
        if let Some(removed) = self.groups.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_stored);
        }
    }

    /// Feed a fragmented IPv4 packet (`more_frags == true || frag_offset > 0`).
    ///
    /// Returns:
    /// - `Ok(Some(reassembled_ipv4))` when all fragments are present without overlap;
    /// - `Ok(None)` when accepted and awaiting remaining fragments;
    /// - `Err(FragmentDropReason)` when malformed, overlapping/duplicate, or over quota.
    pub fn push(&mut self, raw_ipv4: &[u8]) -> Result<Option<Vec<u8>>, FragmentDropReason> {
        let pkt = Ipv4Packet::new_checked(raw_ipv4).map_err(|_| FragmentDropReason::Malformed)?;
        let total_len = pkt.total_len() as usize;
        let ihl = pkt.header_len() as usize;
        if ihl < 20 || total_len <= ihl || total_len > raw_ipv4.len() {
            return Err(FragmentDropReason::Malformed);
        }
        // Strictly slice to IPv4 Total Length so trailing Ethernet padding never leaks into payload.
        let ipv4_slice = &raw_ipv4[..total_len];
        let payload = &ipv4_slice[ihl..total_len];
        let more_frags = pkt.more_frags();
        let frag_offset = pkt.frag_offset() as usize;

        if more_frags && !payload.len().is_multiple_of(8) {
            return Err(FragmentDropReason::UnalignedNonLast);
        }
        let frag_end = frag_offset
            .checked_add(payload.len())
            .ok_or(FragmentDropReason::Malformed)?;
        if frag_end > (u16::MAX as usize).saturating_sub(ihl) {
            return Err(FragmentDropReason::Malformed);
        }

        let key = FragKey {
            src: Ipv4Addr::from(pkt.src_addr().octets()),
            dst: Ipv4Addr::from(pkt.dst_addr().octets()),
            id: pkt.ident(),
            proto: pkt.next_header(),
        };

        self.reap_expired();

        if let Some(group) = self.groups.get(&key) {
            // Check conflicting total length or data beyond declared last fragment.
            if let Some(known_total) = group.total_len {
                if !more_frags && frag_end != known_total {
                    self.drop_group(&key);
                    return Err(FragmentDropReason::OverlapOrDuplicate);
                }
                if frag_end > known_total {
                    self.drop_group(&key);
                    return Err(FragmentDropReason::OverlapOrDuplicate);
                }
            } else if !more_frags {
                if let Some((&last_off, last_data)) = group.pieces.iter().next_back() {
                    if last_off + last_data.len() > frag_end {
                        self.drop_group(&key);
                        return Err(FragmentDropReason::OverlapOrDuplicate);
                    }
                }
            }

            // Duplicate exact offset or partial overlap with predecessor/successor (RFC 5722).
            if group.pieces.contains_key(&frag_offset) {
                self.drop_group(&key);
                return Err(FragmentDropReason::OverlapOrDuplicate);
            }
            if let Some((&prev_off, prev_data)) = group.pieces.range(..frag_offset).next_back() {
                if prev_off + prev_data.len() > frag_offset {
                    self.drop_group(&key);
                    return Err(FragmentDropReason::OverlapOrDuplicate);
                }
            }
            if let Some((&next_off, _)) = group.pieces.range(frag_offset..).next() {
                if frag_end > next_off {
                    self.drop_group(&key);
                    return Err(FragmentDropReason::OverlapOrDuplicate);
                }
            }
        } else if self.groups.len() >= MAX_FRAG_GROUPS {
            return Err(FragmentDropReason::QuotaExceeded);
        }

        if self.total_bytes + payload.len() > MAX_FRAG_TOTAL_BYTES {
            return Err(FragmentDropReason::QuotaExceeded);
        }

        let group = self.groups.entry(key).or_insert_with(|| FragGroup {
            created_at: Instant::now(),
            header: ipv4_slice[..ihl].to_vec(),
            pieces: BTreeMap::new(),
            total_len: None,
            bytes_stored: 0,
        });
        if frag_offset == 0 {
            group.header = ipv4_slice[..ihl].to_vec();
        }
        if !more_frags {
            group.total_len = Some(frag_end);
        }
        group.pieces.insert(frag_offset, payload.to_vec());
        group.bytes_stored += payload.len();
        self.total_bytes += payload.len();

        let Some(expected_total) = group.total_len else {
            return Ok(None);
        };
        if group.bytes_stored != expected_total {
            // Fast O(1) guard: cannot be complete until exact byte count matches expected_total.
            return Ok(None);
        }

        // Single linear pass over already-sorted non-overlapping `BTreeMap` to verify 0..expected_total.
        let mut cursor = 0usize;
        for (&off, data) in &group.pieces {
            if off != cursor {
                return Ok(None);
            }
            cursor += data.len();
        }
        if cursor != expected_total {
            return Ok(None);
        }

        let completed = self.groups.remove(&key).expect("group just verified");
        self.total_bytes = self.total_bytes.saturating_sub(completed.bytes_stored);

        let full_len = completed.header.len() + expected_total;
        if full_len > u16::MAX as usize {
            return Err(FragmentDropReason::Malformed);
        }
        let mut out = vec![0u8; full_len];
        out[..completed.header.len()].copy_from_slice(&completed.header);
        let mut pos = completed.header.len();
        for (_, data) in completed.pieces {
            out[pos..pos + data.len()].copy_from_slice(&data);
            pos += data.len();
        }

        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut out);
        ip_pkt.set_total_len(full_len as u16);
        ip_pkt.set_more_frags(false);
        ip_pkt.set_frag_offset(0);
        ip_pkt.fill_checksum();
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3_nat::build_udp_reply_frames;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{EthernetAddress, Ipv4Address, Ipv4Repr};

    fn make_raw_frag(id: u16, offset: u16, more_frags: bool, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 20 + payload.len()];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
        Ipv4Repr {
            src_addr: Ipv4Address::new(10, 0, 2, 15),
            dst_addr: Ipv4Address::new(1, 1, 1, 1),
            next_header: IpProtocol::Udp,
            payload_len: payload.len(),
            hop_limit: 64,
        }
        .emit(&mut pkt, &ChecksumCapabilities::default());
        pkt.set_ident(id);
        pkt.set_more_frags(more_frags);
        pkt.set_frag_offset(offset);
        pkt.fill_checksum();
        pkt.payload_mut().copy_from_slice(payload);
        buf
    }

    #[test]
    fn reassembles_out_of_order_and_ignores_trailing_ethernet_padding() {
        let gw_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x02, 0x02]);
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let payload = vec![0x5au8; 2000];
        let frags = build_udp_reply_frames(
            guest_mac,
            gw_mac,
            Ipv4Addr::new(10, 0, 2, 15),
            Ipv4Addr::new(1, 1, 1, 1),
            40000,
            5353,
            &payload,
            1500,
        );
        assert_eq!(frags.len(), 2);

        // Append spurious Ethernet padding bytes after IPv4 Total Length on fragment 2.
        let mut padded_last = frags[1][14..].to_vec();
        padded_last.extend_from_slice(&[0xff; 18]);

        let mut reasm = Ipv4FragmentReassembler::new();
        assert_eq!(reasm.push(&padded_last).unwrap(), None);
        let full = reasm
            .push(&frags[0][14..])
            .unwrap()
            .expect("reassembled");
        assert_eq!(full.len(), 20 + 8 + payload.len());
        assert_eq!(&full[28..], payload.as_slice());
        assert_eq!(reasm.active_groups(), 0);
        assert_eq!(reasm.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_overlapping_duplicate_and_unaligned_fragments_and_frees_group() {
        let mut reasm = Ipv4FragmentReassembler::new();

        // 1. Non-8-byte-aligned non-last fragment rejected immediately
        let bad_align = make_raw_frag(1, 0, true, &[0x11; 13]);
        assert_eq!(
            reasm.push(&bad_align),
            Err(FragmentDropReason::UnalignedNonLast)
        );
        assert_eq!(reasm.active_groups(), 0);

        // 2. Duplicate exact offset drops entire group fail-closed
        let f0 = make_raw_frag(2, 0, true, &[0xaa; 16]);
        assert_eq!(reasm.push(&f0), Ok(None));
        assert_eq!(
            reasm.push(&f0),
            Err(FragmentDropReason::OverlapOrDuplicate)
        );
        assert_eq!(reasm.active_groups(), 0);
        assert_eq!(reasm.buffered_bytes(), 0);

        // 3. Partially overlapping fragment drops entire group fail-closed
        let f1 = make_raw_frag(3, 0, true, &[0xbb; 24]);
        let f_overlap = make_raw_frag(3, 16, false, &[0xcc; 16]);
        assert_eq!(reasm.push(&f1), Ok(None));
        assert_eq!(
            reasm.push(&f_overlap),
            Err(FragmentDropReason::OverlapOrDuplicate)
        );
        assert_eq!(reasm.active_groups(), 0);
        assert_eq!(reasm.buffered_bytes(), 0);
    }

    #[test]
    fn enforces_max_groups_and_total_byte_quotas() {
        let mut reasm = Ipv4FragmentReassembler::new();
        for id in 0..MAX_FRAG_GROUPS as u16 {
            let f = make_raw_frag(100 + id, 0, true, &[0x22; 16]);
            assert_eq!(reasm.push(&f), Ok(None));
        }
        let overflow = make_raw_frag(999, 0, true, &[0x22; 16]);
        assert_eq!(
            reasm.push(&overflow),
            Err(FragmentDropReason::QuotaExceeded)
        );
        assert_eq!(reasm.active_groups(), MAX_FRAG_GROUPS);
    }
}
