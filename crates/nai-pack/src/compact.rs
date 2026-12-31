//! Stateless size-tiered suffix compaction over OCI layer descriptors.
//!
//! Zero custom annotations or tier state machines: decisions are pure functions of the existing
//! layer sizes `[L0, d1, d2, ...]` plus the newly sealed delta size. Never touches `L0` (`index 0`)
//! during routine incremental updates so consumer `L0` caches remain warm across updates.

/// Given existing disk layer sizes (`existing_sizes[0]` is `L0`) and a newly sealed delta of size
/// `new_delta_size`, return `Some(keep_prefix_len)` if suffix layers `[keep_prefix_len..]` +
/// `new_delta` should be compacted into one layer, or `None` to simply append `new_delta`.
///
/// Guarantees:
/// - `keep_prefix_len >= 1` (`L0` is NEVER invalidated during incremental updates).
/// - Resulting layer count is always `<= max_layers` (for `max_layers >= 2`).
/// - Prefers merging the smallest hot tail first (size-tiered universal compaction) so a small
///   hourly delta does not repeatedly re-download a much larger older rollup unless needed.
pub fn plan_suffix_compaction(
    existing_sizes: &[u64],
    new_delta_size: u64,
    max_layers: usize,
) -> Option<usize> {
    let max_layers = max_layers.max(2);
    let next_total = existing_sizes.len() + 1;
    if next_total <= max_layers {
        return None;
    }

    // Minimal suffix start to bring `keep_prefix_len + 1 <= max_layers`.
    let mut keep_prefix = max_layers - 1;
    if keep_prefix >= existing_sizes.len() {
        keep_prefix = existing_sizes.len().saturating_sub(1);
    }
    keep_prefix = keep_prefix.max(1);

    // Extend suffix leftward into `existing_sizes[1..]` whenever the immediately preceding delta
    // layer is <= 2x the running suffix sum (universal size-tiered compaction: merges peer-sized
    // rollups together while stopping before much larger older rollups and always before L0).
    let mut suffix_sum: u64 = existing_sizes[keep_prefix..]
        .iter()
        .copied()
        .fold(new_delta_size, u64::saturating_add);
    while keep_prefix > 1 {
        let prev = existing_sizes[keep_prefix - 1];
        if prev <= suffix_sum.saturating_mul(2) {
            suffix_sum = suffix_sum.saturating_add(prev);
            keep_prefix -= 1;
        } else {
            break;
        }
    }

    Some(keep_prefix)
}

/// Evaluate whether a full `L0` rebuild (`--rebase-if-needed`) is warranted based purely on the
/// OCI manifest's existing layer sizes.
pub fn needs_l0_rebase(
    existing_sizes: &[u64],
    max_layers: usize,
    max_delta_ratio: f64,
) -> Option<String> {
    if existing_sizes.len() <= 1 {
        return None;
    }
    let l0 = existing_sizes[0];
    let deltas: u64 = existing_sizes[1..].iter().copied().sum();
    if l0 > 0 {
        let ratio = deltas as f64 / l0 as f64;
        if ratio > max_delta_ratio {
            return Some(format!(
                "delta ratio {:.1}% ({:.1} MiB / {:.1} MiB) > {:.0}%",
                ratio * 100.0,
                deltas as f64 / 1_048_576.0,
                l0 as f64 / 1_048_576.0,
                max_delta_ratio * 100.0
            ));
        }
    }
    if existing_sizes.len() > max_layers {
        return Some(format!(
            "layer count {} > max_layers {}",
            existing_sizes.len(),
            max_layers
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_tiered_compaction_keeps_l0_and_large_older_rollups() {
        // L0 = 100 MiB, D1 = 20 MiB, H1..H5 = 1 MiB each; max_layers = 6 -> appending H6 triggers!
        let layers = vec![
            100_000_000,
            20_000_000,
            1_000_000,
            1_000_000,
            1_000_000,
            1_000_000,
        ];
        // Merging H1..H5 + H6 = 5 MiB; D1 (20 MiB) > 2 * 5 MiB so D1 is preserved untouched!
        let kp = plan_suffix_compaction(&layers, 1_000_000, 6).unwrap();
        assert_eq!(kp, 2); // keeps [L0, D1], compacts [H1..H5, H6] -> D2!

        // Once D2..D4 grow comparable to D1, compaction merges D1+... while STILL keeping L0!
        let grown = vec![
            100_000_000,
            20_000_000,
            15_000_000,
            15_000_000,
            10_000_000,
            10_000_000,
        ];
        let kp2 = plan_suffix_compaction(&grown, 5_000_000, 6).unwrap();
        assert_eq!(kp2, 1); // keeps L0, merges all deltas into 1 W layer!
    }

    #[test]
    fn no_compaction_below_max_layers() {
        assert_eq!(plan_suffix_compaction(&[1000, 100], 100, 8), None);
    }
}
