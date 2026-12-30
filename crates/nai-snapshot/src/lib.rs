//! `nai-snapshot`: Mach VM COW memory stacking (`MAP_PRIVATE` + `mach_vm_remap`),
//! incremental `!EXTERNAL` dirty export (`VMACRNG1` + `ram.delta`), `vmstate.bin`,
//! `Sealed`/`Committed` dual publish, and kernel-enforced `flock` Lease & GC.

pub mod lease;
pub mod mach_mem;
pub mod ranges;
pub mod store;

pub use lease::{seal_inherited_fds_cloexec, GcExclusiveLock, SnapshotLeaseSet, LEASE_FILENAME};
pub use mach_mem::{
    CanonicalMemory, ComposeOptions, CowMappingStrategy, DiscardFastOutcome, GuestFreeBitmap,
    MemoryLayerSpec, COW_CHUNK_BYTES,
};
pub use ranges::{RamRange, RamRangeTable, PAGE_SIZE, RANGES_MAGIC};
pub use store::{SnapshotPublishState, SnapshotStore, VmStateBlob};

#[cfg(test)]
mod tests {
    use super::*;
    use nai_devices::GuestMemory;
    use nai_protocol::{
        DiskBackendKind, DiskSnapshotArtifact, SnapshotCommitMode, SnapshotManifest,
    };
    use std::collections::HashSet;

    #[test]
    fn vmacrng1_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ram.ranges");
        let tbl = RamRangeTable::new(
            4 * 1024 * 1024,
            vec![
                RamRange {
                    guest_offset: 0,
                    file_offset: 0,
                    len: 2 * PAGE_SIZE,
                },
                RamRange {
                    guest_offset: 1024 * 1024,
                    file_offset: 2 * PAGE_SIZE,
                    len: PAGE_SIZE,
                },
            ],
        )
        .unwrap();
        tbl.write_to_file(&p).unwrap();
        let back = RamRangeTable::read_from_file(&p).unwrap();
        assert_eq!(back, tbl);
        assert_eq!(back.total_delta_bytes(), 3 * PAGE_SIZE);
    }

    #[test]
    fn mach_vm_remap_cow_layer_stack_and_dirty_delta_export() {
        let dir = tempfile::tempdir().unwrap();
        let ram_size = 4 * 1024 * 1024; // 4 MiB = 256 x 16 KiB pages
        let guest_base = 0x1_0000_0000u64;

        // 1. Build base RAM image and write distinctive pattern into page 0 and page 10
        let base_mem = CanonicalMemory::allocate(guest_base, ram_size).unwrap();
        base_mem.write_bytes(guest_base, &[0x11; 16384]).unwrap();
        base_mem
            .write_bytes(guest_base + 10 * PAGE_SIZE, &[0x22; 16384])
            .unwrap();
        let base_path = dir.path().join("ram.base");
        let base_ranges_path = dir.path().join("ram.base.ranges");
        base_mem
            .export_sparse_base(&base_path, &base_ranges_path)
            .unwrap();

        // 2. Compose VM A from sparse base via MAP_PRIVATE + mach_vm_remap(copy=TRUE)
        let vm_a = CanonicalMemory::compose_from_layers(
            guest_base,
            ram_size,
            &[MemoryLayerSpec {
                data_path: base_path.clone(),
                ranges_path: base_ranges_path.clone(),
            }],
        )
        .unwrap();

        // Read unmodified page 0 (faulted clean EXTERNAL page)
        let mut p0 = [0u8; 16];
        vm_a.read_bytes(guest_base, &mut p0).unwrap();
        assert_eq!(p0, [0x11; 16]);

        // Modify ONLY page 10 in VM A (triggers COW break -> anonymous non-EXTERNAL page)
        vm_a.write_bytes(guest_base + 10 * PAGE_SIZE, &[0xaa; 16384])
            .unwrap();

        // 3. Export dirty delta from VM A via mach_vm_page_range_query(!EXTERNAL)
        let delta_path = dir.path().join("ram.delta");
        let ranges_path = dir.path().join("ram.ranges");
        let delta_tbl = vm_a.export_dirty_delta(&delta_path, &ranges_path).unwrap();
        assert!(
            delta_tbl.ranges.iter().any(
                |r| r.guest_offset <= 10 * PAGE_SIZE && r.guest_offset + r.len > 10 * PAGE_SIZE
            ),
            "page 10 must be captured in delta ranges: {:?}",
            delta_tbl.ranges
        );
        // Clean unmodified pages should NOT inflate delta to full 4 MiB
        assert!(
            delta_tbl.total_delta_bytes() < ram_size / 2,
            "expected compact delta, got {} bytes",
            delta_tbl.total_delta_bytes()
        );

        // 4. Compose VM B from [(base_path, base_ranges_path), (delta_path, ranges_path)]
        let vm_b = CanonicalMemory::compose_from_layers(
            guest_base,
            ram_size,
            &[
                MemoryLayerSpec {
                    data_path: base_path,
                    ranges_path: base_ranges_path,
                },
                MemoryLayerSpec {
                    data_path: delta_path,
                    ranges_path,
                },
            ],
        )
        .unwrap();

        // VM B sees page 0 from base (0x11) and page 10 from delta (0xaa)
        let mut b_p0 = [0u8; 16];
        let mut b_p10 = [0u8; 16];
        vm_b.read_bytes(guest_base, &mut b_p0).unwrap();
        vm_b.read_bytes(guest_base + 10 * PAGE_SIZE, &mut b_p10)
            .unwrap();
        assert_eq!(b_p0, [0x11; 16]);
        assert_eq!(b_p10, [0xaa; 16]);

        // Writing to VM B does not mutate VM A
        vm_b.write_bytes(guest_base + 10 * PAGE_SIZE, &[0xff; 16])
            .unwrap();
        let mut a_p10 = [0u8; 16];
        vm_a.read_bytes(guest_base + 10 * PAGE_SIZE, &mut a_p10)
            .unwrap();
        assert_eq!(a_p10, [0xaa; 16]);
    }

    #[test]
    fn flock_lease_protects_ancestors_from_gc() {
        let dir = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(dir.path()).unwrap();

        let mk = |id: &str, parent: Option<&str>| SnapshotManifest {
            image: None,
            balloon: true,
            machine: nai_protocol::MachineConfig::VmappleV1 {
                firmware_path: Default::default(),
                boot_args: None,
                ecid: None,
                assets: Default::default(),
            },
            warm_version: None,
            schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
            network_interfaces: nai_protocol::default_network_interfaces(),
            snapshot_id: id.to_string(),
            name: id.to_string(),
            parent_id: parent.map(str::to_string),
            layer_depth: if parent.is_some() { 1 } else { 0 },
            commit_state: SnapshotCommitMode::Committed,
            published: true,
            durable: true,
            boot_session_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            created_at_unix_ms: 1,
            devices: nai_protocol::Devices::default(),
            cpus: 4,
            memory_bytes: 4 * 1024 * 1024,
            page_size: PAGE_SIZE,
            ram_file: if parent.is_some() {
                "ram.delta"
            } else {
                "ram.base"
            }
            .to_string(),
            ranges_file: parent.map(|_| "ram.ranges".to_string()),
            aux_file: None,
            vmstate_file: "vmstate.bin".to_string(),
            disk_artifact: DiskSnapshotArtifact {
                backend: DiskBackendKind::OverlayBd,
                relative_path: "disk.obd".to_string(),
                virtual_size: 16 * 1024 * 1024,
                logical_block_size: 512,
                sha256: None,
                base_lower_layers: vec![],
            },
            sha256_digests: Default::default(),
            data_disks: Vec::new(),
            mount_slots: Vec::new(),
            host_abi: Some(nai_protocol::current_host_abi()),
            kernel_digest: None,
            tools_digest: None,
            dax: None,
            machine_type: Default::default(),
        };

        let base_dir = store.snapshot_dir("snap-base");
        std::fs::create_dir_all(&base_dir).unwrap();
        std::fs::write(base_dir.join("ram.base"), b"ram").unwrap();
        std::fs::write(base_dir.join("vmstate.bin"), b"vmstate").unwrap();
        std::fs::write(base_dir.join("disk.obd"), b"disk").unwrap();
        store
            .publish_snapshot(&mk("snap-base", None), SnapshotCommitMode::Committed)
            .unwrap();
        store
            .publish_snapshot(
                &mk("snap-child", Some("snap-base")),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();

        // Hold shared lease on entire chain
        let (_chain, leases) = store.acquire_chain_leases("snap-child").unwrap();
        assert_eq!(leases.len(), 2);

        // GC must skip locked snapshots even when pinned_ids is empty
        let rep1 = store.run_gc(&HashSet::new()).unwrap();
        assert!(rep1.reclaimed.is_empty());
        assert!(rep1.live_leased.contains(&"snap-child".to_string()));

        // Drop leases -> GC reclaims child first, then base on next sweep
        drop(leases);
        let rep2 = store.run_gc(&HashSet::new()).unwrap();
        assert!(rep2.reclaimed.contains(&"snap-child".to_string()));
        let rep3 = store.run_gc(&HashSet::new()).unwrap();
        assert!(rep3.reclaimed.contains(&"snap-base".to_string()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sparse_base_and_anon_overwrite_reclaim() {
        let dir = tempfile::tempdir().unwrap();
        let guest_base = 0x1_0000_0000u64;
        // APFS materializes sparse holes starting at 32 MiB logical length.
        let ram_size = 32 * 1024 * 1024u64;

        // 1. Allocate parent RAM, touch page 2 and page 5, then reclaim page 5 via MADV_FREE_REUSABLE.
        let parent = CanonicalMemory::allocate(guest_base, ram_size).unwrap();
        parent
            .write_bytes(guest_base + 2 * PAGE_SIZE, b"KEEP-ME-PAGE-2")
            .unwrap();
        parent
            .write_bytes(guest_base + 5 * PAGE_SIZE, b"DROP-ME-PAGE-5")
            .unwrap();
        assert_eq!(
            parent.discard_guest_range_fast(guest_base + 5 * PAGE_SIZE, PAGE_SIZE),
            DiscardFastOutcome::Reclaimed(PAGE_SIZE)
        );

        // 2. Export APFS native sparse base: logical length == ram_size with a single
        //    [0, ram_size) range (so restore uses ONE mmap(MAP_PRIVATE) = 1 VMA), while
        //    omitting unfaulted pages AND clean REUSABLE page 5 as zero-cost sparse holes.
        let base_path = dir.path().join("ram.base");
        let ranges_path = dir.path().join("ram.ranges");
        let tbl = parent.export_sparse_base(&base_path, &ranges_path).unwrap();
        assert_eq!(tbl.ranges.len(), 1);
        assert_eq!(tbl.ranges[0].guest_offset, 0);
        assert_eq!(tbl.ranges[0].file_offset, 0);
        assert_eq!(tbl.ranges[0].len, ram_size);
        let meta = std::fs::metadata(&base_path).unwrap();
        assert_eq!(meta.len(), ram_size);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // On APFS, only page 2 is physically allocated (far less than full ram_size).
            assert!(meta.blocks() * 512 < ram_size);
        }

        // 3. Compose forked RAM from APFS sparse base (single mmap fast path).
        let fork = CanonicalMemory::compose_from_layers(
            guest_base,
            ram_size,
            &[MemoryLayerSpec {
                data_path: base_path,
                ranges_path,
            }],
        )
        .unwrap();

        let mut buf = [0u8; 14];
        fork.read_bytes(guest_base + 2 * PAGE_SIZE, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"KEEP-ME-PAGE-2");
        fork.read_bytes(guest_base + 5 * PAGE_SIZE, &mut buf)
            .unwrap();
        assert_eq!(&buf, &[0u8; 14]);

        // 4. Touching an omitted sparse hole page (page 10) stays pure anonymous
        //    VM_MEMORY_MALLOC from t = 0 (cow_bitmap == 0), so freeing it IMMEDIATELY
        //    succeeds on the fast MADV_FREE_REUSABLE path without NeedsAnonOverwrite!
        fork.write_bytes(guest_base + 10 * PAGE_SIZE, b"ANON-GAP-PAGE!")
            .unwrap();
        assert_eq!(
            fork.discard_guest_range_fast(guest_base + 10 * PAGE_SIZE, PAGE_SIZE),
            DiscardFastOutcome::Reclaimed(PAGE_SIZE)
        );
        fork.write_bytes(guest_base + 10 * PAGE_SIZE, b"REUSED-ANON-10")
            .unwrap();
        assert_eq!(
            fork.discard_guest_range_fast(guest_base + 10 * PAGE_SIZE, PAGE_SIZE),
            DiscardFastOutcome::Reclaimed(PAGE_SIZE)
        );

        // 5. Touching a file-backed COW page (page 2) returns NeedsAnonOverwrite;
        //    after overwrite_guest_range_with_anon, it reads zero AND future frees take the fast path!
        fork.write_bytes(guest_base + 2 * PAGE_SIZE, b"DIRTY-COW-PG-2")
            .unwrap();
        assert!(matches!(
            fork.discard_guest_range_fast(guest_base + 2 * PAGE_SIZE, PAGE_SIZE),
            DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, .. }
                if gpa == guest_base + 2 * PAGE_SIZE && len == PAGE_SIZE
        ));
        fork.overwrite_guest_range_with_anon(guest_base + 2 * PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        fork.read_bytes(guest_base + 2 * PAGE_SIZE, &mut buf)
            .unwrap();
        assert_eq!(&buf, &[0u8; 14]);

        fork.write_bytes(guest_base + 2 * PAGE_SIZE, b"NOW-ANON-PG-2!")
            .unwrap();
        assert_eq!(
            fork.discard_guest_range_fast(guest_base + 2 * PAGE_SIZE, PAGE_SIZE),
            DiscardFastOutcome::Reclaimed(PAGE_SIZE)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn chunk_tail_completion_and_mixed_cow_segments() {
        let dir = tempfile::tempdir().unwrap();
        let guest_base = 0x1_0000_0000u64;
        // APFS enables interior/trailing sparse-file hole tracking once holes exceed ~16 MiB
        // (with 64 MiB logical length and writes at 0 and 24 MiB, both [64 KiB, 24 MiB) and
        // [24 MiB + 32 KiB, 64 MiB) stay true zero-block SEEK_HOLEs — only 96 KiB on disk).
        // Chunk 0 (pages 0..4): all 4 pages written in base (full 64 KiB SEEK_DATA chunk).
        // Pages 4..1536: interior sparse hole (pure anon from t = 0).
        // Chunk 384 (pages 1536..1540): pages 1536..1538 written (half-filled chunk), 1538..1540 hole.
        let ram_size = 64 * 1024 * 1024u64;
        let second_chunk_pg = 1536u64; // 24 MiB
        let parent = CanonicalMemory::allocate(guest_base, ram_size).unwrap();
        for p in 0..4u64 {
            parent
                .write_bytes(guest_base + p * PAGE_SIZE, b"CHUNK0-DATA-PG")
                .unwrap();
        }
        for p in second_chunk_pg..(second_chunk_pg + 2) {
            parent
                .write_bytes(guest_base + p * PAGE_SIZE, b"CHUNK384-DATA!")
                .unwrap();
        }
        let base_path = dir.path().join("ram.base");
        let ranges_path = dir.path().join("ram.ranges");
        parent.export_sparse_base(&base_path, &ranges_path).unwrap();

        let fork = CanonicalMemory::compose_from_layers(
            guest_base,
            ram_size,
            &[MemoryLayerSpec {
                data_path: base_path,
                ranges_path,
            }],
        )
        .unwrap();

        // 1. Verify next_cow_segment cleanly splits [0, 1540 pages) into:
        //    [0..4) COW, [4..1536) interior anon hole, [1536..1538) COW, [1538..1540) anon hole.
        let mut segs = Vec::new();
        let mut cur = guest_base;
        let end = guest_base + (second_chunk_pg + 4) * PAGE_SIZE;
        while let Some((seg_end, is_cow)) = fork.next_cow_segment(cur, end) {
            segs.push((
                (cur - guest_base) / PAGE_SIZE,
                (seg_end - guest_base) / PAGE_SIZE,
                is_cow,
            ));
            cur = seg_end;
        }
        assert_eq!(
            segs,
            vec![
                (0, 4, true),
                (4, second_chunk_pg, false),
                (second_chunk_pg, second_chunk_pg + 2, true),
                (second_chunk_pg + 2, second_chunk_pg + 4, false),
            ]
        );

        // 2. Clean chunk 0 is skipped (Ignored) when never dirtied and not partial.
        assert_eq!(
            fork.discard_guest_range_fast(guest_base, 2 * PAGE_SIZE),
            DiscardFastOutcome::Ignored
        );

        // 3. Dirty pages 0..3 of chunk 0 and overwrite pages 0..3 -> chunk 0 is now PARTIAL,
        //    with page 3 still CLEAN (EXTERNAL) pinning chunk 0's shadow vm_object!
        for p in 0..3u64 {
            fork.write_bytes(guest_base + p * PAGE_SIZE, b"DIRTY-IN-SHAD0")
                .unwrap();
        }
        assert!(matches!(
            fork.discard_guest_range_fast(guest_base, 3 * PAGE_SIZE),
            DiscardFastOutcome::NeedsAnonOverwrite { len, .. } if len == 3 * PAGE_SIZE
        ));
        fork.overwrite_guest_range_with_anon(guest_base, 3 * PAGE_SIZE)
            .unwrap();

        // 4. Now free CLEAN page 3 (16 KiB final tail of partial chunk 0):
        //    cow_segment_completes_chunk must report (true, true), AND discard_guest_range_fast
        //    MUST force NeedsAnonOverwrite even though page 3 was never written!
        assert_eq!(
            fork.cow_segment_completes_chunk(guest_base + 3 * PAGE_SIZE, PAGE_SIZE),
            (true, true)
        );
        assert!(matches!(
            fork.discard_guest_range_fast(guest_base + 3 * PAGE_SIZE, PAGE_SIZE),
            DiscardFastOutcome::NeedsAnonOverwrite { gpa, len, .. }
                if gpa == guest_base + 3 * PAGE_SIZE && len == PAGE_SIZE
        ));
        fork.overwrite_guest_range_with_anon(guest_base + 3 * PAGE_SIZE, PAGE_SIZE)
            .unwrap();

        // 5. After completing chunk 0, all 4 pages are pure anon and partial flag is cleared.
        assert_eq!(
            fork.next_cow_segment(guest_base, guest_base + 8 * PAGE_SIZE),
            Some((guest_base + 8 * PAGE_SIZE, false))
        );
        assert_eq!(
            fork.cow_segment_completes_chunk(guest_base, COW_CHUNK_BYTES),
            (false, false)
        );
    }

    #[test]
    fn vmacrng1_rejects_oversized_declared_count_without_oom() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bogus.ranges");
        let mut hdr = Vec::with_capacity(32);
        hdr.extend_from_slice(b"VMACRNG1");
        hdr.extend_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
        hdr.extend_from_slice(&u32::MAX.to_le_bytes());
        hdr.extend_from_slice(&(16 * PAGE_SIZE).to_le_bytes());
        hdr.extend_from_slice(&0u64.to_le_bytes());
        std::fs::write(&path, &hdr).unwrap();

        let err = RamRangeTable::read_from_file(&path).unwrap_err();
        assert!(
            err.to_string().contains("range table file size"),
            "unexpected error: {err:#}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn contiguous_and_chunked_strategies_match_validate_ancestors_and_reclaim_via_madvise() {
        let td = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(td.path()).unwrap();
        let page = PAGE_SIZE as usize;
        let ram_bytes = 32 * PAGE_SIZE; // 512 KiB (spans multiple 64 KiB chunks)

        let make_manifest =
            |id: &str, parent: Option<&str>, depth: u32, ram_file: &str| SnapshotManifest {
                image: None,
                balloon: true,
                machine: nai_protocol::MachineConfig::VmappleV1 {
                    firmware_path: Default::default(),
                    boot_args: None,
                    ecid: None,
                    assets: Default::default(),
                },
                warm_version: None,
                schema_version: nai_protocol::SNAPSHOT_SCHEMA_VERSION,
                network_interfaces: nai_protocol::default_network_interfaces(),
                snapshot_id: id.to_string(),
                name: id.to_string(),
                parent_id: parent.map(str::to_string),
                layer_depth: depth,
                commit_state: SnapshotCommitMode::Sealed,
                published: true,
                durable: false,
                boot_session_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
                created_at_unix_ms: 1,
                devices: nai_protocol::Devices::default(),
                cpus: 2,
                memory_bytes: ram_bytes,
                page_size: PAGE_SIZE,
                ram_file: ram_file.to_string(),
                ranges_file: Some("ram.ranges".to_string()),
                aux_file: None,
                vmstate_file: "vmstate.bin".to_string(),
                disk_artifact: DiskSnapshotArtifact {
                    backend: DiskBackendKind::OverlayBd,
                    relative_path: "root.img".to_string(),
                    virtual_size: 16 * 1024 * 1024,
                    logical_block_size: 512,
                    sha256: None,
                    base_lower_layers: Vec::new(),
                },
                sha256_digests: Default::default(),
                data_disks: Vec::new(),
                mount_slots: Vec::new(),
                host_abi: Some(nai_protocol::current_host_abi()),
                kernel_digest: None,
                tools_digest: None,
                dax: None,
                machine_type: Default::default(),
            };

        // Layer 0 (root): pages 0..8 = 0x11, page 20 = 0x22
        let root_dir = store.snapshot_dir("root");
        std::fs::create_dir_all(&root_dir).unwrap();
        let mut root_buf = vec![0u8; ram_bytes as usize];
        root_buf[..8 * page].fill(0x11);
        root_buf[20 * page..21 * page].fill(0x22);
        std::fs::write(root_dir.join("ram.base"), &root_buf).unwrap();
        std::fs::write(root_dir.join("vmstate.bin"), b"s").unwrap();
        std::fs::write(root_dir.join("root.img"), b"d").unwrap();
        RamRangeTable::new(
            ram_bytes,
            vec![
                RamRange {
                    guest_offset: 0,
                    file_offset: 0,
                    len: 8 * PAGE_SIZE,
                },
                RamRange {
                    guest_offset: 20 * PAGE_SIZE,
                    file_offset: 20 * PAGE_SIZE,
                    len: PAGE_SIZE,
                },
            ],
        )
        .unwrap()
        .write_to_file(&root_dir.join("ram.ranges"))
        .unwrap();
        store
            .publish_snapshot(
                &make_manifest("root", None, 0, "ram.base"),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();

        // Layer 1 (sparse delta): overwrite page 4..6 with 0x33
        let d1_dir = store.snapshot_dir("d1");
        std::fs::create_dir_all(&d1_dir).unwrap();
        std::fs::write(d1_dir.join("ram.delta"), vec![0x33u8; 2 * page]).unwrap();
        std::fs::write(d1_dir.join("vmstate.bin"), b"s").unwrap();
        std::fs::write(d1_dir.join("root.img"), b"d").unwrap();
        RamRangeTable::new(
            ram_bytes,
            vec![RamRange {
                guest_offset: 4 * PAGE_SIZE,
                file_offset: 0,
                len: 2 * PAGE_SIZE,
            }],
        )
        .unwrap()
        .write_to_file(&d1_dir.join("ram.ranges"))
        .unwrap();
        store
            .publish_snapshot(
                &make_manifest("d1", Some("root"), 1, "ram.delta"),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();

        // Layer 2 (full-coverage delta): replaces all 32 pages (including zeroing page 20)
        let d2_dir = store.snapshot_dir("d2");
        std::fs::create_dir_all(&d2_dir).unwrap();
        let mut d2_buf = vec![0u8; ram_bytes as usize];
        d2_buf[..2 * page].fill(0x44);
        d2_buf[31 * page..].fill(0x55);
        std::fs::write(d2_dir.join("ram.delta"), &d2_buf).unwrap();
        std::fs::write(d2_dir.join("vmstate.bin"), b"s").unwrap();
        std::fs::write(d2_dir.join("root.img"), b"d").unwrap();
        RamRangeTable::new(
            ram_bytes,
            vec![RamRange {
                guest_offset: 0,
                file_offset: 0,
                len: ram_bytes,
            }],
        )
        .unwrap()
        .write_to_file(&d2_dir.join("ram.ranges"))
        .unwrap();
        store
            .publish_snapshot(
                &make_manifest("d2", Some("d1"), 2, "ram.delta"),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();

        // Layer 3 (sparse leaf delta on top of full delta): page 5 = 0x66
        let d3_dir = store.snapshot_dir("d3");
        std::fs::create_dir_all(&d3_dir).unwrap();
        std::fs::write(d3_dir.join("ram.delta"), vec![0x66u8; page]).unwrap();
        std::fs::write(d3_dir.join("vmstate.bin"), b"s").unwrap();
        std::fs::write(d3_dir.join("root.img"), b"d").unwrap();
        RamRangeTable::new(
            ram_bytes,
            vec![RamRange {
                guest_offset: 5 * PAGE_SIZE,
                file_offset: 0,
                len: PAGE_SIZE,
            }],
        )
        .unwrap()
        .write_to_file(&d3_dir.join("ram.ranges"))
        .unwrap();
        store
            .publish_snapshot(
                &make_manifest("d3", Some("d2"), 3, "ram.delta"),
                SnapshotCommitMode::Sealed,
            )
            .unwrap();

        let mut expected = d2_buf.clone();
        expected[5 * page..6 * page].fill(0x66);

        let chain = store.resolve_ancestor_chain("d3").unwrap();
        assert_eq!(store.validate_memory_chain(&chain).unwrap(), ram_bytes);

        let chunked = store.compose_memory(0, &chain).unwrap();
        let contig_a = store
            .compose_memory_with_options(
                0,
                &chain,
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous,
                },
            )
            .unwrap();
        let contig_b = store
            .compose_memory_with_options(
                0,
                &chain,
                ComposeOptions {
                    cow_mapping: CowMappingStrategy::Contiguous,
                },
            )
            .unwrap();

        let s_chunked =
            unsafe { std::slice::from_raw_parts(chunked.hva_ptr(), ram_bytes as usize) };
        let s_contig_a =
            unsafe { std::slice::from_raw_parts(contig_a.hva_ptr(), ram_bytes as usize) };
        assert_eq!(s_chunked, expected.as_slice());
        assert_eq!(s_contig_a, expected.as_slice());

        // Private COW isolation across 64 KiB boundary and last byte, plus MADV_FREE_REUSABLE
        // balloon inflate/deflate compatibility on Contiguous COW arenas.
        for offset in [0usize, 65535, 65536, ram_bytes as usize - 1] {
            unsafe {
                contig_a.hva_ptr().add(offset).write(0x9a);
                assert_eq!(contig_b.hva_ptr().add(offset).read(), expected[offset]);
            }
        }
        unsafe {
            assert_eq!(
                libc::madvise(
                    contig_a.hva_ptr() as *mut libc::c_void,
                    4 * page,
                    libc::MADV_FREE_REUSABLE
                ),
                0
            );
            assert_eq!(
                libc::madvise(
                    contig_a.hva_ptr() as *mut libc::c_void,
                    4 * page,
                    libc::MADV_FREE_REUSE
                ),
                0
            );
            // Re-writing after balloon deflate remains private and never mutates sibling or file.
            std::ptr::write_bytes(contig_a.hva_ptr(), 0x7c, 4 * page);
            assert_eq!(contig_b.hva_ptr().read(), expected[0]);
        }
        drop((chunked, contig_a, contig_b));
        assert_eq!(std::fs::read(d2_dir.join("ram.delta")).unwrap(), d2_buf);

        // Masked ancestor (d1) must still pass range/file-offset validation (including u64 overflow)
        // in both validate_memory_chain and compose_memory_with_options.
        RamRangeTable::new(
            ram_bytes,
            vec![RamRange {
                guest_offset: 0,
                file_offset: u64::MAX - PAGE_SIZE + 1,
                len: PAGE_SIZE,
            }],
        )
        .unwrap()
        .write_to_file(&d1_dir.join("ram.ranges"))
        .unwrap();
        assert!(store.validate_memory_chain(&chain).is_err());
        for strategy in [CowMappingStrategy::Chunked, CowMappingStrategy::Contiguous] {
            assert!(store
                .compose_memory_with_options(
                    0,
                    &chain,
                    ComposeOptions {
                        cow_mapping: strategy,
                    },
                )
                .is_err());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn streaming_validation_and_compose_across_max_sparse_layers() {
        let dir = tempfile::tempdir().unwrap();
        let guest_base = 0x1_0000_0000u64;
        let num_layers = nai_protocol::MAX_SNAPSHOT_LAYERS;
        let ram_size = (num_layers as u64) * PAGE_SIZE;
        let mut specs = Vec::with_capacity(num_layers);

        for i in 0..num_layers {
            let data_path = dir.path().join(format!("layer-{i}.delta"));
            let ranges_path = dir.path().join(format!("layer-{i}.ranges"));
            std::fs::write(
                &data_path,
                vec![(i as u8).wrapping_add(1); PAGE_SIZE as usize],
            )
            .unwrap();
            let tbl = RamRangeTable::new(
                ram_size,
                vec![RamRange {
                    guest_offset: (i as u64) * PAGE_SIZE,
                    file_offset: 0,
                    len: PAGE_SIZE,
                }],
            )
            .unwrap();
            tbl.write_to_file(&ranges_path).unwrap();
            specs.push(MemoryLayerSpec {
                data_path,
                ranges_path,
            });
        }

        CanonicalMemory::validate_layers(ram_size, &specs).unwrap();
        for strategy in [CowMappingStrategy::Chunked, CowMappingStrategy::Contiguous] {
            let mem = CanonicalMemory::compose_from_layers_with_options(
                guest_base,
                ram_size,
                &specs,
                ComposeOptions {
                    cow_mapping: strategy,
                },
            )
            .unwrap();
            let mut b = [0u8; 1];
            for i in 0..num_layers {
                mem.read_bytes(guest_base + (i as u64) * PAGE_SIZE, &mut b)
                    .unwrap();
                assert_eq!(b[0], (i as u8).wrapping_add(1));
            }
        }
    }
}
