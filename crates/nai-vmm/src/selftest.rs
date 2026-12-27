use anyhow::{bail, Result};
use nai_devices::GuestMemory;
use nai_machine::{Machine, MachineAttachments, VmMachine, Vmapple};
use nai_net::VmUserspaceNat;
use nai_protocol::{DiskBackendKind, LaunchConfig, MachineConfig, NetworkMode, SnapshotCommitMode};
use nai_snapshot::{CanonicalMemory, SnapshotStore, PAGE_SIZE};
use nai_storage::{BlockBackend, OverlayBdBackend};
use std::sync::Arc;

/// Real Apple Silicon Hypervisor.framework + Mach VM COW + OverlayBD COW end-to-end self-test!
pub(crate) async fn run_real_hvf_cow_fork_selftest() -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("nai-hvf-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let store = SnapshotStore::new(tmp.join("snapshots"))?;
    let ram_size: u64 = 4 * 1024 * 1024;
    let disk_cap: u64 = 4 * 1024 * 1024;

    let mut code: Vec<u32> = Vec::new();
    // MOVZ/MOVK load the board UART and the DRAM marker address into x10/x11.
    for (reg, addr) in [
        (10, Vmapple::LAYOUT.uart),
        (11, Vmapple::LAYOUT.ram_base + 0x10000),
    ] {
        code.push(0xd2a0_0000 | (((addr >> 16) as u32 & 0xffff) << 5) | reg);
        code.push(0xf2c0_0000 | (((addr >> 32) as u32 & 0xffff) << 5) | reg);
    }
    for &ch in b"BOOT:" {
        code.push(0x5280_0009 | ((ch as u32) << 5));
        code.push(0xb900_0149);
    }
    code.push(0x5286_6889);
    code.push(0x72a2_2449);
    code.push(0xb900_0169);
    code.push(0xd400_0002 | (0x4e41u32 << 5));
    code.push(0xb900_0141);
    code.push(0xf900_0162);
    code.push(0xd280_0100);
    code.push(0xf2b0_8000);
    code.push(0xd400_0002);

    let code_bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    let kernel_path = tmp.join("test-kernel.bin");
    std::fs::write(&kernel_path, &code_bytes)?;

    let make_cfg = |id: &str, parent: Option<String>| LaunchConfig {
        restore: parent.is_some(),
        disk_parent: parent,
        image: None,
        vm_id: id.to_string(),
        name: id.to_string(),
        image_id: Some("selftest".to_string()),

        labels: std::collections::BTreeMap::new(),
        vm: nai_protocol::VmConfig {
            devices: nai_protocol::Devices::default(),
            machine: MachineConfig::VmappleV1 {
                firmware_path: kernel_path.clone(),
                assets: Default::default(),
                boot_args: None,
                ecid: None,
            },
            cpus: 1,
            memory_mib: ram_size / (1024 * 1024),
            network_interfaces: vec![],
            storage: nai_protocol::Storage::new(
                nai_protocol::RootDrive {
                    disk_backend: DiskBackendKind::OverlayBd,
                    root_disk: tmp.join("root.raw"),
                    overlaybd_lower_layers: vec![],
                    overlaybd_upper_dir: None,
                },
                vec![],
            ),
            reserved_fs_slots: 0,
            kernel_digest: None,
        },
        runtime: nai_protocol::RuntimeConfig {
            networks: vec![],
            network_mode: NetworkMode::DynamicProxy,
            network_policy: Default::default(),
            network_airgapped: false,
            always_denied_cidrs: vec![],
            serial_log: None,
            control_sock: tmp.join(format!("{id}.ctrl.sock")),
            dial_sock: tmp.join(format!("{id}.dial.sock")),
            vsock_sock: None,
            inherited_lease_fds: vec![],
            ports: vec![],
            camera: None,
            camera_label: None,
            vcpu_scheduling: Default::default(),
            memory_reclaim: nai_protocol::MemoryReclaimConfig {
                mode: nai_protocol::MemoryReclaimMode::None,
                ..Default::default()
            },
            tools_dir: None,
            tools_digest: None,
            dax_mode: nai_protocol::DaxMode::Auto,
            dax_file: None,
        },
    };

    let t0 = std::time::Instant::now();
    {
        let base_ram = CanonicalMemory::allocate(Vmapple::LAYOUT.ram_base, ram_size)?;
        let base_disk: Arc<dyn BlockBackend> = Arc::new(OverlayBdBackend::create_and_open(
            &tmp.join("base-upper"),
            &[],
            disk_cap,
            512,
            "none",
            None,
        )?);
        base_disk.write_at(0, b"BASE_DISK_MARKER")?;
        base_disk.flush()?;

        let nat = VmUserspaceNat::new(tmp.join("base.dial.sock"));
        let vm = VmMachine::<Vmapple>::build(
            make_cfg("vm-base", None),
            base_ram,
            base_disk,
            None,
            nat,
            None,
            None,
            MachineAttachments::default(),
        )?;
        anyhow::ensure!(vm.net_backend.is_none(), "unexpected NIC on bare machine");
        vm.memory
            .ram
            .write_bytes(Vmapple::LAYOUT.ram_base, &code_bytes)?;
        let _state = vm.run_vcpu0_until_stop(Vmapple::LAYOUT.ram_base, None, 1000)?;
        let out = String::from_utf8_lossy(&vm.uart.captured_output()).to_string();
        if out != "BOOT:" {
            bail!("unexpected base UART output: {out:?}");
        }
        let mut marker = [0u8; 4];
        vm.memory
            .ram
            .read_bytes(Vmapple::LAYOUT.ram_base + 0x10000, &mut marker)?;
        if u32::from_le_bytes(marker) != 0x1122_3344 {
            bail!("unexpected base RAM marker: {marker:x?}");
        }
        vm.memory
            .write_bytes(Vmapple::REGIONS[1].0 + 16, b"REGION")?;
        vm.save_snapshot(&store, "snap-base", None, SnapshotCommitMode::Committed)?;
    }
    let boot_snap_ms = t0.elapsed().as_millis();

    let t_fork_a = std::time::Instant::now();
    let delta_bytes_a;
    {
        let (chain, _leases) = store.acquire_chain_leases("snap-base")?;
        let ram = store.compose_memory(Vmapple::LAYOUT.ram_base, &chain)?;
        let base_obd = store.snapshot_dir("snap-base").join("disk.obd");
        let disk: Arc<dyn BlockBackend> = Arc::new(OverlayBdBackend::create_and_open(
            &tmp.join("fork-a-upper"),
            std::slice::from_ref(&base_obd),
            disk_cap,
            512,
            "none",
            None,
        )?);
        let nat = VmUserspaceNat::new(tmp.join("fork-a.dial.sock"));
        let blob = nai_snapshot::VmStateBlob::read_from_file(
            &store.snapshot_dir("snap-base").join("vmstate.bin"),
        )?;
        let vm = VmMachine::<Vmapple>::build(
            make_cfg("fork-a", Some("snap-base".into())),
            ram,
            disk.clone(),
            None,
            nat,
            None,
            Some(&blob.devices),
            MachineAttachments::default(),
        )?;
        let truncated = tmp.join("truncated");
        std::fs::create_dir_all(&truncated)?;
        std::fs::write(truncated.join("regions.bin"), [0; 8])?;
        anyhow::ensure!(
            vm.restore_regions(&truncated).is_err(),
            "accepted truncated regions"
        );
        let mut mismatched = blob.clone();
        mismatched.devices.pci_slots[0].id = "different-root".into();
        if vm.restore_devices_from_blob(&mismatched).is_ok() {
            bail!("restore accepted a different device in the same PCI slot");
        }
        vm.restore_regions(&store.snapshot_dir("snap-base"))?;
        let mut region = [0; 6];
        vm.memory
            .read_bytes(Vmapple::REGIONS[1].0 + 16, &mut region)?;
        anyhow::ensure!(&region == b"REGION", "lost config block marker");
        vm.restore_devices_from_blob(&blob)?;
        let mut vcpu0 = blob.vcpus[0].clone();
        vcpu0.gprs[1] = b'A' as u64;
        vcpu0.gprs[2] = 0xaaaa_aaaa_aaaa_aaaa;
        vm.run_vcpu0_until_stop(0, Some(&vcpu0), 1000)?;

        let out = String::from_utf8_lossy(&vm.uart.captured_output()).to_string();
        if out != "A" {
            bail!("fork-a expected UART 'A', got {out:?}");
        }
        let mut m = [0u8; 8];
        vm.memory
            .ram
            .read_bytes(Vmapple::LAYOUT.ram_base + 0x10000, &mut m)?;
        if u64::from_le_bytes(m) != 0xaaaa_aaaa_aaaa_aaaa {
            bail!("fork-a RAM write mismatch");
        }
        disk.write_at(4096, b"FORK_A_ONLY")?;
        disk.flush()?;

        vm.save_snapshot(
            &store,
            "snap-fork-a",
            Some("snap-base".into()),
            SnapshotCommitMode::Sealed,
        )?;
        let ranges = nai_snapshot::RamRangeTable::read_from_file(
            &store.snapshot_dir("snap-fork-a").join("ram.ranges"),
        )?;
        delta_bytes_a = ranges.total_delta_bytes();
        if delta_bytes_a == 0 || delta_bytes_a >= ram_size / 2 {
            bail!("expected compact !EXTERNAL delta, got {delta_bytes_a} / {ram_size}");
        }
    }
    let fork_a_ms = t_fork_a.elapsed().as_millis();

    let t_fork_b = std::time::Instant::now();
    {
        let (chain, _leases) = store.acquire_chain_leases("snap-base")?;
        let ram = store.compose_memory(Vmapple::LAYOUT.ram_base, &chain)?;
        let base_obd = store.snapshot_dir("snap-base").join("disk.obd");
        let disk: Arc<dyn BlockBackend> = Arc::new(OverlayBdBackend::create_and_open(
            &tmp.join("fork-b-upper"),
            std::slice::from_ref(&base_obd),
            disk_cap,
            512,
            "none",
            None,
        )?);

        let mut orig_ram = [0u8; 4];
        ram.read_bytes(Vmapple::LAYOUT.ram_base + 0x10000, &mut orig_ram)?;
        if u32::from_le_bytes(orig_ram) != 0x1122_3344 {
            bail!("COW RAM isolation broken: fork-b saw {orig_ram:x?}");
        }
        let mut orig_disk = [0u8; 16];
        disk.read_at(0, &mut orig_disk)?;
        if &orig_disk != b"BASE_DISK_MARKER" {
            bail!("base disk marker missing in fork-b");
        }
        let mut fork_a_sector = [0u8; 11];
        disk.read_at(4096, &mut fork_a_sector)?;
        if fork_a_sector != [0u8; 11] {
            bail!("COW disk isolation broken: fork-b saw fork-a data!");
        }

        let nat = VmUserspaceNat::new(tmp.join("fork-b.dial.sock"));
        let blob = nai_snapshot::VmStateBlob::read_from_file(
            &store.snapshot_dir("snap-base").join("vmstate.bin"),
        )?;
        let vm = VmMachine::<Vmapple>::build(
            make_cfg("fork-b", Some("snap-base".into())),
            ram,
            disk,
            None,
            nat,
            None,
            Some(&blob.devices),
            MachineAttachments::default(),
        )?;
        vm.restore_regions(&store.snapshot_dir("snap-base"))?;
        let mut region = [0; 6];
        vm.memory
            .read_bytes(Vmapple::REGIONS[1].0 + 16, &mut region)?;
        anyhow::ensure!(&region == b"REGION", "lost config block marker");
        vm.restore_devices_from_blob(&blob)?;
        let mut vcpu0 = blob.vcpus[0].clone();
        vcpu0.gprs[1] = b'B' as u64;
        vcpu0.gprs[2] = 0xbbbb_bbbb_bbbb_bbbb;
        vm.run_vcpu0_until_stop(0, Some(&vcpu0), 1000)?;
        let out = String::from_utf8_lossy(&vm.uart.captured_output()).to_string();
        if out != "B" {
            bail!("fork-b expected UART 'B', got {out:?}");
        }
    }
    let fork_b_ms = t_fork_b.elapsed().as_millis();

    {
        let region = std::fs::read(store.snapshot_dir("snap-fork-a").join("regions.bin"))?;
        let offset = Vmapple::REGIONS[0].1 as usize + 16;
        anyhow::ensure!(
            &region[offset..offset + 6] == b"REGION",
            "lost inherited config block marker"
        );
        let chain = store.resolve_ancestor_chain("snap-fork-a")?;
        let ram2 = store.compose_memory(Vmapple::LAYOUT.ram_base, &chain)?;
        let mut val = [0u8; 8];
        ram2.read_bytes(Vmapple::LAYOUT.ram_base + 0x10000, &mut val)?;
        if u64::from_le_bytes(val) != 0xaaaa_aaaa_aaaa_aaaa {
            bail!("2-level COW memory chain did not preserve fork-a delta!");
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
    println!(
        "NAI_HVF_SELFTEST_OK: base_boot_snap={}ms fork_a={}ms fork_b={}ms delta_pages={} ({} KiB / {} KiB)",
        boot_snap_ms,
        fork_a_ms,
        fork_b_ms,
        delta_bytes_a / PAGE_SIZE,
        delta_bytes_a / 1024,
        ram_size / 1024,
    );

    Ok(())
}
