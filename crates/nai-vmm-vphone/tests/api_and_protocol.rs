//! Headless integration tests for `nai-vmm-vphone`:
//! - `--config <LaunchConfig.json>` CLI contract + `aux.img` firmware bundle resolution
//! - `control.sock` JSON-RPC (`status`, `display_info`, `display_subscribe`,
//!   `screenshot`, `input_*`, `balloon_set_target`) aligned with `nai-vmm`
//! - Global `kIOSurfaceIsGlobal` `IOSurface` export + PNG screenshot capture
//! - macOS 104-byte `SUN_LEN` long-path UDS fallback + symlink resolution

use clap::Parser;
use nai_net::VmUserspaceNat;
use nai_protocol::{
    DiskBackendKind, MachineConfig, MachineType, RpcRequest, RpcResponse, VmConfig,
};
use nai_vmm_vphone::config::{bind_unix_listener_safe, CliArgs, ResolvedRuntimeConfig};
use nai_vmm_vphone::control_sock::serve_nai_control_sock;
use nai_vmm_vphone::ffi::RetainedIoSurface;
use nai_vmm_vphone::input::{macos_vk_to_key_name, normalize_coord};
use nai_vmm_vphone::state::RuntimeState;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[test]
fn coords_and_macos_vk_mapping() {
    let (nx, ny) = normalize_coord(233.0, 339.0, Some("points"), 1398, 2034, 3);
    assert!((nx - 0.5).abs() < 0.01);
    assert!((ny - 0.5).abs() < 0.01);
    assert_eq!(macos_vk_to_key_name(0x24), Some("return"));
    assert_eq!(macos_vk_to_key_name(0x31), Some("space"));
}

fn launch_fixture(tmp: &tempfile::TempDir) -> nai_protocol::LaunchConfig {
    let stage = tmp.path().join("aux-src");
    std::fs::create_dir_all(stage.join("hv-fw")).unwrap();
    std::fs::write(stage.join("OpenSEP.bin"), b"sep").unwrap();
    let mut mid_dict = plist::Dictionary::new();
    mid_dict.insert(
        "ECID".into(),
        plist::Value::Integer(0x1122334455667788u64.into()),
    );
    let mut mid_bytes = Vec::new();
    plist::Value::Dictionary(mid_dict)
        .to_writer_binary(&mut mid_bytes)
        .unwrap();

    let mut screen_dict = plist::Dictionary::new();
    screen_dict.insert("width".into(), plist::Value::Integer(1398u64.into()));
    screen_dict.insert("height".into(), plist::Value::Integer(2034u64.into()));
    screen_dict.insert("pixelsPerInch".into(), plist::Value::Integer(460u64.into()));
    screen_dict.insert("scale".into(), plist::Value::Integer(3u64.into()));

    let mut cfg_plist = plist::Dictionary::new();
    cfg_plist.insert("schemaVersion".into(), plist::Value::Integer(2u64.into()));
    cfg_plist.insert("cpuCount".into(), plist::Value::Integer(2u64.into()));
    cfg_plist.insert(
        "memorySize".into(),
        plist::Value::Integer((6144u64 * 1024 * 1024).into()),
    );
    cfg_plist.insert("machineIdentifier".into(), plist::Value::Data(mid_bytes));
    cfg_plist.insert("screenConfig".into(), plist::Value::Dictionary(screen_dict));
    plist::Value::Dictionary(cfg_plist)
        .to_file_xml(stage.join("config.plist"))
        .unwrap();

    let aux_tar = tmp.path().join("aux.img");
    {
        let out = std::fs::File::create(&aux_tar).unwrap();
        let enc = zstd::stream::write::Encoder::new(out, 1)
            .unwrap()
            .auto_finish();
        let mut tar = tar::Builder::new(enc);
        tar.append_dir_all(".", &stage).unwrap();
        tar.finish().unwrap();
    }

    let run_dir = tmp.path().join("run-vm1");
    let mut vm_cfg = nai_protocol::LaunchConfig {
        image: None,
        disk_parent: None,
        restore: false,
        vm_id: "vm-from-mgr".to_string(),
        name: "vm-from-mgr".to_string(),
        vm: VmConfig {
            devices: nai_protocol::Devices::vphone(),
            network_interfaces: nai_protocol::default_network_interfaces(),
            machine: MachineConfig::Vphone600apV1 {
                aux_disk: Some(aux_tar),
                template_dir: None,
                ecid: None,
                boot_args: Some("serial=3".to_string()),
                screen_ppi: None,
                screen_scale: None,
            },
            cpus: 2,
            memory_mib: 6144,
            storage: nai_protocol::Storage::new(
                nai_protocol::RootDrive {
                    disk_backend: DiskBackendKind::OverlayBd,
                    root_disk: PathBuf::from("oci://registry.example.com/nai/ios:latest"),

                    overlaybd_lower_layers: vec![PathBuf::from(
                        "oci://registry.example.com/nai/ios:latest",
                    )],
                    overlaybd_upper_dir: Some(run_dir.join("upper")),
                },
                vec![],
            ),
            reserved_fs_slots: 0,
            kernel_digest: None,
        },
        image_id: Some("ios:latest".to_string()),
        labels: Default::default(),
        runtime: nai_protocol::RuntimeConfig {
            control_sock: run_dir.join("control.sock"),
            dial_sock: run_dir.join("dial.sock"),
            vsock_sock: Some(run_dir.join("vsock.sock")),
            ..Default::default()
        },
    };
    vm_cfg.runtime.network_airgapped = true;
    vm_cfg.runtime.network_policy.allow_internet_access = false;
    vm_cfg.runtime.always_denied_cidrs = vec!["192.0.2.0/24".into()];
    vm_cfg
}

#[test]
fn vm_config_and_aux_bundle_resolution() {
    let tmp = tempfile::tempdir().unwrap();
    let vm_cfg = launch_fixture(&tmp);
    let cfg_json = tmp.path().join("vm1.json");
    let run_dir = tmp.path().join("run-vm1");
    std::fs::write(&cfg_json, serde_json::to_vec(&vm_cfg).unwrap()).unwrap();

    let cli = CliArgs::parse_from([
        "nai-vmm-vphone",
        "--config",
        cfg_json.to_str().unwrap(),
        "--run-dir",
        run_dir.to_str().unwrap(),
    ]);
    let resolved = ResolvedRuntimeConfig::from_cli(cli).unwrap();
    assert_eq!(resolved.vm_id, "vm-from-mgr");
    assert_eq!(resolved.machine_type, MachineType::Vphone600apV1);
    assert_eq!(resolved.ecid, 0x1122334455667788);
    assert_eq!(resolved.width, 1398);
    assert_eq!(resolved.height, 2034);
    assert_eq!(resolved.ppi, 460);
    assert_eq!(resolved.scale, 3);
    assert!(resolved.template_dir.join("hv-fw").is_dir());
    assert_eq!((resolved.cpus, resolved.memory_mb), (2, 6144));
    assert!(resolved.network.airgapped);
    assert!(!resolved.network.policy.allow_internet_access);
    assert_eq!(resolved.network.always_denied_cidrs, ["192.0.2.0/24"]);
    assert_eq!(resolved.storage_block_size, None);

    let invalid: [fn(&mut nai_protocol::LaunchConfig); 7] = [
        |cfg| cfg.vm.cpus = 9,
        |cfg| cfg.vm.memory_mib = 511,
        |cfg| cfg.vm.network_interfaces.clear(),
        |cfg| cfg.vm.kernel_digest = Some("detached".into()),
        |cfg| cfg.vm.reserved_fs_slots = 1,
        |cfg| cfg.runtime.memory_reclaim.mode = nai_protocol::MemoryReclaimMode::Hvc,
        |cfg| cfg.restore = true,
    ];
    for change in invalid {
        let mut bad = vm_cfg.clone();
        change(&mut bad);
        assert!(bad.validate_bindings().is_err());
    }
}

#[test]
fn ready_exposes_nbd_but_does_not_enter_the_hypervisor_before_go() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = launch_fixture(&tmp);
    let run_dir = tmp.path().join("run-vm1");
    let disk = tmp.path().join("root.obd");
    nai_storage::create_empty_obd_disk(&disk, 8 << 20).unwrap();
    cfg.vm.storage.root.overlaybd_lower_layers = vec![disk];
    let config = tmp.path().join("vm.json");
    std::fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let (mut manager, child) = UnixStream::pair().unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let proc = Command::new(env!("CARGO_BIN_EXE_nai-vmm-vphone"))
        .arg("--config")
        .arg(config)
        .arg("--run-dir")
        .arg(&run_dir)
        .args(["--storage-block-size", "262144"])
        .env("NAI_STARTUP_HANDSHAKE", "1")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(child)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut msg = [0; 5];
    manager.read_exact(&mut msg).unwrap();
    assert_eq!(&msg, b"READY");
    let nbd_link = run_dir.join("nbd.sock");
    let nbd = std::fs::read_link(&nbd_link).unwrap();
    let mut client = UnixStream::connect(&nbd).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut magic = [0; 8];
    client.read_exact(&mut magic).unwrap();
    assert_eq!(&magic, b"NBDMAGIC");
    drop(client);
    assert!(cfg.runtime.dial_sock.exists() && cfg.runtime.control_sock.exists());
    drop(manager);
    let output = proc.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("nai_vphone_hv_create"));
    for socket in [
        cfg.runtime.control_sock,
        cfg.runtime.dial_sock,
        nbd_link,
        nbd,
    ] {
        assert!(std::fs::symlink_metadata(socket).is_err());
    }
}

#[test]
fn writable_firmware_is_private_and_survives_restart() {
    use nai_vmm_vphone::config::initialize_private_state;
    let template = tempfile::tempdir().unwrap();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let files = ["nvram.bin", "SEPStorage"];
    for name in files {
        let path = template.path().join(name);
        std::fs::write(&path, b"clean").unwrap();
        let mut permissions = path.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
    }
    initialize_private_state(template.path(), first.path()).unwrap();
    for name in files {
        std::fs::write(first.path().join(name), b"dirty").unwrap();
    }
    initialize_private_state(template.path(), first.path()).unwrap();
    initialize_private_state(template.path(), second.path()).unwrap();
    for name in files {
        assert_eq!(std::fs::read(first.path().join(name)).unwrap(), b"dirty");
        assert_eq!(std::fs::read(second.path().join(name)).unwrap(), b"clean");
        assert_eq!(std::fs::read(template.path().join(name)).unwrap(), b"clean");
    }
}

#[tokio::test]
async fn aligned_control_sock_status_screenshot_display_and_input() {
    let tmp = tempfile::tempdir().unwrap();
    let deep_run_dir = tmp
        .path()
        .join("very-deep-instance-directory-exceeding-macos-104-byte-sockaddr-un-sun-path-limit-0123456789abcdef")
        .join("vm-test-uds");
    std::fs::create_dir_all(&deep_run_dir).unwrap();
    assert!(deep_run_dir.join("control.sock").as_os_str().len() > 104);

    let short_dir = PathBuf::from(format!("/tmp/nai-vp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&short_dir);
    std::fs::create_dir_all(&short_dir).unwrap();

    let (_retained_sfc, global_sid) =
        RetainedIoSurface::create_test_global_bgra(360, 640, 0x5A).unwrap();

    let (vsock_listener, vsock_path) = bind_unix_listener_safe(
        &deep_run_dir.join("vsock.sock"),
        &short_dir,
        "vsock.sock",
        0o600,
    )
    .unwrap();
    let guest_online = Arc::new(AtomicBool::new(false));
    let guest_inputs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let go_c = Arc::clone(&guest_online);
    let in_c = Arc::clone(&guest_inputs);

    tokio::spawn(async move {
        while let Ok((mut s, _)) = vsock_listener.accept().await {
            let go = Arc::clone(&go_c);
            let gin = Arc::clone(&in_c);
            tokio::spawn(async move {
                let mut hdr = Vec::new();
                let mut b = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = s.read(&mut b).await else { return };
                    if n == 0 {
                        return;
                    }
                    hdr.extend_from_slice(&b[..n]);
                    if let Some(p) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head_str = String::from_utf8_lossy(&hdr[..head_end]).to_string();
                let target = head_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                if target == "/v1/health" {
                    if !go.load(Ordering::SeqCst) {
                        return;
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}",
                        )
                        .await;
                    return;
                }

                let cl: usize = head_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = hdr[head_end..].to_vec();
                while body.len() < cl {
                    let n = s.read(&mut b).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&b[..n]);
                }
                body.truncate(cl);
                let req_v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                if req_v
                    .get("method")
                    .and_then(|v| v.as_str())
                    .is_some_and(|m| m.starts_with("input."))
                {
                    gin.lock().push(req_v.clone());
                }
                let rep = br#"{"id":"host-in","result":{"ok":true}}"#;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            rep.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = s.write_all(rep).await;
            });
        }
    });

    let (ctrl_uds, actual_ctrl_sock) = bind_unix_listener_safe(
        &deep_run_dir.join("control.sock"),
        &short_dir,
        "control.sock",
        0o600,
    )
    .unwrap();

    let nat = VmUserspaceNat::new(short_dir.join("dial.sock"));
    let state = Arc::new(RuntimeState {
        vm_id: "test-vm-42".to_string(),
        machine_type: MachineType::Vphone600apV1,
        session: Mutex::new(None),
        nbd_disk: Mutex::new(None),
        memory_mib: 6144,
        storaged_sock: None,
        run_dir: deep_run_dir.clone(),
        vsock_sock: vsock_path.clone(),
        control_sock: actual_ctrl_sock.clone(),
        disk_path: short_dir.join("Disk.obd"),
        cpus: 2,
        screen_width: 360,
        screen_height: 640,
        screen_scale: 2,
        screen_ppi: 326,
        vmm_init_ms: 3.4,
        started_at: Instant::now(),
        mouse_dragging: AtomicBool::new(false),
        mock_surface_id: AtomicU32::new(global_sid),
        mock_frame_seq: AtomicU64::new(7),
        nat,
    });

    tokio::spawn(serve_nai_control_sock(ctrl_uds, Arc::clone(&state)));

    assert_eq!(
        std::fs::canonicalize(deep_run_dir.join("control.sock")).unwrap(),
        std::fs::canonicalize(&actual_ctrl_sock).unwrap()
    );

    let png_path = short_dir.join("captured.png");
    {
        let c = UnixStream::connect(&actual_ctrl_sock).await.unwrap();
        let (rd, mut wr) = c.into_split();
        let mut lines = BufReader::new(rd).lines();

        guest_online.store(true, Ordering::SeqCst);
        for (id, method, params) in [
            (2u64, "status", json!({})),
            (
                3u64,
                "screenshot",
                json!({ "path": png_path.display().to_string() }),
            ),
            (
                4u64,
                "input_mouse_move",
                json!({ "x_norm": 16384, "y_norm": 16384 }),
            ),
            (
                5u64,
                "input_mouse_button",
                json!({ "button": 0, "pressed": true, "x_norm": 16384, "y_norm": 16384 }),
            ),
            (
                6u64,
                "input_mouse_move",
                json!({ "x_norm": 20000, "y_norm": 10000 }),
            ),
            (
                7u64,
                "input_mouse_button",
                json!({ "button": 0, "pressed": false, "x_norm": 20000, "y_norm": 10000 }),
            ),
            (
                8u64,
                "input_button",
                json!({ "name": "home", "down": true }),
            ),
            (
                9u64,
                "input_button",
                json!({ "name": "home", "down": false }),
            ),
            (
                10,
                "network_update_policy",
                json!({"airgapped": true, "policy":{"allow_internet_access":false}}),
            ),
            (11, "network_stats", json!({})),
        ] {
            let req = RpcRequest {
                id,
                method: method.to_string(),
                params,
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&req).unwrap()).as_bytes())
                .await
                .unwrap();
            let resp: RpcResponse =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(
                resp.error.is_none(),
                "RPC {method} failed: {:?}",
                resp.error
            );
            if id == 2 {
                let res = resp.result.unwrap();
                assert_eq!(res["engine"], "nai-vmm-vphone");
                assert_eq!(res["running"], true);
                assert_eq!(res["iosurface_id"], global_sid);
            } else if id == 4 {
                assert_eq!(resp.result.unwrap()["ignored"], true);
            }
        }
    }
    assert!(state.nat.current_policy().airgapped);
    assert!(!state.nat.current_policy().raw_policy.allow_internet_access);
    let png_bytes = std::fs::read(&png_path).unwrap();
    assert_eq!(
        &png_bytes[0..8],
        &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
    );
    let recorded = guest_inputs.lock().clone();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0]["method"], "input.touch");
    assert_eq!(recorded[0]["params"]["phase"], "down");
    assert_eq!(recorded[1]["params"]["phase"], "move");
    assert_eq!(recorded[2]["params"]["phase"], "up");
    assert_eq!(recorded[3]["method"], "input.button");
    assert_eq!(recorded[3]["params"]["name"], "home");

    {
        let mut c = UnixStream::connect(&actual_ctrl_sock).await.unwrap();
        let req = RpcRequest {
            id: 10,
            method: "display_subscribe".to_string(),
            params: json!({ "max_fps": 60 }),
        };
        c.write_all(format!("{}\n", serde_json::to_string(&req).unwrap()).as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(c).lines();
        let ack: RpcResponse =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ack.result.unwrap()["frame_seq"], 7);
        let ev: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ev["event"], "frame");
        assert_eq!(ev["frame"]["surface_ids"][0], global_sid);
        assert_eq!(ev["frame"]["surface_ids"][2], global_sid);
    }

    let _ = std::fs::remove_dir_all(&short_dir);
}

#[test]
fn cli_args_accept_storage_block_size() {
    for bs in [512u32, 4096, 65536] {
        let args = CliArgs::try_parse_from([
            "nai-vmm-vphone",
            "--config",
            "/tmp/vm.json",
            "--run-dir",
            "/tmp/run",
            "--storage-block-size",
            &bs.to_string(),
        ])
        .unwrap_or_else(|e| panic!("failed to parse --storage-block-size {bs}: {e}"));
        assert_eq!(args.storage_block_size, Some(bs));
    }

    let default_args = CliArgs::try_parse_from([
        "nai-vmm-vphone",
        "--config",
        "/tmp/vm.json",
        "--run-dir",
        "/tmp/run",
    ])
    .expect("default args should parse");
    assert_eq!(default_args.storage_block_size, None);
}
