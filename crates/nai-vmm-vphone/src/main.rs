//! `nai-vmm-vphone` binary entrypoint.

use anyhow::{ensure, Context, Result};
use clap::Parser;
use nai_nbd::NbdServer;
use nai_net::VmUserspaceNat;
use nai_protocol::APPLE_SILICON_PAGE_SIZE;
use nai_storage::{is_remote_layer_uri, OverlayBdBackend};
use nai_vmm_vphone::config::{
    bind_unix_listener_safe, prepare_sun_safe_path, CliArgs, ResolvedRuntimeConfig,
};
use nai_vmm_vphone::control_sock::serve_nai_control_sock;
use nai_vmm_vphone::ffi::{
    nai_vphone_sep_worker_entry, run_main_runloop, stop_main_runloop, HvSession, NaiVphoneHvParams,
};
use nai_vmm_vphone::net_bridge::{create_dgram_socketpair_4mb, spawn_dgram_nat_bridge};
use nai_vmm_vphone::state::RuntimeState;
use parking_lot::Mutex;
use std::ffi::{c_void, CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static EXIT_CODE: AtomicI32 = AtomicI32::new(0);

unsafe extern "C" fn on_vmm_exit(code: c_int, reason: *const c_char, _ctx: *mut c_void) {
    let r = if reason.is_null() {
        "unknown"
    } else {
        CStr::from_ptr(reason).to_str().unwrap_or("unknown")
    };
    eprintln!("[nai-vmm-vphone] VMM session exited: code={code} reason={r}");
    EXIT_CODE.store(code, Ordering::Release);
    stop_main_runloop();
}

fn open_overlaybd_backend(
    cfg: &ResolvedRuntimeConfig,
    rt_handle: &tokio::runtime::Handle,
) -> Result<OverlayBdBackend> {
    if cfg.layers.iter().any(|l| is_remote_layer_uri(l)) {
        if let Some(ref sock) = cfg.storaged_sock {
            return OverlayBdBackend::open_remote_via_daemon_with_options(
                sock,
                &cfg.layers,
                Some(&cfg.obd_upper_dir),
                false,
                cfg.storage_block_size,
                Some(rt_handle.clone()),
                Some(&cfg.vm_id),
                Some(u64::from(cfg.storage_block_size)),
                cfg.startup_manifest.as_deref().and_then(|p| p.to_str()),
            );
        }
        let cache_dir = cfg.run_dir.join("obd-cache");
        std::fs::create_dir_all(&cache_dir)?;
        OverlayBdBackend::open_remote(
            &cfg.layers,
            &cache_dir,
            Some(&cfg.obd_upper_dir),
            false,
            cfg.storage_block_size,
            Some(rt_handle.clone()),
        )
    } else {
        let lowers: Vec<PathBuf> = cfg.layers.iter().map(PathBuf::from).collect();
        let cap = lowers
            .first()
            .map(|p| OverlayBdBackend::probe_layer_virtual_size(p))
            .transpose()?
            .unwrap_or(64 << 30);
        OverlayBdBackend::create_and_open(
            &cfg.obd_upper_dir,
            &lowers,
            cap,
            cfg.storage_block_size,
            "zstd",
            Some(rt_handle.clone()),
        )
    }
}

fn main() -> Result<()> {
    // 1. Intercept `--sep-worker` immediately before ObjC / Tokio / tracing initialization!
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw_args.iter().any(|a| a.as_os_str() == "--sep-worker") {
        let mut c_strs: Vec<CString> = raw_args
            .iter()
            .map(|s| CString::new(s.as_os_str().as_bytes()).expect("nul in argv"))
            .collect();
        let mut c_ptrs: Vec<*mut c_char> = c_strs
            .iter_mut()
            .map(|cs| cs.as_ptr() as *mut c_char)
            .collect();
        c_ptrs.push(std::ptr::null_mut());
        let rc = unsafe {
            nai_vphone_sep_worker_entry((c_ptrs.len() - 1) as c_int, c_ptrs.as_mut_ptr())
        };
        std::process::exit(rc);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = CliArgs::parse();
    let cfg = ResolvedRuntimeConfig::from_cli(cli)?;

    let memory_bytes = cfg.memory_mb * 1024 * 1024;
    ensure!(
        memory_bytes.is_multiple_of(APPLE_SILICON_PAGE_SIZE),
        "memory_mb ({}) must be 16 KiB-aligned",
        cfg.memory_mb
    );

    ensure!(
        !cfg.layers.is_empty(),
        "no OverlayBD layers found in VmConfig or template Disk.obd"
    );

    // 2. Stage per-instance firmware, isolated NVRAM & SEPStorage, and writable obd_upper
    let fw_dir = cfg.template_dir.join("hv-fw");
    let sep_rom = cfg.template_dir.join("OpenSEP.bin");
    ensure!(fw_dir.is_dir(), "missing fw_dir {}", fw_dir.display());
    ensure!(
        sep_rom.is_file(),
        "missing OpenSEP.bin {}",
        sep_rom.display()
    );

    let nvram_dst = cfg.run_dir.join("nvram.bin");
    let sep_storage_dst = cfg.run_dir.join("SEPStorage");
    let nvram_src = cfg.template_dir.join("nvram.bin");
    if nvram_src.is_file() {
        std::fs::copy(&nvram_src, &nvram_dst)?;
    }
    let sep_storage_src = cfg.template_dir.join("SEPStorage");
    if sep_storage_src.is_file() {
        std::fs::copy(&sep_storage_src, &sep_storage_dst)?;
    }
    std::fs::create_dir_all(&cfg.obd_upper_dir)?;

    // Short runtime fallback dir `/tmp/nai-vp-<pid>` so macOS 104-byte `SUN_LEN` never overflows!
    let short_dir = PathBuf::from(format!(
        "/tmp/nai-vp-{}-{}",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&short_dir)?;
    }

    let vsock_sock = prepare_sun_safe_path(&cfg.vsock_sock_requested, &short_dir, "vsock.sock")?;
    let dial_sock = prepare_sun_safe_path(&cfg.dial_sock_requested, &short_dir, "dial.sock")?;

    // 4. Start Tokio runtime and open `nbd+unix://` disk export BEFORE `HvSession::create_and_start`!
    let tokio_rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .context("build tokio runtime")?,
    );
    let rt_handle = tokio_rt.handle().clone();
    let backend = open_overlaybd_backend(&cfg, &rt_handle)?;
    let nbd_session = {
        let _enter = rt_handle.enter();
        NbdServer::bind(&short_dir.join("nbd.sock"), "disk", Arc::new(backend))?
    };
    let nbd_url_str = nbd_session.nbd_url().to_string();

    // 5. Create `nai-net` `VmUserspaceNat` + 4 MiB `SOCK_DGRAM` socketpair
    let (host_net_fd, vmm_net_fd) = create_dgram_socketpair_4mb()?;
    let nat = VmUserspaceNat::new(dial_sock);

    let c_fw = CString::new(fw_dir.as_os_str().as_bytes())?;
    let c_disk = CString::new(nbd_url_str.as_str())?;
    let c_nvram = CString::new(nvram_dst.as_os_str().as_bytes())?;
    let c_seprom = CString::new(sep_rom.as_os_str().as_bytes())?;
    let c_sepstor = CString::new(sep_storage_dst.as_os_str().as_bytes())?;
    let c_vsock = CString::new(vsock_sock.as_os_str().as_bytes())?;
    let c_mac = CString::new(cfg.mac_address.as_str())?;
    let c_boot_args = cfg.boot_args.as_deref().map(CString::new).transpose()?;

    let raw_vmm_fd = std::mem::ManuallyDrop::new(vmm_net_fd).as_raw_fd();
    let t_vmm = Instant::now();
    let params = NaiVphoneHvParams {
        fw_dir: c_fw.as_ptr(),
        disk_path: c_disk.as_ptr(),
        nvram_path: c_nvram.as_ptr(),
        sep_rom_path: c_seprom.as_ptr(),
        sep_storage_path: c_sepstor.as_ptr(),
        vsock_control_sock: c_vsock.as_ptr(),
        mac_address: c_mac.as_ptr(),
        boot_args: c_boot_args
            .as_ref()
            .map_or(std::ptr::null(), |c| c.as_ptr()),
        ecid: cfg.ecid,
        cpu_count: cfg.cpus,
        memory_bytes,
        screen_width: cfg.width,
        screen_height: cfg.height,
        screen_ppi: cfg.ppi,
        screen_scale: cfg.scale,
        net_fd: raw_vmm_fd,
        headless: cfg.headless,
        on_exit: Some(on_vmm_exit),
        on_exit_ctx: std::ptr::null_mut(),
    };
    let hv_session = match HvSession::create_and_start(&params) {
        Ok(s) => s,
        Err(e) => {
            nbd_session.close_clean(&rt_handle);
            let _ = std::fs::remove_dir_all(&short_dir);
            return Err(e);
        }
    };
    let vmm_init_ms = t_vmm.elapsed().as_secs_f64() * 1000.0;

    let ctrl_sock_preview = if cfg.control_sock_requested.as_os_str().len() < 98 {
        cfg.control_sock_requested.clone()
    } else {
        short_dir.join("control.sock")
    };

    let state = Arc::new(RuntimeState {
        vm_id: cfg.vm_id.clone(),
        profile: cfg.profile,
        session: Mutex::new(Some(hv_session)),
        nbd_disk: Mutex::new(Some(nbd_session)),
        memory_mib: cfg.memory_mb,
        storaged_sock: cfg.storaged_sock.clone(),
        run_dir: cfg.run_dir.clone(),
        vsock_sock: vsock_sock.clone(),
        control_sock: ctrl_sock_preview,
        disk_path: PathBuf::from(&nbd_url_str),
        cpus: cfg.cpus,
        screen_width: cfg.width,
        screen_height: cfg.height,
        screen_scale: cfg.scale,
        screen_ppi: cfg.ppi,
        vmm_init_ms,
        started_at: Instant::now(),
        mouse_dragging: AtomicBool::new(false),
        mock_surface_id: AtomicU32::new(0),
        mock_frame_seq: AtomicU64::new(0),
        nat: Arc::clone(&nat),
    });

    let bg_state = Arc::clone(&state);
    let short_dir_bg = short_dir.clone();
    let cfg_bg = cfg.clone();
    let rt_bg = Arc::clone(&tokio_rt);
    std::thread::Builder::new()
        .name("nai-vphone-tokio".to_string())
        .spawn(move || {
            rt_bg.block_on(async move {
                let _nat_task = bg_state.nat.spawn().expect("spawn VmUserspaceNat");
                let _ = spawn_dgram_nat_bridge(host_net_fd, Arc::clone(&bg_state.nat));

                let _port_fwds = nai_net::spawn_port_forwards(
                    bg_state.nat.dial_sock_path().to_path_buf(),
                    &cfg_bg.ports,
                )
                .await;

                // Bind `control.sock` (`nai-vmm` JSON-RPC, `0600` UDS)
                let (ctrl_listener, actual_ctrl_sock) = bind_unix_listener_safe(
                    &cfg_bg.control_sock_requested,
                    &short_dir_bg,
                    "control.sock",
                    0o600,
                )
                .expect("bind control.sock");
                tracing::info!(
                    vm_id = %bg_state.vm_id,
                    vmm_init_ms = format!("{:.2}", bg_state.vmm_init_ms),
                    nbd_url = %bg_state.disk_path.display(),
                    control_sock = %actual_ctrl_sock.display(),
                    vsock_sock = %bg_state.vsock_sock.display(),
                    "nai-vmm-vphone ready (control.sock + nbd+unix)"
                );
                serve_nai_control_sock(ctrl_listener, Arc::clone(&bg_state)).await;
            });
        })?;

    // 6. Run macOS CFRunLoop on Thread 0 (required by ParavirtualizedGraphics PGDisplay)
    run_main_runloop();

    let s_opt = state.session.lock().take();
    drop(s_opt);
    if let Some(nbd) = state.nbd_disk.lock().take() {
        rt_handle.block_on(nbd.close())?;
    }
    let _ = std::fs::remove_dir_all(&short_dir);
    HvSession::check_disk_after_destroy()?;
    let code = EXIT_CODE.load(Ordering::Acquire);
    ensure!(code == 0, "vPhone session exited with code {code}");
    Ok(())
}
