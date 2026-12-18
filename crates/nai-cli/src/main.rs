//! `nai`: Command-line interface for lightweight COW-forkable macOS VMs.

mod cmd;

use crate::cmd::disk::DiskCmd;
use crate::cmd::image::{ImageCmd, SnapshotCmd};
use crate::cmd::vm::VmCmd;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nai_protocol::{RpcRequest, RpcResponse};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser, Debug)]
#[command(
    name = "nai",
    version,
    about = "Lightweight COW-forkable macOS VM runtime (Hypervisor.framework + OverlayBD + Mach VM COW)"
)]
struct Cli {
    /// Persistent nai data directory (defaults to `~/.nai` or `$NAI_DATA_DIR`).
    #[arg(long, env = "NAI_DATA_DIR")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Check host readiness (Apple Silicon, Hypervisor.framework entitlement, OverlayBD, APFS, manager).
    Doctor,

    /// Manage base OS images (OverlayBD layers & IPSW imports).
    Image {
        #[command(subcommand)]
        sub: ImageCmd,
    },

    /// Manage VMs (create, start, stop, list, fork from snapshot).
    Vm {
        #[command(subcommand)]
        sub: VmCmd,
    },

    /// Manage COW memory + disk snapshots.
    Snapshot {
        #[command(subcommand)]
        sub: SnapshotCmd,
    },

    /// Create and manage host data disks (`raw` or OverlayBD `.obd`) for `virtio-blk`.
    Disk {
        #[command(subcommand)]
        sub: DiskCmd,
    },

    /// Open a local TCP tunnel to a guest port (no `.sock` exposed to client tools).
    Tunnel {
        vm_id: String,
        guest_port: u16,
        #[arg(short = 'L', long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
    },

    /// Run crash-safe garbage collection across unleased failed/deleted snapshots.
    Gc {
        #[arg(long)]
        dry_run: bool,
    },

    /// Manage the background `nai-manager` daemon (start, status, macOS launchd install/uninstall).
    Daemon {
        #[command(subcommand)]
        sub: DaemonCmd,
    },
}

#[derive(Subcommand, Debug)]
enum DaemonCmd {
    /// Ensure `nai-manager` is running in the background.
    Start,
    /// Show whether `nai-manager` is running and whether the launchd agent is installed.
    Status,
    /// Install and load a per-user macOS LaunchAgent (`~/Library/LaunchAgents/com.nai.manager.plist`).
    Install,
    /// Unload and remove the per-user macOS LaunchAgent plist.
    Uninstall,
}

pub(crate) fn resolve_ctrl_sock(data_dir: &Path, vm_id: &str, ctrl_sock: Option<&Path>) -> PathBuf {
    if let Some(p) = ctrl_sock {
        return p.to_path_buf();
    }
    if vm_id.ends_with(".sock") || vm_id.contains('/') {
        return PathBuf::from(vm_id);
    }
    data_dir
        .join("run")
        .join(vm_id)
        .join(format!("vm-{vm_id}.ctrl.sock"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);

    // Run native AppKit/Metal window directly on the OS main thread before Tokio starts.
    if let Cmd::Vm {
        sub:
            VmCmd::View {
                ref vm_id,
                ref ctrl_sock,
                ref title,
            },
    } = cli.cmd
    {
        return cmd::vm::run_view(&data_dir, vm_id, ctrl_sock.as_deref(), title.as_deref());
    }

    // Run foreground zero-copy VideoToolbox recorder directly before Tokio starts (clean SIGINT/SIGTERM handling).
    if let Cmd::Vm {
        sub:
            VmCmd::Record {
                ref vm_id,
                ref output,
                ref codec,
                fps,
                bitrate,
                width,
                height,
                duration,
                ref ctrl_sock,
            },
    } = cli.cmd
    {
        return cmd::vm::run_record(
            &data_dir,
            vm_id,
            output,
            codec,
            fps,
            bitrate,
            width,
            height,
            duration,
            ctrl_sock.as_deref(),
        );
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main(cli, data_dir))
}

async fn async_main(cli: Cli, data_dir: PathBuf) -> Result<()> {
    let sock = data_dir.join("manager.sock");

    match cli.cmd {
        Cmd::Doctor => run_doctor(&data_dir, &sock).await,
        Cmd::Image { sub } => cmd::image::handle(sub, &data_dir, &sock).await,
        Cmd::Vm { sub } => cmd::vm::handle(sub, &data_dir, &sock).await,
        Cmd::Snapshot { sub } => cmd::image::handle_snapshot(sub, &sock).await,
        Cmd::Disk { sub } => cmd::disk::handle(sub),
        Cmd::Tunnel {
            vm_id,
            guest_port,
            listen,
        } => cmd::net::run_tunnel(&data_dir, vm_id, guest_port, listen).await,
        Cmd::Gc { dry_run } => cmd::image::run_gc(&sock, dry_run).await,
        Cmd::Daemon { sub } => handle_daemon(sub, &data_dir, &sock).await,
    }
}

async fn run_doctor(data_dir: &Path, sock: &Path) -> Result<()> {
    println!("=== nai doctor ===");
    println!("Architecture     : {}", std::env::consts::ARCH);
    println!("OS               : {}", std::env::consts::OS);
    println!("Data directory   : {}", data_dir.display());
    println!("Page size        : 16384 bytes (Apple Silicon 16 KiB)");

    if let Ok(out) = Command::new("sw_vers").output() {
        let ver = String::from_utf8_lossy(&out.stdout).replace('\n', "  ");
        println!("macOS version    : {ver}");
    }
    if let Ok(out) = Command::new("sysctl").args(["-n", "kern.hv_support"]).output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        println!(
            "Hypervisor (HVF) : {}",
            if v == "1" { "supported (kern.hv_support=1)" } else { &v }
        );
    }
    if let Ok(out) = Command::new("csrutil").arg("status").output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        println!("Host SIP         : {v} (host SIP stays ON)");
    }

    // Check signed sibling nai-vmm
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let vmm = dir.join("nai-vmm");
            if vmm.exists() {
                let ent = Command::new("codesign")
                    .args(["-d", "--entitlements", ":-"])
                    .arg(&vmm)
                    .output();
                let has_hv = ent
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .contains("com.apple.security.hypervisor")
                    })
                    .unwrap_or(false);
                println!(
                    "nai-vmm binary   : {} (hypervisor entitlement: {})",
                    vmm.display(),
                    if has_hv { "OK" } else { "MISSING — run scripts/sign-vmm.sh" }
                );
            } else {
                println!("nai-vmm binary   : not found beside nai CLI");
            }
        }
    }

    match send_rpc_direct(sock, "ping", json!({})).await {
        Ok(resp) if resp.error.is_none() => {
            if let Some(res) = resp.result {
                println!(
                    "nai-manager      : RUNNING (v{}, proxy={})",
                    res["version"].as_str().unwrap_or("?"),
                    res["proxy_addr"].as_str().unwrap_or("?"),
                );
            }
        }
        _ => {
            println!(
                "nai-manager      : NOT RUNNING (auto-starts on next `nai` command, or run `nai daemon install`)"
            );
        }
    }
    Ok(())
}

fn find_manager_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("nai-manager");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from("nai-manager")
}

fn launch_agent_plist_path() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join("com.nai.manager.plist")
}

async fn ensure_manager_running(data_dir: &Path, sock: &Path) -> Result<()> {
    if UnixStream::connect(sock).await.is_ok() {
        return Ok(());
    }
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("create data dir {}", data_dir.display()))?;
    let manager_bin = find_manager_bin();
    let log_path = data_dir.join("manager.log");
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(&manager_bin);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    // Detach into its own session so Ctrl+C in the CLI never kills the daemon.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().with_context(|| {
        format!(
            "auto-start `nai-manager` ({})",
            manager_bin.display()
        )
    })?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if UnixStream::connect(sock).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!(
        "auto-started `nai-manager` but {} did not become ready within 3s (check {})",
        sock.display(),
        log_path.display()
    );
}

async fn handle_daemon(sub: DaemonCmd, data_dir: &Path, sock: &Path) -> Result<()> {
    let plist = launch_agent_plist_path();
    match sub {
        DaemonCmd::Start => {
            ensure_manager_running(data_dir, sock).await?;
            println!("nai-manager is running at {}", sock.display());
            Ok(())
        }
        DaemonCmd::Status => {
            let running = send_rpc_direct(sock, "ping", json!({}))
                .await
                .ok()
                .and_then(|r| if r.error.is_none() { r.result } else { None });
            match running {
                Some(res) => println!(
                    "nai-manager : RUNNING (v{}, proxy={}, sock={})",
                    res["version"].as_str().unwrap_or("?"),
                    res["proxy_addr"].as_str().unwrap_or("?"),
                    sock.display()
                ),
                None => println!("nai-manager : STOPPED (sock={})", sock.display()),
            }
            println!(
                "LaunchAgent : {} ({})",
                if plist.exists() { "INSTALLED" } else { "NOT INSTALLED" },
                plist.display()
            );
            Ok(())
        }
        DaemonCmd::Install => {
            let manager_bin = find_manager_bin();
            let manager_bin = std::fs::canonicalize(&manager_bin).unwrap_or(manager_bin);
            std::fs::create_dir_all(data_dir)?;
            if let Some(parent) = plist.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let log_path = data_dir.join("manager.log");
            let content = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.nai.manager</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--data-dir</string>
        <string>{data_dir}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
                bin = manager_bin.display(),
                data_dir = data_dir.display(),
                log = log_path.display(),
            );
            std::fs::write(&plist, content)
                .with_context(|| format!("write {}", plist.display()))?;
            let _ = Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&plist)
                .output();
            let out = Command::new("launchctl")
                .args(["load", "-w"])
                .arg(&plist)
                .output()
                .context("run launchctl load")?;
            if !out.status.success() {
                anyhow::bail!(
                    "launchctl load failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            println!("Installed and started LaunchAgent at {}", plist.display());
            Ok(())
        }
        DaemonCmd::Uninstall => {
            if plist.exists() {
                let _ = Command::new("launchctl")
                    .args(["unload", "-w"])
                    .arg(&plist)
                    .output();
                std::fs::remove_file(&plist)
                    .with_context(|| format!("remove {}", plist.display()))?;
                println!("Unloaded and removed LaunchAgent at {}", plist.display());
            } else {
                println!("LaunchAgent not installed ({})", plist.display());
            }
            Ok(())
        }
    }
}

async fn send_rpc_direct(sock: &Path, method: &str, params: Value) -> Result<RpcResponse> {
    let mut stream = UnixStream::connect(sock).await.with_context(|| {
        format!(
            "connect to {} (is `nai-manager` or `nai-vmm` running?)",
            sock.display()
        )
    })?;
    let req = RpcRequest {
        id: 1,
        method: method.to_string(),
        params,
    };
    let mut bytes = serde_json::to_vec(&req)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: RpcResponse = serde_json::from_str(line.trim())?;
    Ok(resp)
}

pub(crate) async fn send_rpc(sock: &Path, method: &str, params: Value) -> Result<RpcResponse> {
    let is_manager_sock = sock.file_name() == Some(OsStr::new("manager.sock"));
    let autostart_disabled = std::env::var("NAI_NO_AUTOSTART").as_deref() == Ok("1");
    if is_manager_sock && !autostart_disabled && UnixStream::connect(sock).await.is_err() {
        if let Some(data_dir) = sock.parent() {
            ensure_manager_running(data_dir, sock).await?;
        }
    }
    send_rpc_direct(sock, method, params).await
}

fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join(".nai")
}
