#[cfg(target_os = "macos")]
use crate::client::find_internal_bin;
use crate::client::{percent_encode, NaiClient};
use crate::output::{render_gc_report, render_system_df, OutputCtx};
use anyhow::Result;
use clap::Subcommand;
use nai_protocol::GcReport;
use serde_json::json;
#[cfg(target_os = "macos")]
use std::process::Command;

fn host_page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as usize
    } else {
        4096
    }
}

#[derive(Subcommand, Debug)]
pub enum SystemCmd {
    /// Display host runtime and `nai-manager` daemon summary.
    Info,
    /// Show disk usage across images, lazy cache, snapshots, VM uppers, and volumes.
    Df,
    /// Reclaim unleased orphan snapshots (and unused storage artifacts).
    Prune {
        /// Preview reclaimable resources without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Stream real-time daemon events via SSE (`GET /v1/events`) until Ctrl-C.
    Events {
        /// Optional starting sequence number for backlog replay.
        #[arg(long)]
        since_seq: Option<u64>,
        /// Optional resource type filter (`vm`, `image`, `snapshot`, `volume`, `task`, `system`).
        #[arg(long)]
        resource_type: Option<String>,
    },
    /// Check host readiness (Apple Silicon, HVF/VZ entitlements, ambrosia.bin, nai-storaged, disk space).
    Doctor,
}

pub async fn handle(client: &NaiClient, sub: SystemCmd, out: OutputCtx) -> Result<()> {
    match sub {
        SystemCmd::Info => {
            let manager = client.ping_direct().await.ok();
            let page_size = host_page_size();
            let mode = if client.is_remote() {
                "cluster"
            } else if cfg!(target_os = "macos") {
                "local"
            } else {
                "remote-only"
            };
            let payload = json!({
                "cli_version": env!("CARGO_PKG_VERSION"),
                "arch": std::env::consts::ARCH,
                "os": std::env::consts::OS,
                "page_size": page_size,
                "mode": mode,
                "endpoint": client.endpoint_url(),
                "data_dir": client.data_dir(),
                "api_sock": client.api_sock(),
                "manager_running": manager.is_some(),
                "manager": manager,
            });
            if out.is_json() {
                return out.print_value(&payload);
            }
            println!("CLI Version  : {}", env!("CARGO_PKG_VERSION"));
            println!(
                "Architecture : {} ({})",
                std::env::consts::ARCH,
                std::env::consts::OS
            );
            if let Some(ep) = client.endpoint_url() {
                println!("Endpoint     : {ep}");
                if let Some(m) = payload["manager"].as_object() {
                    println!(
                        "Cluster      : CONNECTED (mode={}, nodes={}/{} ready, vms={}, snapshots={})",
                        m.get("mode").and_then(|v| v.as_str()).unwrap_or("cluster"),
                        m.get("nodes_ready").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("nodes_total").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("vms_total").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("snapshots_total").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                } else {
                    println!("Cluster      : UNREACHABLE");
                }
            } else if !cfg!(target_os = "macos") {
                println!("Mode         : remote-only (no active cluster context; run `naiv context set <name> <url> --use` or set `NAI_ENDPOINT`)");
            } else {
                println!("Data Dir     : {}", client.data_dir().display());
                println!("API Socket   : {}", client.api_sock().display());
                if let Some(m) = payload["manager"].as_object() {
                    println!(
                        "Manager      : RUNNING (v{}, pid={}, proxy={})",
                        m.get("version").and_then(|v| v.as_str()).unwrap_or("?"),
                        m.get("pid").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("proxy_addr").and_then(|v| v.as_str()).unwrap_or("?"),
                    );
                } else {
                    println!("Manager      : STOPPED");
                }
            }
            Ok(())
        }
        SystemCmd::Df => {
            let val = client.get_json("/v1/system/df").await?;
            render_system_df(out, &val)
        }
        SystemCmd::Prune { dry_run } => {
            let report: GcReport = client
                .post_typed("/v1/snapshots/prune", &json!({ "dry_run": dry_run }))
                .await?;
            render_gc_report(out, &report)
        }
        SystemCmd::Events {
            since_seq,
            resource_type,
        } => {
            let mut params = Vec::new();
            if let Some(seq) = since_seq {
                params.push(format!("since_seq={seq}"));
            }
            if let Some(rt) = resource_type {
                params.push(format!("resource_type={}", percent_encode(&rt)));
            }
            let url = if params.is_empty() {
                "/v1/events".to_string()
            } else {
                format!("/v1/events?{}", params.join("&"))
            };
            let mut sse = client.open_sse(&url).await?;
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    ev = sse.next_event() => {
                        match ev? {
                            Some(e) => {
                                if out.is_json() {
                                    println!("{}", e.data);
                                } else {
                                    println!(
                                        "[#{}] {} {}",
                                        e.id.as_deref().unwrap_or("-"),
                                        e.event,
                                        e.data
                                    );
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            Ok(())
        }
        SystemCmd::Doctor => run_doctor(client, out).await,
    }
}

#[cfg(not(target_os = "macos"))]
pub async fn run_doctor(client: &NaiClient, out: OutputCtx) -> Result<()> {
    let page_size = host_page_size();
    let cluster = if client.is_remote() {
        client.ping_direct().await.ok()
    } else {
        None
    };

    if out.is_json() {
        let report = json!({
            "mode": "remote-only",
            "arch": std::env::consts::ARCH,
            "os": std::env::consts::OS,
            "page_size": page_size,
            "endpoint": client.endpoint_url(),
            "cluster_reachable": cluster.is_some(),
            "cluster": cluster,
        });
        return out.print_value(&report);
    }

    println!("=== naiv doctor (remote client mode) ===");
    println!("Architecture     : {}", std::env::consts::ARCH);
    println!("OS               : {}", std::env::consts::OS);
    println!("Page size        : {page_size} bytes");
    println!(
        "Local host       : unsupported on {} (Apple Silicon macOS required for local VMs)",
        std::env::consts::OS
    );
    match client.endpoint_url() {
        Some(ep) => {
            println!("Cluster endpoint : {ep}");
            if let Some(c) = cluster {
                println!(
                    "Cluster status   : CONNECTED (nodes={}/{} ready, vms={}, snapshots={})",
                    c.get("nodes_ready").and_then(|v| v.as_u64()).unwrap_or(0),
                    c.get("nodes_total").and_then(|v| v.as_u64()).unwrap_or(0),
                    c.get("vms_total").and_then(|v| v.as_u64()).unwrap_or(0),
                    c.get("snapshots_total")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                );
            } else {
                println!("Cluster status   : UNREACHABLE");
            }
        }
        None => {
            println!("Cluster endpoint : NOT CONFIGURED (pass `--endpoint http://<gateway>:8080` or set `NAI_ENDPOINT`)");
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub async fn run_doctor(client: &NaiClient, out: OutputCtx) -> Result<()> {
    let sw_vers = Command::new("sw_vers").output().ok().map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .replace('\n', "  ")
            .trim()
            .to_string()
    });
    let hv_support = Command::new("sysctl")
        .args(["-n", "kern.hv_support"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let sip = Command::new("csrutil")
        .arg("status")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    let vmm_path = find_internal_bin("nai-vmm");
    let vmm_exists = vmm_path.is_file();
    let vmm_has_hv = if vmm_exists {
        Command::new("codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(&vmm_path)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("com.apple.security.hypervisor"))
            .unwrap_or(false)
    } else {
        false
    };

    let vmm_vphone_path = find_internal_bin("nai-vmm-vphone");
    let vmm_vphone_exists = vmm_vphone_path.is_file();
    let vmm_vphone_has_hv = if vmm_vphone_exists {
        Command::new("codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(&vmm_vphone_path)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("com.apple.security.hypervisor"))
            .unwrap_or(false)
    } else {
        false
    };

    let helper_path = find_internal_bin("nai-ipsw-helper");
    let helper_exists = helper_path.is_file();
    let helper_has_vz = if helper_exists {
        Command::new("codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(&helper_path)
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout).contains("com.apple.security.virtualization")
            })
            .unwrap_or(false)
    } else {
        false
    };

    let ambrosia_path = nai_protocol::default_firmware_path();
    let ambrosia_exists = ambrosia_path.is_file();

    let storaged_sock = client.data_dir().join("storaged.sock");
    let storaged_running = storaged_sock.exists();

    let free_bytes = free_disk_bytes(client.data_dir());

    let manager = client.ping_direct().await.ok();

    if out.is_json() {
        let report = json!({
            "arch": std::env::consts::ARCH,
            "os": std::env::consts::OS,
            "data_dir": client.data_dir(),
            "api_sock": client.api_sock(),
            "page_size": 16384,
            "macos_version": sw_vers,
            "hv_support": hv_support.as_deref() == Some("1"),
            "sip_status": sip,
            "vmm_binary": if vmm_exists { Some(&vmm_path) } else { None },
            "vmm_hypervisor_entitlement": vmm_has_hv,
            "vmm_vphone_binary": if vmm_vphone_exists { Some(&vmm_vphone_path) } else { None },
            "vmm_vphone_hypervisor_entitlement": vmm_vphone_has_hv,
            "ipsw_helper_binary": if helper_exists { Some(&helper_path) } else { None },
            "ipsw_helper_vz_entitlement": helper_has_vz,
            "ambrosia_firmware": if ambrosia_exists { Some(&ambrosia_path) } else { None },
            "storaged_running": storaged_running,
            "free_disk_bytes": free_bytes,
            "manager_running": manager.is_some(),
            "manager": manager,
        });
        return out.print_value(&report);
    }

    println!("=== naiv doctor ===");
    println!("Architecture     : {}", std::env::consts::ARCH);
    println!("OS               : {}", std::env::consts::OS);
    println!("Data directory   : {}", client.data_dir().display());
    println!("API socket       : {}", client.api_sock().display());
    println!("Page size        : 16384 bytes (Apple Silicon 16 KiB)");
    if let Some(ver) = sw_vers {
        println!("macOS version    : {ver}");
    }
    if let Some(v) = hv_support {
        println!(
            "Hypervisor (HVF) : {}",
            if v == "1" {
                "supported (kern.hv_support=1)"
            } else {
                &v
            }
        );
    }
    if let Some(v) = sip {
        println!("Host SIP         : {v} (host SIP stays ON)");
    }
    if vmm_exists {
        println!(
            "nai-vmm binary   : {} (hypervisor entitlement: {})",
            vmm_path.display(),
            if vmm_has_hv {
                "OK"
            } else {
                "MISSING — run scripts/sign-vmm.sh"
            }
        );
    } else {
        println!("nai-vmm binary   : not found beside naiv CLI or in ../libexec/nai/");
    }
    if vmm_vphone_exists {
        println!(
            "nai-vmm-vphone   : {} (hypervisor entitlement: {})",
            vmm_vphone_path.display(),
            if vmm_vphone_has_hv {
                "OK"
            } else {
                "MISSING — codesign with com.apple.security.hypervisor"
            }
        );
    } else {
        println!("nai-vmm-vphone   : not found beside naiv CLI or in ../libexec/nai/");
    }
    if helper_exists {
        println!(
            "nai-ipsw-helper  : {} (virtualization entitlement: {})",
            helper_path.display(),
            if helper_has_vz {
                "OK"
            } else {
                "MISSING — run scripts/build-ipsw-helper.sh"
            }
        );
    } else {
        println!(
            "nai-ipsw-helper  : not found (run scripts/build-ipsw-helper.sh for `naiv image init`)"
        );
    }
    println!(
        "Ambrosia FW      : {} ({})",
        ambrosia_path.display(),
        if ambrosia_exists { "OK" } else { "MISSING" }
    );
    println!(
        "nai-storaged     : {}",
        if storaged_running {
            format!("RUNNING ({})", storaged_sock.display())
        } else {
            "not running (optional shared cache daemon)".to_string()
        }
    );
    if let Some(fb) = free_bytes {
        let gib = fb as f64 / (1024.0 * 1024.0 * 1024.0);
        let warn = if gib < 30.0 {
            " (LOW — < 30 GiB free; consider pruning ~/.nai/cache)"
        } else {
            ""
        };
        println!("Free disk space  : {gib:.1} GiB{warn}");
    }
    match manager {
        Some(res) => println!(
            "nai-manager      : RUNNING (v{}, pid={}, proxy={})",
            res["version"].as_str().unwrap_or("?"),
            res["pid"].as_u64().unwrap_or(0),
            res["proxy_addr"].as_str().unwrap_or("?"),
        ),
        None => println!(
            "nai-manager      : NOT RUNNING (auto-starts on next `naiv` command, or run `naiv daemon install`)"
        ),
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn free_disk_bytes(path: &std::path::Path) -> Option<u64> {
    let target = if path.exists() {
        path
    } else {
        path.parent().unwrap_or(std::path::Path::new("/"))
    };
    let c_path = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc == 0 {
        Some(stat.f_bavail as u64 * stat.f_frsize as u64)
    } else {
        None
    }
}
