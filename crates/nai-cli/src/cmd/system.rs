use crate::client::{find_internal_bin, percent_encode, NaiClient};
use crate::output::{render_gc_report, render_system_df, OutputCtx};
use anyhow::Result;
use clap::Subcommand;
use nai_protocol::GcReport;
use serde_json::json;
use std::process::Command;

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
}

pub async fn handle(client: &NaiClient, sub: SystemCmd, out: OutputCtx) -> Result<()> {
    match sub {
        SystemCmd::Info => {
            let manager = client.ping_direct().await.ok();
            let payload = json!({
                "cli_version": env!("CARGO_PKG_VERSION"),
                "arch": std::env::consts::ARCH,
                "os": std::env::consts::OS,
                "page_size": 16384,
                "mode": if client.is_remote() { "cluster" } else { "local" },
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
                        "Cluster      : CONNECTED (mode={}, nodes={}/{} ready, tunnels={}, vms={}, snapshots={})",
                        m.get("mode").and_then(|v| v.as_str()).unwrap_or("cluster"),
                        m.get("nodes_ready").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("nodes_total").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("active_tunnels").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("vms_total").and_then(|v| v.as_u64()).unwrap_or(0),
                        m.get("snapshots_total").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                } else {
                    println!("Cluster      : UNREACHABLE");
                }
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
    }
}

pub async fn run_doctor(client: &NaiClient, out: OutputCtx) -> Result<()> {
    let sw_vers = Command::new("sw_vers")
        .output()
        .ok()
        .map(|o| {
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
            "manager_running": manager.is_some(),
            "manager": manager,
        });
        return out.print_value(&report);
    }

    println!("=== nai doctor ===");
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
        println!("nai-vmm binary   : not found beside nai CLI or in ../libexec/nai/");
    }
    match manager {
        Some(res) => println!(
            "nai-manager      : RUNNING (v{}, pid={}, proxy={})",
            res["version"].as_str().unwrap_or("?"),
            res["pid"].as_u64().unwrap_or(0),
            res["proxy_addr"].as_str().unwrap_or("?"),
        ),
        None => println!(
            "nai-manager      : NOT RUNNING (auto-starts on next `nai` command, or run `nai daemon install`)"
        ),
    }
    Ok(())
}
