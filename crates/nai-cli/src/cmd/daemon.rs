#[cfg(target_os = "macos")]
use crate::client::find_internal_bin;
use crate::client::NaiClient;
use crate::output::OutputCtx;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
use clap::Subcommand;
#[cfg(target_os = "macos")]
use serde_json::json;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[derive(Subcommand, Debug)]
pub enum DaemonCmd {
    /// Ensure `nai-manager` is running in the background.
    Start,
    /// Stop the running background `nai-manager` daemon.
    Stop,
    /// Show whether `nai-manager` is running and whether the launchd agent is installed.
    Status,
    /// Install and load a per-user macOS LaunchAgent (`~/Library/LaunchAgents/com.nai.manager.plist`).
    Install,
    /// Unload and remove the per-user macOS LaunchAgent plist.
    Uninstall,
}

#[cfg(target_os = "macos")]
fn launch_agent_plist_path() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join("com.nai.manager.plist")
}

pub async fn handle(client: &NaiClient, sub: DaemonCmd, out: OutputCtx) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (client, sub, out);
        bail!(
            "`naiv daemon` manages a local Apple Silicon macOS `nai-manager` host; on Linux use `--endpoint http://<gateway>:8080` (or set `NAI_ENDPOINT`) to connect to a remote cluster"
        );
    }
    #[cfg(target_os = "macos")]
    {
        let plist = launch_agent_plist_path();
        match sub {
            DaemonCmd::Start => {
                client.ensure_manager_running().await?;
                let ping = client.ping_direct().await.ok();
                if out.is_json() {
                    return out.print_value(&json!({
                        "running": true,
                        "sock": client.api_sock(),
                        "manager": ping,
                    }));
                }
                println!("nai-manager is running at {}", client.api_sock().display());
                Ok(())
            }
            DaemonCmd::Stop => {
                let Ok(ping) = client.ping_direct().await else {
                    if out.is_json() {
                        return out.print_value(&json!({ "stopped": true, "was_running": false }));
                    }
                    println!("nai-manager is not running.");
                    return Ok(());
                };
                let pid = ping["pid"].as_u64();
                // Request graceful shutdown via HTTP API first, falling back to SIGTERM if needed.
                if client
                    .post_json("/v1/daemon/shutdown", &json!({}))
                    .await
                    .is_err()
                {
                    let Some(pid) = pid else {
                        bail!("running nai-manager did not report a PID; stop it manually");
                    };
                    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                    if rc != 0 {
                        bail!(
                            "failed to send SIGTERM to nai-manager (pid {pid}): {}",
                            std::io::Error::last_os_error()
                        );
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    if client.ping_direct().await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if out.is_json() {
                    return out.print_value(&json!({ "stopped": true, "pid": pid }));
                }
                if let Some(pid) = pid {
                    println!("Stopped nai-manager (pid {pid}).");
                } else {
                    println!("Stopped nai-manager.");
                }
                Ok(())
            }
            DaemonCmd::Status => {
                let running = client.ping_direct().await.ok();
                if out.is_json() {
                    return out.print_value(&json!({
                        "running": running.is_some(),
                        "sock": client.api_sock(),
                        "manager": running,
                        "launch_agent_installed": plist.exists(),
                        "launch_agent_path": plist,
                    }));
                }
                match running {
                    Some(res) => println!(
                        "nai-manager : RUNNING (v{}, pid={}, proxy={}, sock={})",
                        res["version"].as_str().unwrap_or("?"),
                        res["pid"].as_u64().unwrap_or(0),
                        res["proxy_addr"].as_str().unwrap_or("?"),
                        client.api_sock().display()
                    ),
                    None => println!(
                        "nai-manager : STOPPED (sock={})",
                        client.api_sock().display()
                    ),
                }
                println!(
                    "LaunchAgent : {} ({})",
                    if plist.exists() {
                        "INSTALLED"
                    } else {
                        "NOT INSTALLED"
                    },
                    plist.display()
                );
                Ok(())
            }
            DaemonCmd::Install => {
                let manager_bin = find_internal_bin("nai-manager");
                let manager_bin = std::fs::canonicalize(&manager_bin).unwrap_or(manager_bin);
                std::fs::create_dir_all(client.data_dir())?;
                if let Some(parent) = plist.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let log_path = client.data_dir().join("manager.log");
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
                    data_dir = client.data_dir().display(),
                    log = log_path.display(),
                );
                std::fs::write(&plist, content)
                    .with_context(|| format!("write {}", plist.display()))?;
                let _ = Command::new("launchctl")
                    .args(["unload", "-w"])
                    .arg(&plist)
                    .output();
                let output = Command::new("launchctl")
                    .args(["load", "-w"])
                    .arg(&plist)
                    .output()
                    .context("run launchctl load")?;
                if !output.status.success() {
                    bail!(
                        "launchctl load failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    );
                }
                if out.is_json() {
                    return out.print_value(&json!({ "installed": true, "plist": plist }));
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
                    if out.is_json() {
                        return out.print_value(&json!({ "uninstalled": true, "plist": plist }));
                    }
                    println!("Unloaded and removed LaunchAgent at {}", plist.display());
                } else {
                    if out.is_json() {
                        return out.print_value(&json!({ "uninstalled": false, "plist": plist }));
                    }
                    println!("LaunchAgent not installed ({})", plist.display());
                }
                Ok(())
            }
        }
    }
}
