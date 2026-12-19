use crate::client::NaiClient;
use crate::output::{format_profile, format_vm_state, render_vms, OutputCtx};
use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use nai_net::{default_dial_sock_path, run_local_tunnel};
use nai_protocol::{VmRecord, VmState};
use serde_json::{json, Value};
use std::io::{BufRead, Seek, SeekFrom};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Args, Debug)]
pub struct PsArgs {
    /// Show all VMs (default shows running and paused VMs only).
    #[arg(short = 'a', long)]
    pub all: bool,
    /// Filter VMs by `status=<state>`, `profile=<headless|gui>`, or `image=<name>` (repeatable).
    #[arg(short = 'f', long = "filter")]
    pub filters: Vec<String>,
}

#[derive(Args, Debug)]
pub struct StartArgs {
    /// One or more VM IDs to start.
    #[arg(required = true)]
    pub vms: Vec<String>,
}

#[derive(Args, Debug)]
pub struct StopArgs {
    /// One or more VM IDs to stop.
    #[arg(required = true)]
    pub vms: Vec<String>,
    /// Seconds to wait for graceful guest poweroff before escalating to VMM shutdown / SIGKILL.
    #[arg(short = 't', long = "time", default_value_t = 15)]
    pub time: u64,
    /// Immediately terminate the VM process with SIGKILL.
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct PauseArgs {
    /// One or more running VM IDs to pause.
    #[arg(required = true)]
    pub vms: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ResumeArgs {
    /// One or more paused VM IDs to resume.
    #[arg(required = true)]
    pub vms: Vec<String>,
}

#[derive(Args, Debug)]
pub struct RmArgs {
    /// One or more VM IDs to remove.
    #[arg(required = true)]
    pub vms: Vec<String>,
    /// Force removal of running VMs (stops them first).
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct LogsArgs {
    /// Target VM ID.
    pub vm: String,
    /// Follow log output continuously until Ctrl-C.
    #[arg(short = 'f', long)]
    pub follow: bool,
    /// Number of lines to show from the end of the log.
    #[arg(long)]
    pub tail: Option<usize>,
    /// Prefix each printed line with an RFC-3339-like UTC epoch timestamp.
    #[arg(short = 't', long)]
    pub timestamps: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum InspectType {
    Vm,
    Image,
    Snapshot,
    Volume,
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// One or more resource IDs/names to inspect.
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// Disambiguate resource type (`vm`, `image`, `snapshot`, `volume`).
    #[arg(long = "type", value_enum)]
    pub kind: Option<InspectType>,
}

#[derive(Args, Debug)]
pub struct TunnelArgs {
    /// Target VM ID.
    pub vm: String,
    /// Guest TCP port to forward.
    pub guest_port: u16,
    /// Host listen address (`127.0.0.1:0` picks an ephemeral port).
    #[arg(short = 'L', long, default_value = "127.0.0.1:0")]
    pub listen: SocketAddr,
}

pub async fn handle_ps(client: &NaiClient, args: PsArgs, out: OutputCtx) -> Result<()> {
    let mut vms: Vec<VmRecord> = client.call_manager_typed("list_vms", json!({})).await?;

    let mut has_status_filter = false;
    let mut parsed_filters = Vec::new();
    for raw in &args.filters {
        let Some((k, v)) = raw.split_once('=') else {
            bail!("invalid --filter '{raw}' (expected key=value, e.g. status=running)");
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().to_ascii_lowercase();
        if k == "status" || k == "state" {
            has_status_filter = true;
        }
        parsed_filters.push((k, v));
    }

    if !args.all && !has_status_filter {
        vms.retain(|vm| matches!(vm.state, VmState::Running | VmState::Paused));
    }

    for (k, v) in &parsed_filters {
        match k.as_str() {
            "status" | "state" => vms.retain(|vm| format_vm_state(vm.state) == v),
            "profile" => vms.retain(|vm| {
                let p = format_profile(vm.profile);
                p == v || format!("macos-{p}") == *v
            }),
            "image" => vms.retain(|vm| {
                vm.image_id
                    .as_deref()
                    .is_some_and(|img| img.to_ascii_lowercase() == *v)
            }),
            other => bail!("unknown --filter key '{other}' (supported: status, profile, image)"),
        }
    }

    render_vms(out, &vms)
}

pub async fn handle_start(client: &NaiClient, args: StartArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<VmRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for vm_id in args.vms {
        match client
            .call_manager_typed::<VmRecord>("start_vm", json!({ "vm_id": vm_id }))
            .await
        {
            Ok(rec) => {
                if !out.is_json() {
                    out.print_id(&rec.vm_id);
                }
                results.push(rec);
            }
            Err(e) => errors.push(format!("{vm_id}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_json(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_stop(client: &NaiClient, args: StopArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<VmRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for vm_id in args.vms {
        match client
            .call_manager_typed::<VmRecord>(
                "stop_vm",
                json!({
                    "vm_id": vm_id,
                    "timeout_secs": args.time,
                    "force": args.force,
                }),
            )
            .await
        {
            Ok(rec) => {
                if !out.is_json() {
                    out.print_id(&rec.vm_id);
                }
                results.push(rec);
            }
            Err(e) => errors.push(format!("{vm_id}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_json(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_pause(client: &NaiClient, args: PauseArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<VmRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for vm_id in args.vms {
        match client
            .call_manager_typed::<VmRecord>("pause_vm", json!({ "vm_id": vm_id }))
            .await
        {
            Ok(rec) => {
                if !out.is_json() {
                    out.print_id(&rec.vm_id);
                }
                results.push(rec);
            }
            Err(e) => errors.push(format!("{vm_id}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_json(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_resume(client: &NaiClient, args: ResumeArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<VmRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for vm_id in args.vms {
        match client
            .call_manager_typed::<VmRecord>("resume_vm", json!({ "vm_id": vm_id }))
            .await
        {
            Ok(rec) => {
                if !out.is_json() {
                    out.print_id(&rec.vm_id);
                }
                results.push(rec);
            }
            Err(e) => errors.push(format!("{vm_id}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_json(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_rm(client: &NaiClient, args: RmArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for vm_id in args.vms {
        match client
            .call_manager(
                "delete_vm",
                json!({ "vm_id": vm_id, "force": args.force }),
            )
            .await
        {
            Ok(val) => {
                if !out.is_json() {
                    out.print_id(&vm_id);
                }
                results.push(val);
            }
            Err(e) => errors.push(format!("{vm_id}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_value(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_logs(client: &NaiClient, args: LogsArgs) -> Result<()> {
    let log_path = match client
        .call_manager("inspect_vm", json!({ "vm_id": args.vm }))
        .await
    {
        Ok(val) => val["config"]["serial_log"]
            .as_str()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                client
                    .data_dir()
                    .join("run")
                    .join(&args.vm)
                    .join("serial.log")
            }),
        Err(e) => {
            let fallback = client
                .data_dir()
                .join("run")
                .join(&args.vm)
                .join("serial.log");
            if fallback.exists() {
                fallback
            } else {
                return Err(e);
            }
        }
    };

    if !log_path.exists() {
        bail!(
            "serial log for VM '{}' not found at {} (has the VM been started?)",
            args.vm,
            log_path.display()
        );
    }

    let file = std::fs::File::open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    let mut all_lines = Vec::new();
    let mut buf = String::new();
    while reader.read_line(&mut buf)? > 0 {
        all_lines.push(buf.clone());
        buf.clear();
    }
    let pos = reader.stream_position()?;

    let start = match args.tail {
        Some(n) if n < all_lines.len() => all_lines.len() - n,
        _ => 0,
    };
    for line in &all_lines[start..] {
        print_log_line(line, args.timestamps);
    }

    if !args.follow {
        return Ok(());
    }

    let mut offset = pos;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if let Ok(mut f) = std::fs::File::open(&log_path) {
                    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    if len < offset {
                        offset = 0;
                    }
                    if len > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                        let mut r = std::io::BufReader::new(f);
                        let mut line = String::new();
                        while r.read_line(&mut line).unwrap_or(0) > 0 {
                            print_log_line(&line, args.timestamps);
                            line.clear();
                        }
                        if let Ok(new_pos) = r.stream_position() {
                            offset = new_pos;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn print_log_line(line: &str, timestamps: bool) {
    if timestamps {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        print!("[{secs}] {line}");
    } else {
        print!("{line}");
    }
}

pub async fn handle_inspect(
    client: &NaiClient,
    args: InspectArgs,
    out: OutputCtx,
) -> Result<()> {
    let mut results = Vec::new();
    let mut errors = Vec::new();
    for target in args.targets {
        match inspect_one(client, &target, args.kind).await {
            Ok(v) => results.push(v),
            Err(e) => errors.push(format!("{target}: {e}")),
        }
    }
    if !results.is_empty() {
        if results.len() == 1 {
            out.print_value(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

async fn inspect_one(
    client: &NaiClient,
    target: &str,
    kind: Option<InspectType>,
) -> Result<Value> {
    match kind {
        Some(InspectType::Vm) => {
            client
                .call_manager("inspect_vm", json!({ "vm_id": target }))
                .await
        }
        Some(InspectType::Image) => {
            client
                .call_manager("inspect_image", json!({ "image_id": target }))
                .await
        }
        Some(InspectType::Snapshot) => {
            client
                .call_manager("inspect_snapshot", json!({ "snapshot_id": target }))
                .await
        }
        Some(InspectType::Volume) => {
            client
                .call_manager("inspect_volume", json!({ "name": target }))
                .await
        }
        None => {
            if let Ok(v) = client
                .call_manager("inspect_vm", json!({ "vm_id": target }))
                .await
            {
                return Ok(v);
            }
            if let Ok(v) = client
                .call_manager("inspect_image", json!({ "image_id": target }))
                .await
            {
                return Ok(v);
            }
            if let Ok(v) = client
                .call_manager("inspect_snapshot", json!({ "snapshot_id": target }))
                .await
            {
                return Ok(v);
            }
            if let Ok(v) = client
                .call_manager("inspect_volume", json!({ "name": target }))
                .await
            {
                return Ok(v);
            }
            bail!("no vm, image, snapshot, or volume found with id/name '{target}'")
        }
    }
}

pub async fn handle_tunnel(client: &NaiClient, args: TunnelArgs) -> Result<()> {
    let run_dir = client.data_dir().join("run").join(&args.vm);
    let dial_sock = default_dial_sock_path(&run_dir, &args.vm);
    let (addr, handle) = run_local_tunnel(args.listen, dial_sock, args.guest_port).await?;
    eprintln!(
        "Tunnel listening on {addr} -> {}:{}",
        args.vm, args.guest_port
    );
    handle.await?;
    Ok(())
}
