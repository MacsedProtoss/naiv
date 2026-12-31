use crate::client::{percent_encode, NaiClient};
use crate::output::{format_mib, format_profile, format_vm_state, render_vms, OutputCtx};
use anyhow::{bail, Result};
use clap::{Args, ValueEnum};
use futures_util::{SinkExt, StreamExt};
use nai_protocol::{VmRecord, VmState};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use tabled::Tabled;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message as WsMessage;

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
    /// Total seconds for graceful shutdown, including VMM exit, before SIGKILL.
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
    /// Remove anonymous volumes associated with the VM (matching `docker rm -v`; named volumes are kept).
    #[arg(short = 'v', long = "volumes")]
    pub volumes: bool,
}

#[derive(Args, Debug)]
pub struct LogsArgs {
    /// Target VM ID.
    pub vm: String,
    /// Read the guest serial console or this VM's VMM process output.
    #[arg(long, value_parser = ["serial", "vmm"], default_value = "serial")]
    pub source: String,
    /// Follow log output until Ctrl-C or VM deletion.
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

#[derive(Debug, Clone, Default, Deserialize)]
struct ClusterVmPlacement {
    #[serde(default)]
    vm_id: String,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    state: String,
    #[serde(default, alias = "image_id")]
    image: Option<String>,
    #[serde(default, alias = "cpus")]
    vcpus: u32,
    #[serde(default, alias = "memory_mib")]
    memory_mb: u64,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    gui_enabled: bool,
    #[serde(default)]
    workload_kind: String,
}

impl ClusterVmPlacement {
    fn resolved_profile(&self) -> String {
        if let Some(ref p) = self.profile {
            let low = p.to_ascii_lowercase();
            if low.contains("gui") {
                return "gui".to_string();
            }
            if low.contains("headless") {
                return "headless".to_string();
            }
            if !low.is_empty() {
                return low;
            }
        }
        if self.gui_enabled {
            "gui".to_string()
        } else {
            "headless".to_string()
        }
    }

    fn resolved_image(&self) -> &str {
        self.image.as_deref().unwrap_or("")
    }
}

#[derive(Tabled)]
struct ClusterVmTableRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "NODE")]
    node: String,
    #[tabled(rename = "STATE")]
    state: String,
    #[tabled(rename = "PROFILE")]
    profile: String,
    #[tabled(rename = "IMAGE")]
    image: String,
    #[tabled(rename = "CPUS")]
    cpus: String,
    #[tabled(rename = "MEMORY")]
    memory: String,
    #[tabled(rename = "WORKLOAD")]
    workload: String,
}

pub async fn handle_ps(client: &NaiClient, args: PsArgs, out: OutputCtx) -> Result<()> {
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

    let raw = client.get_json("/v1/vms").await?;

    // Cluster gateway returns either a scatter-gather JSON array of live `VmRecord` objects with
    // `node_id` injected, or `{ "vms": [VmPlacement, ...] }`.
    let cluster_arr: Option<&Vec<Value>> =
        raw.get("vms").and_then(|v| v.as_array()).or_else(|| {
            raw.as_array().filter(|arr| {
                client.is_remote() || arr.iter().any(|item| item.get("node_id").is_some())
            })
        });
    if let Some(arr) = cluster_arr {
        let mut filtered_raw = Vec::new();
        let mut placements = Vec::new();
        for item in arr {
            let p: ClusterVmPlacement = serde_json::from_value(item.clone()).unwrap_or_default();
            let st = p.state.to_ascii_lowercase();
            if !args.all && !has_status_filter && st != "running" && st != "paused" {
                continue;
            }
            let profile = p.resolved_profile();
            let mut matched = true;
            for (k, v) in &parsed_filters {
                match k.as_str() {
                    "status" | "state" => matched &= st == *v,
                    "node" => matched &= p.node_id.eq_ignore_ascii_case(v),
                    "profile" => matched &= profile == *v || format!("macos-{profile}") == *v,
                    "image" => matched &= p.resolved_image().eq_ignore_ascii_case(v),
                    other => bail!(
                        "unknown --filter key '{other}' (supported: status, node, profile, image)"
                    ),
                }
            }
            if matched {
                filtered_raw.push(item.clone());
                placements.push(p);
            }
        }
        if out.quiet {
            for p in &placements {
                out.print_id(&p.vm_id);
            }
            return Ok(());
        }
        if out.is_json() {
            return out.print_value(&Value::Array(filtered_raw));
        }
        let rows: Vec<ClusterVmTableRow> = placements
            .iter()
            .map(|p| {
                let img = p.resolved_image();
                ClusterVmTableRow {
                    id: p.vm_id.clone(),
                    node: if p.node_id.is_empty() {
                        "-".to_string()
                    } else {
                        p.node_id.clone()
                    },
                    state: if p.state.is_empty() {
                        "-".to_string()
                    } else {
                        p.state.clone()
                    },
                    profile: p.resolved_profile(),
                    image: if img.is_empty() {
                        "-".to_string()
                    } else {
                        img.to_string()
                    },
                    cpus: if p.vcpus > 0 {
                        p.vcpus.to_string()
                    } else {
                        "-".to_string()
                    },
                    memory: if p.memory_mb > 0 {
                        format_mib(p.memory_mb)
                    } else {
                        "-".to_string()
                    },
                    workload: if p.workload_kind.is_empty() {
                        "-".to_string()
                    } else {
                        p.workload_kind.clone()
                    },
                }
            })
            .collect();
        out.print_table(&rows);
        return Ok(());
    }

    let mut vms: Vec<VmRecord> = serde_json::from_value(raw)?;

    if !args.all && !has_status_filter {
        vms.retain(|vm| matches!(vm.state, VmState::Running | VmState::Paused));
    }

    for (k, v) in &parsed_filters {
        match k.as_str() {
            "status" | "state" => vms.retain(|vm| format_vm_state(vm.state) == v),
            "profile" => vms.retain(|vm| {
                let p = format_profile(&vm.devices);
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
        let url = format!("/v1/vms/{}/start", percent_encode(&vm_id));
        match client.post_typed::<VmRecord>(&url, &json!({})).await {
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
        let url = format!("/v1/vms/{}/stop", percent_encode(&vm_id));
        match client
            .post_typed::<VmRecord>(
                &url,
                &json!({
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
        let url = format!("/v1/vms/{}/pause", percent_encode(&vm_id));
        match client.post_typed::<VmRecord>(&url, &json!({})).await {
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
        let url = format!("/v1/vms/{}/resume", percent_encode(&vm_id));
        match client.post_typed::<VmRecord>(&url, &json!({})).await {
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
        let url = format!(
            "/v1/vms/{}?force={}&volumes={}",
            percent_encode(&vm_id),
            args.force,
            args.volumes
        );
        match client.delete_json(&url).await {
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
    let mut params = Vec::new();
    if args.source == "vmm" {
        params.push("source=vmm".to_string());
    }
    if let Some(n) = args.tail {
        params.push(format!("tail={n}"));
    }
    if args.follow {
        params.push("follow=true".to_string());
    }
    let query = if params.is_empty() {
        String::new()
    } else {
        format!("?{}", params.join("&"))
    };
    let url = format!("/v1/vms/{}/logs{query}", percent_encode(&args.vm));

    if !args.follow {
        let (_, bytes) = client.get_bytes(&url).await?;
        let text = String::from_utf8_lossy(&bytes);
        if args.timestamps {
            for line in text.lines() {
                print_log_line(&format!("{line}\n"), true);
            }
        } else {
            print!("{text}");
        }
        return Ok(());
    }

    let mut sse = client.open_sse(&url).await?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            ev = sse.next_event() => {
                match ev? {
                    Some(e) if e.event == "log" => {
                        print_log_line(&format!("{}\n", e.data), args.timestamps);
                    }
                    Some(_) => {}
                    None => break,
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

pub async fn handle_inspect(client: &NaiClient, args: InspectArgs, out: OutputCtx) -> Result<()> {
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

async fn inspect_one(client: &NaiClient, target: &str, kind: Option<InspectType>) -> Result<Value> {
    let enc = percent_encode(target);
    match kind {
        Some(InspectType::Vm) => client.get_json(&format!("/v1/vms/{enc}")).await,
        Some(InspectType::Image) => client.get_json(&format!("/v1/images/{enc}")).await,
        Some(InspectType::Snapshot) => client.get_json(&format!("/v1/snapshots/{enc}")).await,
        Some(InspectType::Volume) => client.get_json(&format!("/v1/volumes/{enc}")).await,
        None => {
            if let Ok(v) = client.get_json(&format!("/v1/vms/{enc}")).await {
                return Ok(v);
            }
            if let Ok(v) = client.get_json(&format!("/v1/images/{enc}")).await {
                return Ok(v);
            }
            if let Ok(v) = client.get_json(&format!("/v1/snapshots/{enc}")).await {
                return Ok(v);
            }
            if let Ok(v) = client.get_json(&format!("/v1/volumes/{enc}")).await {
                return Ok(v);
            }
            bail!("no vm, image, snapshot, or volume found with id/name '{target}'")
        }
    }
}

pub async fn handle_tunnel(client: &NaiClient, args: TunnelArgs) -> Result<()> {
    // Verify VM exists & is running first via `~/.nai/nai.sock`.
    let _ = crate::cmd::exec::resolve_running_vm(client, &args.vm).await?;
    let listener = TcpListener::bind(args.listen).await?;
    let addr = listener.local_addr()?;
    let via = client
        .endpoint_url()
        .map(str::to_string)
        .unwrap_or_else(|| client.api_sock().display().to_string());
    eprintln!(
        "Tunnel listening on {addr} -> {}:{} (via {via})",
        args.vm, args.guest_port,
    );

    let ws_path = format!(
        "/v1/vms/{}/tunnel?port={}",
        percent_encode(&args.vm),
        args.guest_port
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            accepted = listener.accept() => {
                let (tcp, _) = accepted?;
                let cli = client.clone();
                let path = ws_path.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = cli.open_ws(&path).await else {
                        return;
                    };
                    let (mut tcp_r, mut tcp_w) = tcp.into_split();
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        tokio::select! {
                            n = tcp_r.read(&mut buf) => {
                                match n {
                                    Ok(0) | Err(_) => {
                                        let _ = ws.send(WsMessage::Close(Some(CloseFrame {
                                            code: CloseCode::Normal,
                                            reason: "tcp eof".into(),
                                        }))).await;
                                        break;
                                    }
                                    Ok(k) => {
                                        if ws.send(WsMessage::Binary(buf[..k].to_vec().into())).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            msg = ws.next() => {
                                match msg {
                                    Some(Ok(WsMessage::Binary(data))) => {
                                        if tcp_w.write_all(&data).await.is_err() {
                                            break;
                                        }
                                    }
                                    Some(Ok(WsMessage::Ping(p))) => {
                                        let _ = ws.send(WsMessage::Pong(p)).await;
                                    }
                                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => {
                                        let _ = tcp_w.shutdown().await;
                                        break;
                                    }
                                    Some(Ok(_)) => {}
                                }
                            }
                        }
                    }
                });
            }
        }
    }
    Ok(())
}
