use anyhow::Result;
use clap::ValueEnum;
use nai_protocol::api::{ImageDetail, SnapshotSummary, SnapshotTree, TaskInfo, TaskStatus};
use nai_protocol::{
    GcReport, MachineProfile, PortMapping, SnapshotCommitMode, VmRecord, VmState,
};
use serde::Serialize;
use serde_json::Value;
use std::io::IsTerminal;
use tabled::{settings::Style, Table, Tabled};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputMode {
    /// Table when stdout is a TTY, pure JSON when piped or redirected.
    Auto,
    /// Human-readable aligned table.
    Table,
    /// Machine-readable JSON payload (no RPC envelope).
    Json,
}

#[derive(Copy, Clone, Debug)]
pub struct OutputCtx {
    pub mode: OutputMode,
    pub quiet: bool,
}

impl OutputCtx {
    pub fn is_json(&self) -> bool {
        match self.mode {
            OutputMode::Json => true,
            OutputMode::Table => false,
            OutputMode::Auto => !std::io::stdout().is_terminal(),
        }
    }

    /// Print any serializable value as pretty JSON to stdout.
    pub fn print_json<T: Serialize>(&self, value: &T) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }

    /// Print a single ID (used by `-q` or create/start/stop/rm confirmations in table mode).
    pub fn print_id(&self, id: &str) {
        println!("{id}");
    }

    /// Render a list of rows using `tabled` in blank/Docker style, or JSON, or quiet IDs.
    pub fn print_table<T: Tabled>(&self, rows: &[T]) {
        let mut table = Table::new(rows);
        table.with(Style::blank());
        println!("{table}");
    }

    /// Render an arbitrary JSON value: in JSON mode pretty-prints it; in table mode prints either
    /// a compact key-value summary or pretty JSON for complex nested structures.
    pub fn print_value(&self, val: &Value) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(val)?);
        Ok(())
    }
}

#[derive(Tabled)]
struct VmTableRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "STATE")]
    state: String,
    #[tabled(rename = "PROFILE")]
    profile: String,
    #[tabled(rename = "SOURCE")]
    source: String,
    #[tabled(rename = "CPUS")]
    cpus: u32,
    #[tabled(rename = "MEMORY")]
    memory: String,
    #[tabled(rename = "PORTS")]
    ports: String,
    #[tabled(rename = "CREATED")]
    created: String,
}

pub fn render_vms(out: OutputCtx, vms: &[VmRecord]) -> Result<()> {
    if out.quiet {
        for vm in vms {
            out.print_id(&vm.vm_id);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(&vms);
    }
    let rows: Vec<VmTableRow> = vms
        .iter()
        .map(|vm| VmTableRow {
            id: vm.vm_id.clone(),
            state: format_vm_state(vm.state).to_string(),
            profile: format_profile(vm.profile).to_string(),
            source: vm
                .parent_snapshot
                .as_ref()
                .map(|s| format!("snap:{s}"))
                .or_else(|| vm.image_id.clone())
                .unwrap_or_else(|| "-".to_string()),
            cpus: vm.cpus,
            memory: format_mib(vm.memory_mib),
            ports: format_ports(&vm.ports),
            created: format_age_ms(vm.created_at_unix_ms),
        })
        .collect();
    out.print_table(&rows);
    Ok(())
}

#[derive(Tabled)]
struct ImageTableRow {
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "MODE")]
    mode: String,
    #[tabled(rename = "LAYERS")]
    layers: usize,
    #[tabled(rename = "CACHED")]
    cached: String,
    #[tabled(rename = "VIRTUAL")]
    virtual_size: String,
    #[tabled(rename = "OCI REF")]
    oci_ref: String,
    #[tabled(rename = "CREATED")]
    created: String,
}

pub fn render_images(out: OutputCtx, images: &[ImageDetail]) -> Result<()> {
    if out.quiet {
        for img in images {
            out.print_id(&img.image_id);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(&images);
    }
    let rows: Vec<ImageTableRow> = images
        .iter()
        .map(|img| {
            let mode = if img.is_lazy {
                format!("lazy ({:.0}%)", img.cache_ratio * 100.0)
            } else {
                "full".to_string()
            };
            let layer_count = img.layers.len().max(1);
            ImageTableRow {
                name: img.image_id.clone(),
                mode,
                layers: layer_count,
                cached: format_bytes(img.local_cached_bytes),
                virtual_size: format_bytes(img.virtual_size_bytes),
                oci_ref: img
                    .oci_reference
                    .clone()
                    .unwrap_or_else(|| "-".to_string()),
                created: format_age_ms(img.created_at_unix_ms),
            }
        })
        .collect();
    out.print_table(&rows);
    Ok(())
}

#[derive(Tabled)]
struct SnapshotTableRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "MODE")]
    mode: String,
    #[tabled(rename = "PARENT")]
    parent: String,
    #[tabled(rename = "DEPTH")]
    depth: u32,
    #[tabled(rename = "PROFILE")]
    profile: String,
    #[tabled(rename = "SIZE")]
    size: String,
    #[tabled(rename = "LEASED")]
    leased: String,
    #[tabled(rename = "CREATED")]
    created: String,
}

pub fn render_snapshots(out: OutputCtx, snaps: &[SnapshotSummary]) -> Result<()> {
    if out.quiet {
        for s in snaps {
            out.print_id(&s.snapshot_id);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(&snaps);
    }
    let rows: Vec<SnapshotTableRow> = snaps
        .iter()
        .map(|s| SnapshotTableRow {
            id: s.snapshot_id.clone(),
            mode: match s.commit_state {
                SnapshotCommitMode::Sealed => "sealed".to_string(),
                SnapshotCommitMode::Committed => "committed".to_string(),
            },
            parent: s.parent_id.clone().unwrap_or_else(|| "-".to_string()),
            depth: s.layer_depth,
            profile: format_profile(s.profile).to_string(),
            size: format_bytes(s.total_size_bytes),
            leased: if s.leased {
                format!("yes ({})", s.lease_holders.len())
            } else {
                "no".to_string()
            },
            created: format_age_ms(s.created_at_unix_ms),
        })
        .collect();
    out.print_table(&rows);
    Ok(())
}

pub fn render_snapshot_tree(out: OutputCtx, tree: &SnapshotTree) -> Result<()> {
    if out.is_json() {
        return out.print_json(tree);
    }
    if tree.snapshots.is_empty() {
        println!("(no snapshots)");
        return Ok(());
    }
    use std::collections::{HashMap, HashSet};
    let snap_ids: HashSet<&str> = tree
        .snapshots
        .iter()
        .map(|s| s.snapshot_id.as_str())
        .collect();
    let mut children: HashMap<Option<&str>, Vec<&SnapshotSummary>> = HashMap::new();
    for s in &tree.snapshots {
        let key = s
            .parent_id
            .as_deref()
            .filter(|p| snap_ids.contains(p));
        children.entry(key).or_default().push(s);
    }
    let mut vms_by_snap: HashMap<&str, Vec<&nai_protocol::api::SnapshotTreeVmNode>> =
        HashMap::new();
    for vm in &tree.vms {
        vms_by_snap
            .entry(vm.parent_snapshot.as_str())
            .or_default()
            .push(vm);
    }

    fn print_node(
        snap: &SnapshotSummary,
        prefix: &str,
        is_last: bool,
        children: &HashMap<Option<&str>, Vec<&SnapshotSummary>>,
        vms_by_snap: &HashMap<&str, Vec<&nai_protocol::api::SnapshotTreeVmNode>>,
    ) {
        let branch = if is_last { "└── " } else { "├── " };
        let mode = match snap.commit_state {
            SnapshotCommitMode::Sealed => "sealed",
            SnapshotCommitMode::Committed => "committed",
        };
        let leased = if snap.leased { " [leased]" } else { "" };
        println!(
            "{prefix}{branch}{} ({mode}, {}, depth={}){leased}",
            snap.snapshot_id,
            format_bytes(snap.total_size_bytes),
            snap.layer_depth
        );
        let child_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
        let child_snaps = children
            .get(&Some(snap.snapshot_id.as_str()))
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let child_vms = vms_by_snap
            .get(snap.snapshot_id.as_str())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let total = child_snaps.len() + child_vms.len();
        for (i, c) in child_snaps.iter().enumerate() {
            print_node(c, &child_prefix, i + 1 == total, children, vms_by_snap);
        }
        for (j, vm) in child_vms.iter().enumerate() {
            let vbranch = if child_snaps.len() + j + 1 == total {
                "└── "
            } else {
                "├── "
            };
            println!(
                "{child_prefix}{vbranch}vm:{} [{}]",
                vm.vm_id,
                format_vm_state(vm.state)
            );
        }
    }

    let roots = children.get(&None).map(|v| v.as_slice()).unwrap_or(&[]);
    for (i, root) in roots.iter().enumerate() {
        print_node(root, "", i + 1 == roots.len(), &children, &vms_by_snap);
    }
    Ok(())
}

#[derive(Tabled)]
struct TaskTableRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "KIND")]
    kind: String,
    #[tabled(rename = "STATUS")]
    status: String,
    #[tabled(rename = "PROGRESS")]
    progress: String,
    #[tabled(rename = "BYTES")]
    bytes: String,
    #[tabled(rename = "MESSAGE")]
    message: String,
}

pub fn render_tasks(out: OutputCtx, tasks: &[TaskInfo]) -> Result<()> {
    if out.quiet {
        for t in tasks {
            out.print_id(&t.task_id);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(&tasks);
    }
    let rows: Vec<TaskTableRow> = tasks
        .iter()
        .map(|t| {
            let bytes = match (t.bytes_done, t.bytes_total) {
                (Some(done), Some(total)) if total > 0 => {
                    format!("{} / {}", format_bytes(done), format_bytes(total))
                }
                (Some(done), _) => format_bytes(done),
                _ => "-".to_string(),
            };
            TaskTableRow {
                id: t.task_id.clone(),
                kind: format!("{:?}", t.kind).to_ascii_lowercase(),
                status: match t.status {
                    TaskStatus::Queued => "queued",
                    TaskStatus::Running => "running",
                    TaskStatus::Completed => "completed",
                    TaskStatus::Failed => "failed",
                    TaskStatus::Cancelled => "cancelled",
                }
                .to_string(),
                progress: format!("{:.0}%", t.progress * 100.0),
                bytes,
                message: t
                    .error
                    .clone()
                    .or_else(|| t.message.clone())
                    .unwrap_or_else(|| "-".to_string()),
            }
        })
        .collect();
    out.print_table(&rows);
    Ok(())
}

#[derive(Clone, Debug, serde::Deserialize, Serialize)]
pub struct VolumeRecordView {
    pub name: String,
    pub path: std::path::PathBuf,
    pub format: String,
    pub mode: String,
    pub size_bytes: u64,
    pub created_at_unix_ms: u64,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub anonymous: bool,
    #[serde(default)]
    pub remote_layers: Vec<String>,
}

#[derive(Tabled)]
struct VolumeTableRow {
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "FORMAT")]
    format: String,
    #[tabled(rename = "MODE")]
    mode: String,
    #[tabled(rename = "SIZE")]
    size: String,
    #[tabled(rename = "PATH")]
    path: String,
    #[tabled(rename = "CREATED")]
    created: String,
}

pub fn render_volumes(out: OutputCtx, volumes: &[VolumeRecordView]) -> Result<()> {
    if out.quiet {
        for v in volumes {
            out.print_id(&v.name);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(&volumes);
    }
    let rows: Vec<VolumeTableRow> = volumes
        .iter()
        .map(|v| VolumeTableRow {
            name: v.name.clone(),
            format: v.format.clone(),
            mode: v.mode.clone(),
            size: format_bytes(v.size_bytes),
            path: v.path.display().to_string(),
            created: format_age_ms(v.created_at_unix_ms),
        })
        .collect();
    out.print_table(&rows);
    Ok(())
}

#[derive(Tabled)]
struct DfTableRow {
    #[tabled(rename = "TYPE")]
    kind: String,
    #[tabled(rename = "COUNT")]
    count: usize,
    #[tabled(rename = "SIZE")]
    size: String,
    #[tabled(rename = "RECLAIMABLE")]
    reclaimable: String,
}

pub fn render_system_df(out: OutputCtx, val: &Value) -> Result<()> {
    if out.is_json() {
        return out.print_value(val);
    }
    let mut rows = Vec::new();
    if let Some(cats) = val["categories"].as_array() {
        for c in cats {
            rows.push(DfTableRow {
                kind: c["kind"].as_str().unwrap_or("-").to_string(),
                count: c["count"].as_u64().unwrap_or(0) as usize,
                size: format_bytes(c["size_bytes"].as_u64().unwrap_or(0)),
                reclaimable: format_bytes(c["reclaimable_bytes"].as_u64().unwrap_or(0)),
            });
        }
    }
    out.print_table(&rows);
    if let Some(total) = val["total_bytes"].as_u64() {
        println!("\nTotal: {}", format_bytes(total));
    }
    Ok(())
}

pub fn render_gc_report(out: OutputCtx, report: &GcReport) -> Result<()> {
    if out.quiet {
        for id in &report.reclaimed {
            out.print_id(id);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(report);
    }
    let verb = if report.dry_run {
        "Would reclaim"
    } else {
        "Reclaimed"
    };
    println!(
        "{verb} {} snapshot(s) ({}) out of {} scanned (live leased: {}, child-referenced: {}).",
        report.reclaimed.len(),
        format_bytes(report.bytes_reclaimed),
        report.scanned,
        report.live_leased.len(),
        report.referenced_by_child.len()
    );
    for id in &report.reclaimed {
        println!("  - {id}");
    }
    Ok(())
}

pub fn format_vm_state(state: VmState) -> &'static str {
    match state {
        VmState::Created => "created",
        VmState::Running => "running",
        VmState::Paused => "paused",
        VmState::Stopped => "stopped",
        VmState::Failed => "failed",
    }
}

pub fn format_profile(profile: MachineProfile) -> &'static str {
    match profile {
        MachineProfile::MacosHeadless => "headless",
        MachineProfile::MacosGui => "gui",
    }
}

pub fn format_mib(mib: u64) -> String {
    if mib >= 1024 && mib.is_multiple_of(1024) {
        format!("{}G", mib / 1024)
    } else if mib >= 1024 {
        format!("{:.1}G", mib as f64 / 1024.0)
    } else {
        format!("{mib}M")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_ports(ports: &[PortMapping]) -> String {
    if ports.is_empty() {
        return "-".to_string();
    }
    ports
        .iter()
        .map(|p| {
            let hp = if p.host_port == 0 {
                "auto".to_string()
            } else {
                p.host_port.to_string()
            };
            if p.host_ip == "127.0.0.1" {
                format!("{hp}->{}", p.guest_port)
            } else {
                format!("{}:{hp}->{}", p.host_ip, p.guest_port)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn format_age_ms(created_ms: u64) -> String {
    if created_ms == 0 {
        return "-".to_string();
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if now_ms <= created_ms {
        return "just now".to_string();
    }
    let secs = (now_ms - created_ms) / 1000;
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_helpers_produce_readable_strings() {
        assert_eq!(format_mib(4096), "4G");
        assert_eq!(format_mib(512), "512M");
        assert_eq!(format_mib(1536), "1.5G");
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(64 * 1024 * 1024 * 1024), "64.0 GiB");
        assert_eq!(format_ports(&[]), "-");
        let p = vec![
            PortMapping::parse_docker_spec("18080:8080").unwrap(),
            PortMapping::parse_docker_spec("0.0.0.0:9222:9222").unwrap(),
        ];
        assert_eq!(format_ports(&p), "18080->8080, 0.0.0.0:9222->9222");
    }

    #[test]
    fn output_mode_explicit_overrides_tty() {
        let json_ctx = OutputCtx {
            mode: OutputMode::Json,
            quiet: false,
        };
        let table_ctx = OutputCtx {
            mode: OutputMode::Table,
            quiet: false,
        };
        assert!(json_ctx.is_json());
        assert!(!table_ctx.is_json());
    }
}
