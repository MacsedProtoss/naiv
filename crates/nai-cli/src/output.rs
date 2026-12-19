use anyhow::Result;
use clap::ValueEnum;
use nai_protocol::{
    GcReport, ImageRecord, MachineProfile, PortMapping, SnapshotCommitMode, SnapshotManifest,
    VmRecord, VmState,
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
    #[tabled(rename = "VIRTUAL")]
    virtual_size: String,
    #[tabled(rename = "OCI REF")]
    oci_ref: String,
    #[tabled(rename = "CREATED")]
    created: String,
}

pub fn render_images(out: OutputCtx, images: &[ImageRecord]) -> Result<()> {
    if out.quiet {
        for img in images {
            out.print_id(&img.name);
        }
        return Ok(());
    }
    if out.is_json() {
        return out.print_json(&images);
    }
    let rows: Vec<ImageTableRow> = images
        .iter()
        .map(|img| {
            let is_lazy = img
                .layers
                .iter()
                .any(|p| p.to_string_lossy().contains("lazy") || p.extension().is_some_and(|e| e == "json"));
            let mode = if is_lazy { "lazy" } else { "full" };
            let layer_count = if img.layers.is_empty() { 1 } else { img.layers.len() };
            ImageTableRow {
                name: img.name.clone(),
                mode: mode.to_string(),
                layers: layer_count,
                virtual_size: format_bytes(img.virtual_size),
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
    #[tabled(rename = "MEMORY")]
    memory: String,
    #[tabled(rename = "CREATED")]
    created: String,
}

pub fn render_snapshots(out: OutputCtx, snaps: &[SnapshotManifest]) -> Result<()> {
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
            memory: format_bytes(s.memory_bytes),
            created: format_age_ms(s.created_at_unix_ms),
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
