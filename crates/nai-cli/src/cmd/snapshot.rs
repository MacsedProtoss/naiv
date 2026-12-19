use crate::client::NaiClient;
use crate::output::{render_gc_report, render_snapshots, OutputCtx};
use crate::parse::generate_id;
use anyhow::{bail, Result};
use clap::Subcommand;
use nai_protocol::{GcReport, SnapshotManifest};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum SnapshotCmd {
    /// Take a live memory + disk + GPU snapshot of a running VM.
    Create {
        /// Running VM ID.
        vm_id: String,
        /// Optional snapshot name/ID (auto-generated if omitted).
        name: Option<String>,
        /// Commit mode: `sealed` (fast local hot-fork) or `committed` (SHA-256 + F_FULLFSYNC).
        #[arg(long, default_value = "sealed")]
        mode: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// List published snapshots.
    #[command(visible_alias = "list")]
    Ls {
        /// Filter snapshots associated with a specific VM (reserved / substring match on id).
        #[arg(long)]
        vm: Option<String>,
    },
    /// Inspect detailed metadata and lease state of a snapshot.
    Inspect { snapshot_id: String },
    /// Remove one or more unleased snapshots.
    #[command(visible_alias = "delete")]
    Rm {
        #[arg(required = true)]
        snapshots: Vec<String>,
        /// Remove even if referenced by stopped VM records (never deletes live leased snapshots).
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Reclaim incomplete or unleased orphan snapshots.
    Prune {
        /// Report what would be reclaimed without deleting.
        #[arg(long)]
        dry_run: bool,
    },
}

pub async fn handle(client: &NaiClient, sub: SnapshotCmd, out: OutputCtx) -> Result<()> {
    match sub {
        SnapshotCmd::Create {
            vm_id,
            name,
            mode,
            ctrl_sock,
        } => {
            let snapshot_id = name.unwrap_or_else(|| generate_id("snap"));
            let val = client
                .call_vmm(
                    &vm_id,
                    ctrl_sock.as_deref(),
                    "snapshot",
                    json!({ "snapshot_id": snapshot_id, "mode": mode }),
                )
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&snapshot_id);
            } else {
                out.print_value(&val)?;
            }
            Ok(())
        }
        SnapshotCmd::Ls { vm } => {
            let mut snaps: Vec<SnapshotManifest> = client
                .call_manager_typed("list_snapshots", json!({}))
                .await?;
            if let Some(ref vm_filter) = vm {
                snaps.retain(|s| s.snapshot_id.contains(vm_filter) || s.name.contains(vm_filter));
            }
            render_snapshots(out, &snaps)
        }
        SnapshotCmd::Inspect { snapshot_id } => {
            let val = client
                .call_manager("inspect_snapshot", json!({ "snapshot_id": snapshot_id }))
                .await?;
            out.print_value(&val)
        }
        SnapshotCmd::Rm { snapshots, force } => {
            let mut results: Vec<Value> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for snap_id in snapshots {
                match client
                    .call_manager(
                        "delete_snapshot",
                        json!({ "snapshot_id": snap_id, "force": force }),
                    )
                    .await
                {
                    Ok(v) => {
                        if !out.is_json() {
                            out.print_id(&snap_id);
                        }
                        results.push(v);
                    }
                    Err(e) => errors.push(format!("{snap_id}: {e}")),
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
        SnapshotCmd::Prune { dry_run } => {
            let report: GcReport = client
                .call_manager_typed("gc_snapshots", json!({ "dry_run": dry_run }))
                .await?;
            render_gc_report(out, &report)
        }
    }
}
