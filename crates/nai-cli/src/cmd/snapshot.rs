use crate::client::{percent_encode, NaiClient};
use crate::output::{
    format_bytes, render_gc_report, render_snapshot_tree, render_snapshots, OutputCtx,
};
use crate::parse::generate_id;
use anyhow::{bail, Result};
use clap::Subcommand;
use nai_protocol::api::{SnapshotSummary, SnapshotTree, TaskAccepted};
use nai_protocol::GcReport;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use tabled::Tabled;

#[derive(Debug, Clone, Default, Deserialize)]
struct ClusterSnapshotSummary {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    committed: bool,
}

#[derive(Tabled)]
struct ClusterSnapshotRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "NODE")]
    node: String,
    #[tabled(rename = "MODE")]
    mode: String,
    #[tabled(rename = "SIZE")]
    size: String,
}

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
        /// Proactively reclaim idle guest memory before pausing vCPUs for snapshot.
        #[arg(long, conflicts_with = "no_reclaim_before_save")]
        reclaim_before_save: bool,
        /// Disable proactive pre-snapshot memory reclaim.
        #[arg(long, conflicts_with = "reclaim_before_save")]
        no_reclaim_before_save: bool,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// List published snapshots.
    #[command(visible_alias = "list")]
    Ls {
        /// Filter snapshots associated with a specific VM (substring match on id/name).
        #[arg(long)]
        vm: Option<String>,
    },
    /// Display snapshot lineage tree (snapshots + forked VMs).
    Tree,
    /// Promote a `sealed` snapshot to `committed` (computes SHA-256 checksums + F_FULLFSYNC).
    Promote {
        snapshot_id: String,
        /// Optional cluster node ID when disambiguating snapshots in remote cluster mode.
        #[arg(long)]
        node: Option<String>,
    },
    /// Inspect detailed metadata and lease state of a snapshot.
    Inspect {
        snapshot_id: String,
        /// Optional cluster node ID when disambiguating snapshots in remote cluster mode.
        #[arg(long)]
        node: Option<String>,
    },
    /// Remove one or more unleased snapshots.
    #[command(visible_alias = "delete")]
    Rm {
        #[arg(required = true)]
        snapshots: Vec<String>,
        /// Remove even if referenced by stopped VM records (never deletes live leased snapshots).
        #[arg(short = 'f', long)]
        force: bool,
        /// Optional cluster node ID when disambiguating snapshots in remote cluster mode.
        #[arg(long)]
        node: Option<String>,
    },
    /// Reclaim incomplete or unleased orphan snapshots.
    Prune {
        /// Report what would be reclaimed without deleting.
        #[arg(long)]
        dry_run: bool,
        /// Optional cluster node ID (omit to prune across all reachable cluster nodes).
        #[arg(long)]
        node: Option<String>,
    },
}

pub async fn handle(client: &NaiClient, sub: SnapshotCmd, out: OutputCtx) -> Result<()> {
    match sub {
        SnapshotCmd::Create {
            vm_id,
            name,
            mode,
            reclaim_before_save,
            no_reclaim_before_save,
            ctrl_sock: _,
        } => {
            let snapshot_id = name.unwrap_or_else(|| generate_id("snap"));
            let url = format!("/v1/vms/{}/snapshots", percent_encode(&vm_id));
            let mut body = json!({ "snapshot_id": snapshot_id, "mode": mode });
            if reclaim_before_save {
                body["reclaim_before_save"] = json!(true);
            } else if no_reclaim_before_save {
                body["reclaim_before_save"] = json!(false);
            }
            let val = client.post_json(&url, &body).await?;
            if out.quiet || !out.is_json() {
                out.print_id(&snapshot_id);
            } else {
                out.print_value(&val)?;
            }
            Ok(())
        }
        SnapshotCmd::Ls { vm } => {
            let raw = client.get_json("/v1/snapshots").await?;
            if let Some(arr) = raw.get("snapshots").and_then(|v| v.as_array()) {
                let mut filtered_raw = Vec::new();
                let mut rows_data = Vec::new();
                for item in arr {
                    let s: ClusterSnapshotSummary =
                        serde_json::from_value(item.clone()).unwrap_or_default();
                    if let Some(ref vm_filter) = vm {
                        if !s.id.contains(vm_filter) && !s.name.contains(vm_filter) {
                            continue;
                        }
                    }
                    filtered_raw.push(item.clone());
                    rows_data.push(s);
                }
                if out.quiet {
                    for s in &rows_data {
                        out.print_id(&s.id);
                    }
                    return Ok(());
                }
                if out.is_json() {
                    return out.print_value(&Value::Array(filtered_raw));
                }
                let rows: Vec<ClusterSnapshotRow> = rows_data
                    .iter()
                    .map(|s| ClusterSnapshotRow {
                        id: s.id.clone(),
                        node: if s.node_id.is_empty() {
                            "-".to_string()
                        } else {
                            s.node_id.clone()
                        },
                        mode: if s.committed {
                            "committed".to_string()
                        } else {
                            "sealed".to_string()
                        },
                        size: format_bytes(s.size_bytes),
                    })
                    .collect();
                out.print_table(&rows);
                return Ok(());
            }

            let mut snaps: Vec<SnapshotSummary> = serde_json::from_value(raw)?;
            if let Some(ref vm_filter) = vm {
                snaps.retain(|s| s.snapshot_id.contains(vm_filter) || s.name.contains(vm_filter));
            }
            render_snapshots(out, &snaps)
        }
        SnapshotCmd::Tree => {
            let tree: SnapshotTree = client.get_typed("/v1/snapshots/tree").await?;
            render_snapshot_tree(out, &tree)
        }
        SnapshotCmd::Promote { snapshot_id, node } => {
            let mut url = format!("/v1/snapshots/{}/promote", percent_encode(&snapshot_id));
            if let Some(ref n) = node {
                url.push_str(&format!("?node_id={}", percent_encode(n)));
            }
            let accepted: TaskAccepted = client.post_typed(&url, &json!({})).await?;
            let task = client
                .wait_for_task(&accepted.task_id, crate::progress::progress_enabled(&out))
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&snapshot_id);
            } else if let Some(ref res) = task.result {
                out.print_value(res)?;
            } else {
                out.print_json(&task)?;
            }
            Ok(())
        }
        SnapshotCmd::Inspect { snapshot_id, node } => {
            let mut url = format!("/v1/snapshots/{}", percent_encode(&snapshot_id));
            if let Some(ref n) = node {
                url.push_str(&format!("?node_id={}", percent_encode(n)));
            }
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        SnapshotCmd::Rm {
            snapshots,
            force,
            node,
        } => {
            let mut results: Vec<Value> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for snap_id in snapshots {
                let mut url = format!(
                    "/v1/snapshots/{}?force={}",
                    percent_encode(&snap_id),
                    force
                );
                if let Some(ref n) = node {
                    url.push_str(&format!("&node_id={}", percent_encode(n)));
                }
                match client.delete_json(&url).await {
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
        SnapshotCmd::Prune { dry_run, node } => {
            let url = match node.as_deref() {
                Some(n) => format!("/v1/snapshots/prune?node_id={}", percent_encode(n)),
                None => "/v1/snapshots/prune".to_string(),
            };
            let report: GcReport = client
                .post_typed(&url, &json!({ "dry_run": dry_run }))
                .await?;
            render_gc_report(out, &report)
        }
    }
}
