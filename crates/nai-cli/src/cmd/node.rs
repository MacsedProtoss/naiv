use crate::client::{percent_encode, NaiClient};
use crate::output::OutputCtx;
use anyhow::Result;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tabled::Tabled;

#[derive(Subcommand, Debug)]
pub enum NodeCmd {
    /// List registered Mac nodes in the cluster with capacity, UMA pressure, and tunnel status.
    #[command(visible_alias = "list")]
    Ls {
        /// Filter by region (case-insensitive exact match).
        #[arg(long)]
        region: Option<String>,
        /// Filter by node state (`ready`, `draining`, `not_ready`).
        #[arg(long)]
        state: Option<String>,
    },
    /// Inspect detailed JSON metadata, cached layers, snapshots, and VMs on a cluster node.
    Inspect {
        /// Cluster node ID.
        node_id: String,
    },
    /// Mark a cluster node as draining (no new VMs scheduled; existing VMs keep running).
    Drain {
        /// Cluster node ID.
        node_id: String,
    },
    /// Clear drain flag so a cluster node accepts new VM placements again.
    Undrain {
        /// Cluster node ID.
        node_id: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NodeCapacityView {
    #[serde(default)]
    total_vcpus: usize,
    #[serde(default)]
    used_vcpus: usize,
    #[serde(default)]
    total_memory_mb: usize,
    #[serde(default)]
    free_memory_mb: usize,
    #[serde(default)]
    memory_pressure: String,
    #[serde(default)]
    max_vms: usize,
    #[serde(default)]
    running_vms: usize,
    #[serde(default)]
    storaged_used_gb: Option<f64>,
    #[serde(default)]
    storaged_cap_gb: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ClusterNodeView {
    #[serde(default, alias = "node_id")]
    id: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    dc: String,
    #[serde(default)]
    transport: String,
    #[serde(default)]
    tunnel_connected: bool,
    #[serde(default)]
    capacity: NodeCapacityView,
}

#[derive(Tabled)]
struct NodeTableRow {
    #[tabled(rename = "NODE")]
    node: String,
    #[tabled(rename = "STATE")]
    state: String,
    #[tabled(rename = "LOCATION")]
    location: String,
    #[tabled(rename = "TRANSPORT")]
    transport: String,
    #[tabled(rename = "VMS")]
    vms: String,
    #[tabled(rename = "CPU")]
    cpu: String,
    #[tabled(rename = "RAM FREE")]
    ram_free: String,
    #[tabled(rename = "PRESSURE")]
    pressure: String,
    #[tabled(rename = "STORAGED")]
    storaged: String,
}

pub async fn handle(client: &NaiClient, sub: NodeCmd, out: OutputCtx) -> Result<()> {
    match sub {
        NodeCmd::Ls { region, state } => {
            let raw = client.get_json("/v1/nodes").await?;
            let nodes_val = match &raw {
                Value::Array(arr) => arr.clone(),
                Value::Object(map) => map
                    .get("nodes")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
                _ => Vec::new(),
            };

            let mut filtered_raw = Vec::new();
            let mut parsed = Vec::new();
            for item in nodes_val {
                let view: ClusterNodeView = serde_json::from_value(item.clone()).unwrap_or_default();
                if let Some(ref r) = region {
                    if !view.region.eq_ignore_ascii_case(r) {
                        continue;
                    }
                }
                if let Some(ref s) = state {
                    if !view.state.eq_ignore_ascii_case(s) {
                        continue;
                    }
                }
                filtered_raw.push(item);
                parsed.push(view);
            }

            if out.quiet {
                for n in &parsed {
                    out.print_id(&n.id);
                }
                return Ok(());
            }
            if out.is_json() {
                return out.print_value(&Value::Array(filtered_raw));
            }

            let rows: Vec<NodeTableRow> = parsed
                .iter()
                .map(|n| {
                    let location = match (n.region.is_empty(), n.dc.is_empty()) {
                        (true, true) => "-".to_string(),
                        (false, true) => n.region.clone(),
                        (true, false) => n.dc.clone(),
                        (false, false) => format!("{}/{}", n.region, n.dc),
                    };
                    let transport = if n.transport == "reverse-tunnel" {
                        if n.tunnel_connected {
                            "tunnel(up)".to_string()
                        } else {
                            "tunnel(down)".to_string()
                        }
                    } else if n.transport.is_empty() {
                        "-".to_string()
                    } else {
                        n.transport.clone()
                    };
                    let vms = if n.capacity.max_vms > 0 {
                        format!("{}/{}", n.capacity.running_vms, n.capacity.max_vms)
                    } else {
                        format!("{}", n.capacity.running_vms)
                    };
                    let cpu = format!("{}/{}", n.capacity.used_vcpus, n.capacity.total_vcpus);
                    let ram_free = format!(
                        "{:.1}/{:.1}G",
                        (n.capacity.free_memory_mb as f64) / 1024.0,
                        (n.capacity.total_memory_mb as f64) / 1024.0
                    );
                    let pressure = if n.capacity.memory_pressure.is_empty() {
                        "-".to_string()
                    } else {
                        n.capacity.memory_pressure.clone()
                    };
                    let storaged = match n.capacity.storaged_cap_gb {
                        Some(cap) if cap > 0.0 => {
                            let used = n.capacity.storaged_used_gb.unwrap_or(0.0);
                            format!("{used:.1}/{cap:.0}G")
                        }
                        _ => "-".to_string(),
                    };
                    NodeTableRow {
                        node: n.id.clone(),
                        state: n.state.clone(),
                        location,
                        transport,
                        vms,
                        cpu,
                        ram_free,
                        pressure,
                        storaged,
                    }
                })
                .collect();
            out.print_table(&rows);
            Ok(())
        }
        NodeCmd::Inspect { node_id } => {
            let url = format!("/v1/nodes/{}", percent_encode(&node_id));
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        NodeCmd::Drain { node_id } => {
            let url = format!("/v1/nodes/{}/drain", percent_encode(&node_id));
            let val = client.post_json(&url, &json!({ "draining": true })).await?;
            if out.quiet || !out.is_json() {
                out.print_id(&node_id);
            } else {
                out.print_value(&val)?;
            }
            Ok(())
        }
        NodeCmd::Undrain { node_id } => {
            let url = format!("/v1/nodes/{}/drain", percent_encode(&node_id));
            let val = client.post_json(&url, &json!({ "draining": false })).await?;
            if out.quiet || !out.is_json() {
                out.print_id(&node_id);
            } else {
                out.print_value(&val)?;
            }
            Ok(())
        }
    }
}
