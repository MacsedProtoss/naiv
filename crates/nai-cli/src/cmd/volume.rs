use crate::client::{percent_encode, NaiClient};
use crate::output::{format_bytes, render_volumes, OutputCtx, VolumeRecordView};
use crate::parse::{absolutize_path, parse_byte_size};
use anyhow::{bail, Result};
use clap::Subcommand;
use nai_protocol::api::VolumePruneReport;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum VolumeCmd {
    /// Create a managed volume (`dir` virtio-fs by default; `--size` infers `raw`; `--from` / `--from-dir` infers `obd`).
    Create {
        /// Volume name.
        name: String,
        /// Disk capacity for block volumes (`raw`/`obd`), e.g. `10G`, `512M` (implies `--format raw` if `--format` is omitted).
        #[arg(long)]
        size: Option<String>,
        /// Volume format: `dir` (default virtio-fs shared directory), `raw` (sparse APFS disk), or `obd` (OverlayBD COW disk).
        #[arg(long)]
        format: Option<String>,
        /// Attachment mode: `shared`|`ro` for `dir`; `exclusive`|`ro` for local `raw`/`obd`; `cow`|`ro` for remote `--from`.
        #[arg(long)]
        mode: Option<String>,
        /// Remote OverlayBD layer URI(s) (`oci://`, `s3://`, `oss://`, `http(s)://`, repeatable bottom-to-top) for zero-download lazy COW/RO mounting.
        #[arg(long = "from")]
        from: Vec<String>,
        /// Package a local host directory into a pre-populated APFS block volume (`obd` by default, or `raw`) via macOS `hdiutil`.
        #[arg(long = "from-dir", conflicts_with = "from")]
        from_dir: Option<PathBuf>,
        /// Optional metadata labels (`KEY=VALUE`, repeatable).
        #[arg(long = "label")]
        labels: Vec<String>,
        /// Optional custom host path (defaults to `<data-dir>/volumes/<name>[.<ext>]`).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// List managed volumes.
    #[command(visible_alias = "list")]
    Ls {
        /// Filter output (`label=KEY=VALUE`, `label=KEY`, `format=dir|raw|obd`, `dangling=true|false`).
        #[arg(short = 'f', long = "filter")]
        filters: Vec<String>,
    },
    /// Inspect a managed volume.
    Inspect { name: String },
    /// Remove one or more managed volumes.
    #[command(visible_alias = "delete")]
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
        /// Force removal even if referenced by stopped VMs.
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Remove unused managed volumes (anonymous volumes by default; pass `--all` for all unused volumes).
    Prune {
        /// Remove all unused volumes, not just anonymous ones.
        #[arg(short = 'a', long)]
        all: bool,
        /// Show which volumes would be removed without deleting them.
        #[arg(long)]
        dry_run: bool,
        /// Skip confirmation prompt (accepted for Docker CLI compatibility).
        #[arg(short = 'f', long)]
        force: bool,
    },
}

fn parse_label_flags(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in raw {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        } else if !item.trim().is_empty() {
            map.insert(item.trim().to_string(), String::new());
        }
    }
    Ok(map)
}

pub async fn handle(client: &NaiClient, sub: VolumeCmd, out: OutputCtx) -> Result<()> {
    match sub {
        VolumeCmd::Create {
            name,
            size,
            format,
            mode,
            from,
            from_dir,
            labels,
            path,
        } => {
            let size_bytes = match size.as_deref() {
                Some(s) => {
                    let b = parse_byte_size(s)?;
                    if b == 0 || !b.is_multiple_of(512) {
                        bail!("volume size ({b} bytes) must be a non-zero multiple of 512 bytes");
                    }
                    Some(b)
                }
                None => None,
            };
            let abs_path = path.as_deref().map(absolutize_path).transpose()?;
            let abs_from_dir = from_dir.as_deref().map(absolutize_path).transpose()?;
            let parsed_labels = parse_label_flags(&labels)?;
            let mut params = json!({
                "name": name,
                "labels": parsed_labels,
            });
            if let Some(b) = size_bytes {
                params["size_bytes"] = json!(b);
            }
            if let Some(ref f) = format {
                params["format"] = json!(f);
            }
            if let Some(ref m) = mode {
                params["mode"] = json!(m);
            }
            if !from.is_empty() {
                params["remote_layers"] = json!(from);
            }
            if let Some(d) = abs_from_dir {
                params["from_dir"] = json!(d);
            }
            if let Some(p) = abs_path {
                params["path"] = json!(p);
            }
            let rec: VolumeRecordView = client.post_typed("/v1/volumes", &params).await?;
            if out.quiet || !out.is_json() {
                out.print_id(&rec.name);
            } else {
                out.print_json(&rec)?;
            }
            Ok(())
        }
        VolumeCmd::Ls { filters } => {
            let mut vols: Vec<VolumeRecordView> = client.get_typed("/v1/volumes").await?;
            if !filters.is_empty() {
                let mut dangling_set: Option<std::collections::HashSet<String>> = None;
                for raw in &filters {
                    let Some((k, v)) = raw.split_once('=') else {
                        bail!("invalid --filter '{raw}' (expected key=value)");
                    };
                    match k {
                        "format" => {
                            let target = v.to_ascii_lowercase();
                            vols.retain(|vol| vol.format.eq_ignore_ascii_case(&target));
                        }
                        "label" => {
                            if let Some((lk, lv)) = v.split_once('=') {
                                vols.retain(|vol| {
                                    vol.labels.get(lk).map(String::as_str) == Some(lv)
                                });
                            } else {
                                vols.retain(|vol| vol.labels.contains_key(v));
                            }
                        }
                        "dangling" => {
                            let want_dangling = matches!(v, "true" | "1" | "yes");
                            if dangling_set.is_none() {
                                let rep: VolumePruneReport = client
                                    .post_typed(
                                        "/v1/volumes/prune",
                                        &json!({ "all": true, "dry_run": true }),
                                    )
                                    .await?;
                                dangling_set =
                                    Some(rep.volumes_removed.into_iter().collect());
                            }
                            let set = dangling_set.as_ref().unwrap();
                            vols.retain(|vol| set.contains(&vol.name) == want_dangling);
                        }
                        other => bail!(
                            "unknown --filter key '{other}' (supported: label, format, dangling)"
                        ),
                    }
                }
            }
            render_volumes(out, &vols)
        }
        VolumeCmd::Inspect { name } => {
            let url = format!("/v1/volumes/{}", percent_encode(&name));
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        VolumeCmd::Rm { names, force } => {
            let mut results: Vec<Value> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for name in names {
                let url = format!("/v1/volumes/{}?force={}", percent_encode(&name), force);
                match client.delete_json(&url).await {
                    Ok(v) => {
                        if !out.is_json() {
                            out.print_id(&name);
                        }
                        results.push(v);
                    }
                    Err(e) => errors.push(format!("{name}: {e}")),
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
        VolumeCmd::Prune {
            all,
            dry_run,
            force: _,
        } => {
            let report: VolumePruneReport = client
                .post_typed(
                    "/v1/volumes/prune",
                    &json!({ "all": all, "dry_run": dry_run }),
                )
                .await?;
            if out.is_json() {
                out.print_json(&report)?;
            } else if out.quiet {
                for name in &report.volumes_removed {
                    out.print_id(name);
                }
            } else {
                let prefix = if report.dry_run { "[dry-run] " } else { "" };
                if !report.volumes_removed.is_empty() {
                    println!("{prefix}Deleted Volumes:");
                    for name in &report.volumes_removed {
                        println!("{name}");
                    }
                }
                println!(
                    "{prefix}Total reclaimed space: {} ({} volume(s))",
                    format_bytes(report.bytes_reclaimed),
                    report.volumes_removed.len()
                );
            }
            Ok(())
        }
    }
}
