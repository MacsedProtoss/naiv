//! `naiv context`: Manage persistent remote cluster endpoints, tokens, TLS options, and default
//! placement hints stored in `<data_dir>/config.json` (mode `0600`), coexisting cleanly with OCI
//! registry credentials managed by `naiv login` / `naiv logout`.

use crate::client::RemoteEndpoint;
use crate::output::OutputCtx;
use crate::parse::absolutize_path;
use anyhow::{anyhow, bail, Result};
use clap::{Args, Subcommand};
use nai_oci::{load_nai_config, save_nai_config, ClusterContext};
use serde_json::json;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tabled::Tabled;

#[derive(Subcommand, Debug)]
pub enum ContextCmd {
    /// Save or update a named remote cluster context in `<data_dir>/config.json`.
    Set(ContextSetArgs),
    /// Switch the active default context (pass `local` to switch back to local `nai.sock`).
    Use {
        /// Saved context name, or `local`.
        name: String,
    },
    /// List all saved cluster contexts and show which one is active.
    #[command(visible_alias = "list")]
    Ls,
    /// Show the resolved effective connection target (CLI flags > env > active context > local).
    #[command(visible_alias = "current")]
    Show,
    /// Remove one or more saved cluster contexts.
    #[command(visible_alias = "delete")]
    Rm {
        /// Context name(s) to remove.
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Args, Debug)]
pub struct ContextSetArgs {
    /// Context name (e.g. `prod`, `dev-box`; `[A-Za-z0-9._-]`, cannot be `local`).
    pub name: String,
    /// Remote `nai-gateway` endpoint URL (`http://...` or `https://...`).
    pub endpoint: String,
    /// Bearer / API authentication token for this cluster.
    #[arg(long)]
    pub token: Option<String>,
    /// Read the cluster authentication token from STDIN (trimmed of trailing newline).
    #[arg(long, conflicts_with = "token")]
    pub token_stdin: bool,
    /// Remove any previously saved token from this context.
    #[arg(long, conflicts_with_all = ["token", "token_stdin"])]
    pub clear_token: bool,
    /// Optional custom PEM CA certificate bundle path for `https://` endpoints.
    #[arg(long = "ca-cert", conflicts_with = "clear_ca_cert")]
    pub ca_cert: Option<PathBuf>,
    /// Remove any previously saved custom CA certificate bundle path from this context.
    #[arg(long = "clear-ca-cert", conflicts_with = "ca_cert")]
    pub clear_ca_cert: bool,
    /// Skip TLS certificate verification for self-signed `https://` gateways (unsafe).
    #[arg(long = "insecure-tls", conflicts_with = "no_insecure_tls")]
    pub insecure_tls: bool,
    /// Re-enable strict TLS certificate verification on an existing context.
    #[arg(long = "no-insecure-tls", conflicts_with = "insecure_tls")]
    pub no_insecure_tls: bool,
    /// Optional default preferred cluster region (`X-Nai-Prefer-Region`; pass `""` to clear).
    #[arg(long)]
    pub region: Option<String>,
    /// Optional default preferred cluster datacenter (`X-Nai-Prefer-DC`; pass `""` to clear).
    #[arg(long)]
    pub dc: Option<String>,
    /// Activate this context immediately (enabled automatically if no active context exists).
    #[arg(long = "use", conflicts_with = "no_use")]
    pub activate: bool,
    /// Save without switching `current_cluster` even when no context is active yet.
    #[arg(long = "no-use", conflicts_with = "activate")]
    pub no_use: bool,
}

#[derive(Clone, Debug)]
pub enum ResolvedConnection {
    Local {
        socket: Option<PathBuf>,
        source: String,
    },
    Remote {
        endpoint: RemoteEndpoint,
        context_name: Option<String>,
        source: String,
    },
}

impl ResolvedConnection {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }

    #[allow(dead_code)]
    pub fn remote_endpoint(&self) -> Option<&RemoteEndpoint> {
        match self {
            Self::Remote { endpoint, .. } => Some(endpoint),
            Self::Local { .. } => None,
        }
    }
}

fn validate_context_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("context name cannot be empty");
    }
    if name.eq_ignore_ascii_case("local") {
        bail!("'local' is reserved for the local macOS `nai.sock` daemon");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("invalid context name '{name}' (allowed characters: [A-Za-z0-9._-])");
    }
    Ok(())
}

fn env_truthy(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Resolve the effective control-plane target using deterministic precedence:
/// 1. Explicit `--endpoint` / `NAI_ENDPOINT`
/// 2. Explicit `--context` / `NAI_CONTEXT` (`local` forces local UDS; otherwise looks up `config.json`)
/// 3. Explicit `--socket` / `NAI_SOCKET`
/// 4. Active `current_cluster` in `<data_dir>/config.json`
/// 5. Local default `<data_dir>/nai.sock`
#[allow(clippy::too_many_arguments)]
pub fn resolve_connection(
    data_dir: &Path,
    cli_endpoint: Option<&str>,
    cli_context: Option<&str>,
    cli_token: Option<&str>,
    cli_ca_cert: Option<&Path>,
    cli_insecure_tls: bool,
    cli_socket: Option<&Path>,
) -> Result<ResolvedConnection> {
    let override_token = cli_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_non_empty("NAI_API_TOKEN"))
        .or_else(|| env_non_empty("NAI_API_KEY"));
    let override_ca = cli_ca_cert
        .map(Path::to_path_buf)
        .or_else(|| env_non_empty("NAI_CA_CERT").map(PathBuf::from));
    let override_insecure = cli_insecure_tls || env_truthy("NAI_INSECURE_TLS");

    // 1. Explicit `--endpoint` / `NAI_ENDPOINT`
    if let Some(raw_ep) = cli_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        let ep = RemoteEndpoint::parse(raw_ep, override_token)?
            .with_tls_options(override_ca, override_insecure);
        return Ok(ResolvedConnection::Remote {
            endpoint: ep,
            context_name: None,
            source: "flag/env (--endpoint / NAI_ENDPOINT)".to_string(),
        });
    }

    // 2. Explicit `--context` / `NAI_CONTEXT`
    if let Some(ctx_name) = cli_context.map(str::trim).filter(|s| !s.is_empty()) {
        if ctx_name.eq_ignore_ascii_case("local") {
            return Ok(ResolvedConnection::Local {
                socket: cli_socket.map(Path::to_path_buf),
                source: "flag/env (--context local)".to_string(),
            });
        }
        let cfg = load_nai_config(data_dir)?;
        let ctx = cfg.clusters.get(ctx_name).ok_or_else(|| {
            anyhow!(
                "unknown cluster context '{ctx_name}' (run `naiv context ls` or `naiv context set {ctx_name} <url>`)"
            )
        })?;
        let ep = build_endpoint_from_context(ctx, override_token, override_ca, override_insecure)?;
        return Ok(ResolvedConnection::Remote {
            endpoint: ep,
            context_name: Some(ctx_name.to_string()),
            source: format!("context:{ctx_name} (--context / NAI_CONTEXT)"),
        });
    }

    // 3. Explicit `--socket` / `NAI_SOCKET`
    if let Some(sock) = cli_socket {
        return Ok(ResolvedConnection::Local {
            socket: Some(sock.to_path_buf()),
            source: "flag/env (--socket / NAI_SOCKET)".to_string(),
        });
    }
    if let Some(env_sock) = env_non_empty("NAI_SOCKET") {
        return Ok(ResolvedConnection::Local {
            socket: Some(PathBuf::from(env_sock)),
            source: "env (NAI_SOCKET)".to_string(),
        });
    }

    // 4. Persisted `current_cluster` in `<data_dir>/config.json`
    let cfg = load_nai_config(data_dir)?;
    if let Some(ref active_name) = cfg.current_cluster {
        if let Some(ctx) = cfg.clusters.get(active_name) {
            let ep =
                build_endpoint_from_context(ctx, override_token, override_ca, override_insecure)?;
            return Ok(ResolvedConnection::Remote {
                endpoint: ep,
                context_name: Some(active_name.clone()),
                source: format!("config.json (current_cluster={active_name})"),
            });
        }
    }

    // 5. Local default `<data_dir>/nai.sock`
    Ok(ResolvedConnection::Local {
        socket: None,
        source: "default (local nai.sock)".to_string(),
    })
}

fn build_endpoint_from_context(
    ctx: &ClusterContext,
    override_token: Option<String>,
    override_ca: Option<PathBuf>,
    override_insecure: bool,
) -> Result<RemoteEndpoint> {
    let token = override_token.or_else(|| ctx.token.clone());
    let ca_cert = override_ca.or_else(|| ctx.ca_cert.clone());
    let insecure_tls = override_insecure || ctx.insecure_tls;
    Ok(RemoteEndpoint::parse(&ctx.endpoint, token)?
        .with_tls_options(ca_cert, insecure_tls)
        .with_placement_defaults(ctx.region.clone(), ctx.dc.clone()))
}

#[derive(Tabled)]
struct ContextTableRow {
    #[tabled(rename = "ACTIVE")]
    active: String,
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "ENDPOINT")]
    endpoint: String,
    #[tabled(rename = "AUTH")]
    auth: String,
    #[tabled(rename = "TLS")]
    tls: String,
    #[tabled(rename = "PLACEMENT")]
    placement: String,
}

pub fn handle(
    data_dir: &Path,
    resolved: &ResolvedConnection,
    sub: ContextCmd,
    out: OutputCtx,
) -> Result<()> {
    match sub {
        ContextCmd::Set(args) => {
            validate_context_name(&args.name)?;
            // Validate endpoint URL syntax up front.
            let parsed = RemoteEndpoint::parse(&args.endpoint, None)?;
            let mut cfg = load_nai_config(data_dir)?;
            let prev = cfg.clusters.get(&args.name).cloned();

            let token = if args.clear_token {
                None
            } else if args.token_stdin {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                let trimmed = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            } else if let Some(t) = args.token {
                let trimmed = t.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            } else {
                prev.as_ref().and_then(|p| p.token.clone())
            };

            let ca_cert = if args.clear_ca_cert {
                None
            } else if let Some(ref p) = args.ca_cert {
                Some(absolutize_path(p)?)
            } else {
                prev.as_ref().and_then(|p| p.ca_cert.clone())
            };
            // Passing `--no-insecure-tls` or explicitly configuring a `--ca-cert` (without also
            // passing `--insecure-tls`) re-enables strict TLS verification so insecure mode is
            // never silently sticky.
            let insecure_tls = if args.insecure_tls {
                true
            } else if args.no_insecure_tls || args.ca_cert.is_some() {
                false
            } else {
                prev.as_ref().is_some_and(|p| p.insecure_tls)
            };
            let region = match args.region {
                Some(r) if r.trim().is_empty() => None,
                Some(r) => Some(r.trim().to_string()),
                None => prev.as_ref().and_then(|p| p.region.clone()),
            };
            let dc = match args.dc {
                Some(d) if d.trim().is_empty() => None,
                Some(d) => Some(d.trim().to_string()),
                None => prev.as_ref().and_then(|p| p.dc.clone()),
            };

            let entry = ClusterContext {
                endpoint: parsed.raw.clone(),
                token,
                ca_cert,
                insecure_tls,
                region,
                dc,
            };
            let has_token = entry.token.is_some();
            cfg.clusters.insert(args.name.clone(), entry);

            let activated = args.activate || (!args.no_use && cfg.current_cluster.is_none());
            if activated {
                cfg.current_cluster = Some(args.name.clone());
            }
            save_nai_config(data_dir, &cfg)?;

            if out.quiet {
                out.print_id(&args.name);
            } else if out.is_json() {
                out.print_value(&json!({
                    "name": args.name,
                    "endpoint": parsed.raw,
                    "tls": parsed.tls,
                    "has_token": has_token,
                    "active": cfg.current_cluster.as_deref() == Some(args.name.as_str()),
                    "config_path": data_dir.join("config.json"),
                }))?;
            } else {
                let active_note = if cfg.current_cluster.as_deref() == Some(args.name.as_str()) {
                    " (active)"
                } else {
                    ""
                };
                println!(
                    "Saved cluster context '{}' -> {}{active_note}",
                    args.name, parsed.raw
                );
            }
            Ok(())
        }
        ContextCmd::Use { name } => {
            let mut cfg = load_nai_config(data_dir)?;
            if name.eq_ignore_ascii_case("local") {
                cfg.current_cluster = None;
                save_nai_config(data_dir, &cfg)?;
                if out.quiet {
                    out.print_id("local");
                } else if out.is_json() {
                    out.print_value(&json!({ "current_cluster": null, "mode": "local" }))?;
                } else {
                    println!(
                        "Switched active context to 'local' ({})",
                        data_dir.join("nai.sock").display()
                    );
                }
                return Ok(());
            }
            if !cfg.clusters.contains_key(&name) {
                bail!("unknown cluster context '{name}' (run `naiv context ls` to view saved contexts)");
            }
            cfg.current_cluster = Some(name.clone());
            save_nai_config(data_dir, &cfg)?;
            if out.quiet {
                out.print_id(&name);
            } else if out.is_json() {
                out.print_value(&json!({ "current_cluster": name, "mode": "cluster" }))?;
            } else {
                let ep = &cfg.clusters[&name].endpoint;
                println!("Switched active cluster context to '{name}' ({ep})");
            }
            Ok(())
        }
        ContextCmd::Ls => {
            let cfg = load_nai_config(data_dir)?;
            let active = cfg.current_cluster.as_deref();

            if out.quiet {
                for name in cfg.clusters.keys() {
                    out.print_id(name);
                }
                return Ok(());
            }
            if out.is_json() {
                let items: Vec<_> = cfg
                    .clusters
                    .iter()
                    .map(|(name, ctx)| {
                        json!({
                            "name": name,
                            "active": active == Some(name.as_str()),
                            "endpoint": ctx.endpoint,
                            "has_token": ctx.token.is_some(),
                            "ca_cert": ctx.ca_cert,
                            "insecure_tls": ctx.insecure_tls,
                            "region": ctx.region,
                            "dc": ctx.dc,
                        })
                    })
                    .collect();
                return out.print_value(&json!({
                    "current_cluster": cfg.current_cluster,
                    "contexts": items,
                }));
            }

            let mut rows = Vec::new();
            #[cfg(target_os = "macos")]
            rows.push(ContextTableRow {
                active: if active.is_none() {
                    "*".into()
                } else {
                    String::new()
                },
                name: "local".into(),
                endpoint: data_dir.join("nai.sock").display().to_string(),
                auth: "-".into(),
                tls: "uds".into(),
                placement: "-".into(),
            });

            for (name, ctx) in &cfg.clusters {
                let tls_str = if ctx.endpoint.starts_with("https://") {
                    if ctx.insecure_tls {
                        "https(insecure)"
                    } else if ctx.ca_cert.is_some() {
                        "https(ca)"
                    } else {
                        "https"
                    }
                } else {
                    "http"
                };
                let placement = match (&ctx.region, &ctx.dc) {
                    (Some(r), Some(d)) => format!("{r}/{d}"),
                    (Some(r), None) => r.clone(),
                    (None, Some(d)) => d.clone(),
                    (None, None) => "-".into(),
                };
                rows.push(ContextTableRow {
                    active: if active == Some(name.as_str()) {
                        "*".into()
                    } else {
                        String::new()
                    },
                    name: name.clone(),
                    endpoint: ctx.endpoint.clone(),
                    auth: if ctx.token.is_some() {
                        "bearer".into()
                    } else {
                        "-".into()
                    },
                    tls: tls_str.into(),
                    placement,
                });
            }
            out.print_table(&rows);
            Ok(())
        }
        ContextCmd::Show => match resolved {
            ResolvedConnection::Remote {
                endpoint,
                context_name,
                source,
            } => {
                let payload = json!({
                    "mode": "cluster",
                    "context": context_name,
                    "source": source,
                    "endpoint": endpoint.raw,
                    "tls": endpoint.tls,
                    "has_token": endpoint.token.is_some(),
                    "ca_cert": endpoint.ca_cert,
                    "insecure_tls": endpoint.insecure_tls,
                    "default_region": endpoint.default_region,
                    "default_dc": endpoint.default_dc,
                });
                if out.quiet {
                    out.print_id(context_name.as_deref().unwrap_or(&endpoint.raw));
                } else if out.is_json() {
                    out.print_value(&payload)?;
                } else {
                    println!("Mode      : cluster");
                    if let Some(name) = context_name {
                        println!("Context   : {name}");
                    }
                    println!("Source    : {source}");
                    println!("Endpoint  : {}", endpoint.raw);
                    println!(
                        "TLS       : {}",
                        if !endpoint.tls {
                            "none (http)"
                        } else if endpoint.insecure_tls {
                            "https (INSECURE skip-verify)"
                        } else {
                            "https (verified)"
                        }
                    );
                    println!(
                        "Auth      : {}",
                        if endpoint.token.is_some() {
                            "configured (redacted)"
                        } else {
                            "none"
                        }
                    );
                    if let Some(ref ca) = endpoint.ca_cert {
                        println!("CA Cert   : {}", ca.display());
                    }
                    if endpoint.default_region.is_some() || endpoint.default_dc.is_some() {
                        println!(
                            "Placement : region={}, dc={}",
                            endpoint.default_region.as_deref().unwrap_or("-"),
                            endpoint.default_dc.as_deref().unwrap_or("-"),
                        );
                    }
                }
                Ok(())
            }
            ResolvedConnection::Local { socket, source } => {
                let sock_path = socket.clone().unwrap_or_else(|| data_dir.join("nai.sock"));
                let payload = json!({
                    "mode": "local",
                    "context": "local",
                    "source": source,
                    "socket": sock_path,
                });
                if out.quiet {
                    out.print_id("local");
                } else if out.is_json() {
                    out.print_value(&payload)?;
                } else {
                    println!("Mode      : local");
                    println!("Source    : {source}");
                    println!("Socket    : {}", sock_path.display());
                }
                Ok(())
            }
        },
        ContextCmd::Rm { names } => {
            let mut cfg = load_nai_config(data_dir)?;
            let mut removed = Vec::new();
            let mut errors = Vec::new();
            for name in names {
                if name.eq_ignore_ascii_case("local") {
                    errors.push("cannot remove built-in 'local' context".to_string());
                    continue;
                }
                if cfg.clusters.remove(&name).is_some() {
                    if cfg.current_cluster.as_deref() == Some(name.as_str()) {
                        cfg.current_cluster = None;
                    }
                    removed.push(name);
                } else {
                    errors.push(format!("unknown context '{name}'"));
                }
            }
            if !removed.is_empty() {
                save_nai_config(data_dir, &cfg)?;
            }
            if out.is_json() {
                out.print_value(&json!({ "removed": removed }))?;
            } else {
                for r in &removed {
                    out.print_id(r);
                }
            }
            if !errors.is_empty() {
                bail!("{}", errors.join("; "));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_oci::AuthEntry;

    #[test]
    fn context_persistence_coexists_with_oci_auth_and_precedence_holds() {
        let tmp = tempfile::tempdir().unwrap();

        // Seed existing OCI registry auth to ensure `naiv context` never clobbers `auths`!
        let mut init_cfg = load_nai_config(tmp.path()).unwrap();
        init_cfg.default_registry = Some("registry.example.com".into());
        init_cfg.auths.insert(
            "registry.example.com".into(),
            AuthEntry {
                username: Some("alice".into()),
                password: Some("secret".into()),
                ..Default::default()
            },
        );
        save_nai_config(tmp.path(), &init_cfg).unwrap();

        let initial_conn =
            resolve_connection(tmp.path(), None, None, None, None, false, None).unwrap();
        assert!(!initial_conn.is_remote());

        let out = OutputCtx {
            mode: crate::output::OutputMode::Json,
            quiet: true,
        };
        handle(
            tmp.path(),
            &initial_conn,
            ContextCmd::Set(ContextSetArgs {
                name: "prod".into(),
                endpoint: "https://gw.internal:8443/cluster".into(),
                token: Some("tok-prod".into()),
                token_stdin: false,
                clear_token: false,
                ca_cert: None,
                clear_ca_cert: false,
                insecure_tls: true,
                no_insecure_tls: false,
                region: Some("sg".into()),
                dc: Some("dc1".into()),
                activate: false,
                no_use: false,
            }),
            out,
        )
        .unwrap();
        assert!(load_nai_config(tmp.path()).unwrap().clusters["prod"].insecure_tls);

        // Configuring `--ca-cert` without `--insecure-tls` automatically resets `insecure_tls = false`.
        let fake_ca = tmp.path().join("corp-ca.pem");
        std::fs::write(&fake_ca, "dummy").unwrap();
        handle(
            tmp.path(),
            &initial_conn,
            ContextCmd::Set(ContextSetArgs {
                name: "prod".into(),
                endpoint: "https://gw.internal:8443/cluster".into(),
                token: None,
                token_stdin: false,
                clear_token: false,
                ca_cert: Some(fake_ca.clone()),
                clear_ca_cert: false,
                insecure_tls: false,
                no_insecure_tls: false,
                region: None,
                dc: None,
                activate: false,
                no_use: false,
            }),
            out,
        )
        .unwrap();
        let after_ca = load_nai_config(tmp.path()).unwrap();
        assert!(!after_ca.clusters["prod"].insecure_tls);
        assert!(after_ca.clusters["prod"].ca_cert.is_some());
        assert_eq!(after_ca.clusters["prod"].token.as_deref(), Some("tok-prod"));

        // `--clear-ca-cert` and `--region ""` / `--dc ""` clear previously saved fields cleanly.
        handle(
            tmp.path(),
            &initial_conn,
            ContextCmd::Set(ContextSetArgs {
                name: "prod".into(),
                endpoint: "https://gw.internal:8443/cluster".into(),
                token: None,
                token_stdin: false,
                clear_token: false,
                ca_cert: None,
                clear_ca_cert: true,
                insecure_tls: false,
                no_insecure_tls: true,
                region: Some(String::new()),
                dc: Some(String::new()),
                activate: false,
                no_use: false,
            }),
            out,
        )
        .unwrap();
        let cleared = load_nai_config(tmp.path()).unwrap();
        assert!(cleared.clusters["prod"].ca_cert.is_none());
        assert!(cleared.clusters["prod"].region.is_none());
        assert!(cleared.clusters["prod"].dc.is_none());
        assert!(!cleared.clusters["prod"].insecure_tls);

        // Restore region/dc for the resolution precedence assertions below.
        handle(
            tmp.path(),
            &initial_conn,
            ContextCmd::Set(ContextSetArgs {
                name: "prod".into(),
                endpoint: "https://gw.internal:8443/cluster".into(),
                token: None,
                token_stdin: false,
                clear_token: false,
                ca_cert: None,
                clear_ca_cert: false,
                insecure_tls: false,
                no_insecure_tls: false,
                region: Some("sg".into()),
                dc: Some("dc1".into()),
                activate: false,
                no_use: false,
            }),
            out,
        )
        .unwrap();

        // Verify OCI auths survived untouched and `prod` became active automatically.
        let reloaded = load_nai_config(tmp.path()).unwrap();
        assert_eq!(
            reloaded.default_registry.as_deref(),
            Some("registry.example.com")
        );
        assert_eq!(
            reloaded.auths["registry.example.com"].username.as_deref(),
            Some("alice")
        );
        assert_eq!(reloaded.current_cluster.as_deref(), Some("prod"));

        // Active context resolves automatically without flags.
        let conn = resolve_connection(tmp.path(), None, None, None, None, false, None).unwrap();
        let ep = conn
            .remote_endpoint()
            .expect("expected active remote context");
        assert_eq!(ep.raw, "https://gw.internal:8443/cluster");
        assert!(ep.tls);
        assert_eq!(ep.token.as_deref(), Some("tok-prod"));
        assert_eq!(ep.default_region.as_deref(), Some("sg"));
        assert_eq!(ep.default_dc.as_deref(), Some("dc1"));

        // `--context local` overrides active cluster context for a single invocation.
        let local_override =
            resolve_connection(tmp.path(), None, Some("local"), None, None, false, None).unwrap();
        assert!(!local_override.is_remote());

        // `--endpoint` overrides active cluster context and `--token` overrides token.
        let ep_override = resolve_connection(
            tmp.path(),
            Some("http://127.0.0.1:8080"),
            None,
            Some("tok-override"),
            None,
            false,
            None,
        )
        .unwrap();
        let ep2 = ep_override.remote_endpoint().unwrap();
        assert_eq!(ep2.raw, "http://127.0.0.1:8080");
        assert!(!ep2.tls);
        assert_eq!(ep2.token.as_deref(), Some("tok-override"));

        // Removing active context clears `current_cluster`.
        handle(
            tmp.path(),
            &conn,
            ContextCmd::Rm {
                names: vec!["prod".into()],
            },
            out,
        )
        .unwrap();
        assert!(load_nai_config(tmp.path())
            .unwrap()
            .current_cluster
            .is_none());
    }
}
