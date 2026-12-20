//! Dockerfile frontend powered by the `parse-dockerfile` AST parser (`taiki-e/parse-dockerfile`),
//! lowering parsed BuildKit-compatible AST instructions into a Stage-DAG [`BuildPlan`].

use crate::plan::{
    normalize_posix_path, BaseSource, BindSource, BuildPlan, BuildStage, BuildStep, CacheSharing,
    CopyOp, CopySource, MetaOp, RunCommand, RunMount, RunNetworkMode, RunOp,
};
use anyhow::{anyhow, bail, Result};
use parse_dockerfile::{Command as AstCommand, Flag as AstFlag, Instruction, Source as AstSource};
use std::collections::{BTreeMap, HashMap};

/// Options controlling Dockerfile parsing.
#[derive(Clone, Debug, Default)]
pub struct ParseOptions {
    /// CLI `--build-arg KEY=VAL` overrides.
    pub build_args: BTreeMap<String, String>,
    /// Optional `--target <stage-name>` override.
    pub target: Option<String>,
}

/// Compute 1-based line number for a byte offset inside `input`.
fn line_of_offset(input: &str, offset: usize) -> usize {
    let clamped = offset.min(input.len());
    input[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Parse a Dockerfile string via `parse-dockerfile` into a validated Stage-DAG [`BuildPlan`].
pub fn parse_dockerfile(input: &str, opts: &ParseOptions) -> Result<BuildPlan> {
    let ast = parse_dockerfile::parse(input)
        .map_err(|e| anyhow!("Dockerfile syntax error: {e}"))?;

    // 1. Evaluate global ARGs declared before the first `FROM`.
    let mut global_args: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut global_values: HashMap<String, String> = HashMap::new();
    for arg_inst in ast.global_args() {
        let line_no = line_of_offset(input, arg_inst.arg.span.start);
        for tok in split_shell_words(arg_inst.arguments.value.as_ref(), line_no)? {
            let (name, default_val) = parse_arg_spec(&tok, line_no)?;
            let resolved = opts
                .build_args
                .get(&name)
                .cloned()
                .or_else(|| default_val.clone());
            global_args.insert(name.clone(), default_val);
            if let Some(v) = resolved {
                global_values.insert(name, v);
            }
        }
    }

    // 2. Lower each `FROM ...` stage into a `BuildStage`.
    let mut stages: Vec<BuildStage> = Vec::with_capacity(ast.stages().len());
    let mut stage_names: HashMap<String, usize> = HashMap::new();

    for (stage_idx, ast_stage) in ast.stages().enumerate() {
        let from = ast_stage.from;
        let from_line = line_of_offset(input, from.from.span.start);

        let mut base_platform: Option<String> = None;
        for flag in &from.options {
            let name = flag.name.value.as_ref();
            if name == "platform" {
                let raw = flag
                    .value
                    .as_ref()
                    .map(|v| v.value.as_ref())
                    .unwrap_or("");
                base_platform = Some(expand_vars(raw, &global_values));
            } else {
                bail!("Dockerfile line {from_line}: unsupported FROM flag '--{name}'");
            }
        }

        let expanded_ref = expand_vars(from.image.value.as_ref(), &global_values);
        if expanded_ref.trim().is_empty() {
            bail!("Dockerfile line {from_line}: empty FROM image reference");
        }
        let base = if let Some(&parent_idx) = stage_names.get(&expanded_ref.to_ascii_lowercase()) {
            BaseSource::Stage(parent_idx)
        } else {
            BaseSource::ImageRef {
                reference: expanded_ref,
            }
        };

        let alias = from.as_.as_ref().map(|(_, n)| n.value.to_string());
        if let Some(ref name) = alias {
            stage_names.insert(name.to_ascii_lowercase(), stage_idx);
        }

        // Per-stage mutable lowering state (reset at every FROM per Docker spec).
        let mut stage_args: HashMap<String, String> = HashMap::new();
        let mut stage_env: HashMap<String, String> = HashMap::new();
        let mut cur_workdir = "/".to_string();
        let mut cur_shell: Vec<String> = vec!["/bin/sh".to_string(), "-c".to_string()];
        let mut steps: Vec<BuildStep> = Vec::new();

        for inst in ast_stage.instructions {
            match inst {
                Instruction::Arg(arg_inst) => {
                    let line_no = line_of_offset(input, arg_inst.arg.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    for tok in split_shell_words(arg_inst.arguments.value.as_ref(), line_no)? {
                        let (name, default_raw) = parse_arg_spec(&tok, line_no)?;
                        let default_val = default_raw.map(|d| expand_vars(&d, &scope));
                        let resolved = opts
                            .build_args
                            .get(&name)
                            .cloned()
                            .or_else(|| default_val.clone())
                            .or_else(|| global_values.get(&name).cloned());
                        if let Some(ref v) = resolved {
                            stage_args.insert(name.clone(), v.clone());
                        }
                        steps.push(BuildStep::Meta(MetaOp::Arg {
                            name,
                            value: resolved,
                        }));
                    }
                }
                Instruction::Env(env_inst) => {
                    let line_no = line_of_offset(input, env_inst.env.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    let pairs = parse_env_pairs(env_inst.arguments.value.as_ref(), &scope, line_no)?;
                    for (k, v) in &pairs {
                        stage_env.insert(k.clone(), v.clone());
                    }
                    steps.push(BuildStep::Meta(MetaOp::Env { pairs }));
                }
                Instruction::Workdir(wd_inst) => {
                    let line_no = line_of_offset(input, wd_inst.workdir.span.start);
                    let raw = wd_inst.arguments.value.as_ref().trim();
                    if raw.is_empty() {
                        bail!("Dockerfile line {line_no}: WORKDIR requires a path");
                    }
                    let scope = merged_vars(&stage_args, &stage_env);
                    let expanded = expand_vars(raw, &scope);
                    let normalized = normalize_posix_path(&cur_workdir, expanded.trim());
                    cur_workdir = normalized.clone();
                    steps.push(BuildStep::Meta(MetaOp::Workdir { path: normalized }));
                }
                Instruction::User(u_inst) => {
                    let line_no = line_of_offset(input, u_inst.user.span.start);
                    let raw = u_inst.arguments.value.as_ref().trim();
                    if raw.is_empty() {
                        bail!("Dockerfile line {line_no}: USER requires a user spec");
                    }
                    let scope = merged_vars(&stage_args, &stage_env);
                    let user = expand_vars(raw, &scope).trim().to_string();
                    steps.push(BuildStep::Meta(MetaOp::User { user }));
                }
                Instruction::Label(l_inst) => {
                    let line_no = line_of_offset(input, l_inst.label.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    let pairs =
                        parse_kv_pairs(l_inst.arguments.value.as_ref(), &scope, line_no, "LABEL")?;
                    steps.push(BuildStep::Meta(MetaOp::Label { pairs }));
                }
                Instruction::Expose(e_inst) => {
                    let scope = merged_vars(&stage_args, &stage_env);
                    let ports = e_inst
                        .arguments
                        .iter()
                        .map(|a| expand_vars(a.value.as_ref(), &scope))
                        .collect();
                    steps.push(BuildStep::Meta(MetaOp::Expose { ports }));
                }
                Instruction::Shell(sh_inst) => {
                    let line_no = line_of_offset(input, sh_inst.shell.span.start);
                    let argv: Vec<String> = sh_inst
                        .arguments
                        .iter()
                        .map(|a| a.value.to_string())
                        .collect();
                    if argv.is_empty() {
                        bail!("Dockerfile line {line_no}: SHELL array cannot be empty");
                    }
                    cur_shell = argv.clone();
                    steps.push(BuildStep::Meta(MetaOp::Shell { argv }));
                }
                Instruction::Cmd(cmd_inst) => {
                    let (argv, shell_form) = lower_cmd_or_entrypoint(&cmd_inst.arguments, &cur_shell);
                    steps.push(BuildStep::Meta(MetaOp::Cmd { argv, shell_form }));
                }
                Instruction::Entrypoint(ep_inst) => {
                    let (argv, shell_form) = lower_cmd_or_entrypoint(&ep_inst.arguments, &cur_shell);
                    steps.push(BuildStep::Meta(MetaOp::Entrypoint { argv, shell_form }));
                }
                Instruction::Copy(cp_inst) => {
                    let line_no = line_of_offset(input, cp_inst.copy.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    let op = lower_copy_or_add(
                        false,
                        &cp_inst.options,
                        &cp_inst.src,
                        cp_inst.dest.value.as_ref(),
                        &cur_workdir,
                        &scope,
                        &stage_names,
                        stage_idx,
                        line_no,
                    )?;
                    steps.push(BuildStep::Copy(op));
                }
                Instruction::Add(add_inst) => {
                    let line_no = line_of_offset(input, add_inst.add.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    let op = lower_copy_or_add(
                        true,
                        &add_inst.options,
                        &add_inst.src,
                        add_inst.dest.value.as_ref(),
                        &cur_workdir,
                        &scope,
                        &stage_names,
                        stage_idx,
                        line_no,
                    )?;
                    steps.push(BuildStep::Copy(op));
                }
                Instruction::Run(run_inst) => {
                    let line_no = line_of_offset(input, run_inst.run.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    let op = lower_run(
                        run_inst,
                        &cur_shell,
                        &scope,
                        &stage_names,
                        stage_idx,
                        line_no,
                    )?;
                    steps.push(BuildStep::Run(op));
                }
                Instruction::Onbuild(i) => {
                    let line_no = line_of_offset(input, i.onbuild.span.start);
                    bail!("Dockerfile line {line_no}: instruction 'ONBUILD' is not supported by nai build");
                }
                Instruction::Healthcheck(i) => {
                    let line_no = line_of_offset(input, i.healthcheck.span.start);
                    bail!("Dockerfile line {line_no}: instruction 'HEALTHCHECK' is not supported by nai build");
                }
                Instruction::Stopsignal(i) => {
                    let line_no = line_of_offset(input, i.stopsignal.span.start);
                    bail!("Dockerfile line {line_no}: instruction 'STOPSIGNAL' is not supported by nai build");
                }
                Instruction::Volume(vol_inst) => {
                    let line_no = line_of_offset(input, vol_inst.volume.span.start);
                    let scope = merged_vars(&stage_args, &stage_env);
                    let raw_paths: Vec<String> = match &vol_inst.arguments {
                        parse_dockerfile::JsonOrStringArray::Json(arr) => arr
                            .value
                            .iter()
                            .map(|s| expand_vars(s.value.as_ref(), &scope))
                            .collect(),
                        parse_dockerfile::JsonOrStringArray::String(arr) => arr
                            .iter()
                            .map(|s| expand_vars(s.value.as_ref(), &scope))
                            .collect(),
                    };
                    if raw_paths.is_empty() {
                        bail!("Dockerfile line {line_no}: VOLUME requires at least one path");
                    }
                    let paths = raw_paths
                        .into_iter()
                        .map(|p| normalize_posix_path(&cur_workdir, p.trim()))
                        .collect();
                    steps.push(BuildStep::Meta(MetaOp::Volume { paths }));
                }
                Instruction::Maintainer(i) => {
                    let line_no = line_of_offset(input, i.maintainer.span.start);
                    bail!("Dockerfile line {line_no}: instruction 'MAINTAINER' is not supported by nai build");
                }
                Instruction::From(_) => unreachable!("nested FROM inside stage"),
                other => {
                    bail!("Dockerfile contains unsupported instruction: {other:?}");
                }
            }
        }

        stages.push(BuildStage {
            index: stage_idx,
            name: alias,
            base,
            base_platform,
            steps,
        });
    }

    if stages.is_empty() {
        bail!("Dockerfile contains no FROM instruction");
    }

    let target_stage = match opts.target.as_deref() {
        Some(t) if !t.trim().is_empty() => {
            let key = t.trim().to_ascii_lowercase();
            *stage_names.get(&key).ok_or_else(|| {
                anyhow!("build target stage '{}' not found in Dockerfile", t.trim())
            })?
        }
        _ => stages.len() - 1,
    };

    Ok(BuildPlan {
        stages,
        target_stage,
        global_args,
    })
}

fn merged_vars(
    args: &HashMap<String, String>,
    env: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut out = args.clone();
    // ENV overrides ARG when both exist with the same name (Docker spec).
    for (k, v) in env {
        out.insert(k.clone(), v.clone());
    }
    out
}

fn lower_cmd_or_entrypoint(cmd: &AstCommand<'_>, cur_shell: &[String]) -> (Vec<String>, bool) {
    match cmd {
        AstCommand::Exec(items) => (
            items.value.iter().map(|s| s.value.to_string()).collect(),
            false,
        ),
        AstCommand::Shell(s) => {
            let mut argv = cur_shell.to_vec();
            argv.push(s.value.trim().to_string());
            (argv, true)
        }
        _ => (cur_shell.to_vec(), true),
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_copy_or_add(
    is_add: bool,
    options: &[AstFlag<'_>],
    ast_srcs: &[AstSource<'_>],
    raw_dest: &str,
    cur_workdir: &str,
    scope: &HashMap<String, String>,
    stage_names: &HashMap<String, usize>,
    prior_stage_count: usize,
    line_no: usize,
) -> Result<CopyOp> {
    let kw = if is_add { "ADD" } else { "COPY" };
    let mut from_flag: Option<String> = None;
    let mut chown: Option<String> = None;
    let mut chmod: Option<String> = None;
    let mut strip_quarantine = true;

    for flag in options {
        let name = flag.name.value.as_ref();
        let val = flag
            .value
            .as_ref()
            .map(|v| expand_vars(v.value.as_ref(), scope));
        match name {
            "from" => {
                if is_add {
                    bail!("Dockerfile line {line_no}: ADD does not support --from");
                }
                from_flag = val;
            }
            "chown" => chown = val,
            "chmod" => chmod = val,
            "link" | "parents" | "exclude" => {
                // Accepted for BuildKit compatibility.
            }
            "strip-quarantine" => {
                if let Some(v) = val {
                    strip_quarantine = matches!(v.as_str(), "true" | "1" | "yes");
                }
            }
            other => {
                bail!("Dockerfile line {line_no}: unsupported {kw} flag '--{other}'");
            }
        }
    }

    let dest = normalize_posix_path(cur_workdir, &expand_vars(raw_dest, scope));

    // Inline heredoc COPY (`COPY <<EOF /app/file.txt` or `COPY <<'EOF' /app/file.txt`)
    if !is_add && ast_srcs.len() == 1 {
        if let AstSource::HereDoc(hd) = &ast_srcs[0] {
            let rendered = if hd.expand {
                expand_vars(hd.value.as_ref(), scope)
            } else {
                hd.value.to_string()
            };
            let filename = dest
                .rsplit('/')
                .find(|s| !s.is_empty())
                .unwrap_or("heredoc")
                .to_string();
            return Ok(CopyOp {
                source: CopySource::Inline {
                    filename,
                    content: rendered.into_bytes(),
                },
                dest,
                chown,
                chmod,
                unpack_archive: false,
                strip_quarantine,
            });
        }
    }

    let mut srcs: Vec<String> = Vec::with_capacity(ast_srcs.len());
    for s in ast_srcs {
        match s {
            AstSource::Path(p) => srcs.push(expand_vars(p.value.as_ref(), scope)),
            AstSource::HereDoc(_) => {
                bail!("Dockerfile line {line_no}: multiple heredoc sources in {kw} are not supported");
            }
            _ => bail!("Dockerfile line {line_no}: unsupported {kw} source"),
        }
    }

    if is_add {
        for s in &srcs {
            if s.starts_with("http://") || s.starts_with("https://") || s.starts_with("git@") {
                bail!(
                    "Dockerfile line {line_no}: ADD remote URL '{s}' is not supported (use RUN curl/fetch instead)"
                );
            }
        }
    }

    let unpack_archive = is_add
        && srcs.iter().any(|s| {
            let lower = s.to_ascii_lowercase();
            lower.ends_with(".tar")
                || lower.ends_with(".tar.gz")
                || lower.ends_with(".tgz")
                || lower.ends_with(".tar.bz2")
                || lower.ends_with(".tbz2")
                || lower.ends_with(".tar.xz")
                || lower.ends_with(".txz")
                || lower.ends_with(".tar.zst")
        });

    let source = match from_flag {
        None => CopySource::Context { paths: srcs },
        Some(ref from_spec) => {
            let key = from_spec.to_ascii_lowercase();
            if let Some(&idx) = stage_names.get(&key) {
                CopySource::Stage {
                    stage_idx: idx,
                    paths: srcs,
                }
            } else if let Ok(idx) = from_spec.parse::<usize>() {
                if idx >= prior_stage_count {
                    bail!("Dockerfile line {line_no}: COPY --from={idx} references non-existent stage");
                }
                CopySource::Stage {
                    stage_idx: idx,
                    paths: srcs,
                }
            } else {
                CopySource::Image {
                    reference: from_spec.clone(),
                    paths: srcs,
                }
            }
        }
    };

    Ok(CopyOp {
        source,
        dest,
        chown,
        chmod,
        unpack_archive,
        strip_quarantine,
    })
}

fn lower_run(
    run_inst: &parse_dockerfile::RunInstruction<'_>,
    cur_shell: &[String],
    scope: &HashMap<String, String>,
    stage_names: &HashMap<String, usize>,
    prior_stage_count: usize,
    line_no: usize,
) -> Result<RunOp> {
    let mut mounts = Vec::new();
    let mut network = RunNetworkMode::Default;
    let mut timeout_secs: Option<u64> = None;

    for flag in &run_inst.options {
        let name = flag.name.value.as_ref();
        let val = flag
            .value
            .as_ref()
            .map(|v| expand_vars(v.value.as_ref(), scope))
            .unwrap_or_default();
        match name {
            "mount" => mounts.push(parse_run_mount(
                &val,
                stage_names,
                prior_stage_count,
                line_no,
            )?),
            "network" => {
                network = match val.as_str() {
                    "default" => RunNetworkMode::Default,
                    "none" => RunNetworkMode::None,
                    other => bail!("Dockerfile line {line_no}: unsupported RUN --network='{other}'"),
                };
            }
            "timeout" => {
                timeout_secs = Some(val.parse::<u64>().map_err(|_| {
                    anyhow!("Dockerfile line {line_no}: invalid --timeout='{val}'")
                })?);
            }
            other => bail!("Dockerfile line {line_no}: unsupported RUN flag '--{other}'"),
        }
    }

    let command = if !run_inst.here_docs.is_empty() {
        let body = run_inst.here_docs[0].value.to_string();
        let header_cmd = match &run_inst.arguments {
            AstCommand::Shell(s) => s.value.trim(),
            _ => "",
        };
        // If the RUN command is simply `<<EOF` (pure shell heredoc), pass the heredoc body directly
        // to the stage shell; if a custom interpreter was given (e.g., `python3 <<EOF`), pass the
        // complete heredoc invocation through the stage shell.
        if header_cmd.starts_with("<<") {
            RunCommand::Shell {
                script: body,
                shell: cur_shell.to_vec(),
            }
        } else {
            let delim = header_cmd
                .rsplit("<<")
                .next()
                .unwrap_or("EOF")
                .trim_start_matches('-')
                .trim_matches(['\'', '"', ' ']);
            RunCommand::Shell {
                script: format!("{header_cmd}\n{body}{delim}\n"),
                shell: cur_shell.to_vec(),
            }
        }
    } else {
        match &run_inst.arguments {
            AstCommand::Exec(items) => {
                let argv: Vec<String> = items.value.iter().map(|s| s.value.to_string()).collect();
                if argv.is_empty() {
                    bail!("Dockerfile line {line_no}: RUN exec array cannot be empty");
                }
                RunCommand::Exec { argv }
            }
            AstCommand::Shell(s) => RunCommand::Shell {
                script: s.value.trim().to_string(),
                shell: cur_shell.to_vec(),
            },
            _ => bail!("Dockerfile line {line_no}: unsupported RUN command form"),
        }
    };

    Ok(RunOp {
        command,
        mounts,
        network,
        timeout_secs,
    })
}

fn parse_run_mount(
    spec: &str,
    stage_names: &HashMap<String, usize>,
    prior_stage_count: usize,
    line_no: usize,
) -> Result<RunMount> {
    let mut kv: HashMap<String, String> = HashMap::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once('=') {
            kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        } else {
            kv.insert(p.to_ascii_lowercase(), "true".to_string());
        }
    }
    let kind = kv.get("type").map(String::as_str).unwrap_or("bind");
    match kind {
        "bind" => {
            let target = kv
                .get("target")
                .or_else(|| kv.get("dst"))
                .or_else(|| kv.get("destination"))
                .cloned()
                .ok_or_else(|| {
                    anyhow!(
                        "Dockerfile line {line_no}: --mount=type=bind requires target=<path>"
                    )
                })?;
            let from = match kv.get("from").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                None => BindSource::Context,
                Some(from_spec) => {
                    let key = from_spec.to_ascii_lowercase();
                    if let Some(&idx) = stage_names.get(&key) {
                        BindSource::Stage { stage_idx: idx }
                    } else if let Ok(idx) = from_spec.parse::<usize>() {
                        if idx >= prior_stage_count {
                            bail!(
                                "Dockerfile line {line_no}: RUN --mount=type=bind,from={idx} references non-existent stage"
                            );
                        }
                        BindSource::Stage { stage_idx: idx }
                    } else {
                        BindSource::Image {
                            reference: from_spec.to_string(),
                        }
                    }
                }
            };
            let source = kv
                .get("source")
                .or_else(|| kv.get("src"))
                .cloned()
                .unwrap_or_else(|| match from {
                    BindSource::Context => ".".to_string(),
                    BindSource::Stage { .. } | BindSource::Image { .. } => "/".to_string(),
                });
            let explicit_rw = matches!(
                kv.get("rw").or_else(|| kv.get("readwrite")).map(String::as_str),
                Some("true" | "1")
            );
            let explicit_ro = matches!(
                kv.get("ro").or_else(|| kv.get("readonly")).map(String::as_str),
                Some("true" | "1")
            );
            let readonly = if explicit_rw && !explicit_ro {
                false
            } else {
                true
            };
            if !readonly && !matches!(from, BindSource::Context) {
                bail!(
                    "Dockerfile line {line_no}: --mount=type=bind,from=... with rw is only supported for build context (image/stage binds are read-only)"
                );
            }
            Ok(RunMount::Bind {
                from,
                source,
                target,
                readonly,
            })
        }
        "cache" => {
            let target = kv
                .get("target")
                .or_else(|| kv.get("dst"))
                .or_else(|| kv.get("destination"))
                .cloned()
                .ok_or_else(|| {
                    anyhow!(
                        "Dockerfile line {line_no}: --mount=type=cache requires target=<path>"
                    )
                })?;
            let id = kv.get("id").cloned().unwrap_or_else(|| target.clone());
            let sharing = match kv.get("sharing").map(String::as_str) {
                None | Some("shared") => CacheSharing::Shared,
                Some("private") => CacheSharing::Private,
                Some("locked") => CacheSharing::Locked,
                Some(other) => bail!("Dockerfile line {line_no}: invalid cache mount sharing '{other}'"),
            };
            let readonly = matches!(
                kv.get("ro").or_else(|| kv.get("readonly")).map(String::as_str),
                Some("true" | "1")
            );
            Ok(RunMount::Cache {
                id,
                target,
                sharing,
                readonly,
            })
        }
        "secret" => {
            let id = kv.get("id").cloned().ok_or_else(|| {
                anyhow!("Dockerfile line {line_no}: --mount=type=secret requires id=<secret-id>")
            })?;
            let target = kv
                .get("target")
                .or_else(|| kv.get("dst"))
                .or_else(|| kv.get("destination"))
                .cloned()
                .unwrap_or_else(|| format!("/run/secrets/{id}"));
            let mode = kv.get("mode").cloned().unwrap_or_else(|| "0400".to_string());
            let required = matches!(kv.get("required").map(String::as_str), Some("true" | "1"));
            Ok(RunMount::Secret {
                id,
                target,
                mode,
                required,
            })
        }
        other => bail!("Dockerfile line {line_no}: unsupported RUN --mount=type={other}"),
    }
}

fn parse_arg_spec(tok: &str, line_no: usize) -> Result<(String, Option<String>)> {
    if let Some((name, val)) = tok.split_once('=') {
        let name = name.trim();
        if name.is_empty() {
            bail!("Dockerfile line {line_no}: invalid ARG specification '{tok}'");
        }
        Ok((name.to_string(), Some(unquote(val))))
    } else {
        let name = tok.trim();
        if name.is_empty() {
            bail!("Dockerfile line {line_no}: empty ARG name");
        }
        Ok((name.to_string(), None))
    }
}

fn parse_env_pairs(
    rest: &str,
    scope: &HashMap<String, String>,
    line_no: usize,
) -> Result<Vec<(String, String)>> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        bail!("Dockerfile line {line_no}: ENV requires key/value arguments");
    }
    let first_word = trimmed.split_whitespace().next().unwrap_or("");
    if first_word.contains('=') {
        parse_kv_pairs(trimmed, scope, line_no, "ENV")
    } else {
        let (k, v) = match trimmed.find(|c: char| c.is_ascii_whitespace()) {
            Some(pos) => (&trimmed[..pos], &trimmed[pos..]),
            None => (trimmed, ""),
        };
        let val = expand_vars(v.trim(), scope);
        Ok(vec![(k.to_string(), unquote(&val))])
    }
}

fn parse_kv_pairs(
    rest: &str,
    scope: &HashMap<String, String>,
    line_no: usize,
    kw: &str,
) -> Result<Vec<(String, String)>> {
    let tokens = split_shell_words(rest, line_no)?;
    if tokens.is_empty() {
        bail!("Dockerfile line {line_no}: {kw} requires key=value pairs");
    }
    let mut pairs = Vec::new();
    for tok in tokens {
        let Some((k, v)) = tok.split_once('=') else {
            bail!("Dockerfile line {line_no}: {kw} token '{tok}' must be in key=value form");
        };
        let key = unquote(k.trim());
        let val = expand_vars(&unquote(v), scope);
        pairs.push((key, val));
    }
    Ok(pairs)
}

fn split_shell_words(input: &str, line_no: usize) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push('\\');
                    }
                } else {
                    cur.push('\\');
                }
            } else {
                cur.push(c);
            }
            continue;
        }

        match c {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            c if c.is_ascii_whitespace() => {
                if in_token {
                    words.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            other => {
                cur.push(other);
                in_token = true;
            }
        }
    }
    if in_single || in_double {
        bail!("Dockerfile line {line_no}: unterminated quote");
    }
    if in_token {
        words.push(cur);
    }
    Ok(words)
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Expand Dockerfile variables: `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR:+alt}`, `\$`.
pub fn expand_vars(input: &str, vars: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == '$' {
            out.push('$');
            i += 2;
            continue;
        }
        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                if let Some(close_rel) = chars[i + 2..].iter().position(|&c| c == '}') {
                    let expr: String = chars[i + 2..i + 2 + close_rel].iter().collect();
                    let val = eval_braced_var(&expr, vars);
                    out.push_str(&val);
                    i = i + 2 + close_rel + 1;
                    continue;
                }
            } else if chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_' {
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                let name: String = chars[i + 1..j].iter().collect();
                if let Some(v) = vars.get(&name) {
                    out.push_str(v);
                }
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn eval_braced_var(expr: &str, vars: &HashMap<String, String>) -> String {
    if let Some((name, def)) = expr.split_once(":-") {
        match vars.get(name) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => expand_vars(def, vars),
        }
    } else if let Some((name, def)) = expr.split_once('-') {
        match vars.get(name) {
            Some(v) => v.clone(),
            None => expand_vars(def, vars),
        }
    } else if let Some((name, alt)) = expr.split_once(":+") {
        match vars.get(name) {
            Some(v) if !v.is_empty() => expand_vars(alt, vars),
            _ => String::new(),
        }
    } else if let Some((name, alt)) = expr.split_once('+') {
        match vars.get(name) {
            Some(_) => expand_vars(alt, vars),
            None => String::new(),
        }
    } else {
        vars.get(expr).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_run_mount_bind_supports_context_stage_and_image_and_tracks_stage_dag() {
        let df = r#"
ARG STOCK=macos:26.5-base
FROM macos:26.5-gui-base AS prep
RUN echo hi

FROM macos:26.5-gui-base AS unused
RUN echo skip

FROM macos:26.5-gui-base AS final
ARG STOCK
RUN --mount=type=bind,source=configs,target=/mnt/cfg,ro \
    --mount=type=bind,from=prep,source=/out,target=/mnt/prep,ro \
    --mount=type=bind,from=${STOCK},source=/System/Library/Fonts,target=/mnt/fonts,ro \
    ls /mnt/cfg /mnt/prep /mnt/fonts
"#;
        let plan = parse_dockerfile(df, &ParseOptions::default()).unwrap();
        // `required_stages()` must pull in stage 0 (`prep`) via `RUN --mount=type=bind,from=prep`
        // while skipping stage 1 (`unused`)!
        assert_eq!(plan.required_stages(), vec![0, 2]);

        let BuildStep::Run(run) = &plan.stages[2].steps[1] else {
            panic!("expected Run step at index 1");
        };
        assert_eq!(run.mounts.len(), 3);
        assert_eq!(
            run.mounts[0],
            RunMount::Bind {
                from: BindSource::Context,
                source: "configs".to_string(),
                target: "/mnt/cfg".to_string(),
                readonly: true,
            }
        );
        assert_eq!(
            run.mounts[1],
            RunMount::Bind {
                from: BindSource::Stage { stage_idx: 0 },
                source: "/out".to_string(),
                target: "/mnt/prep".to_string(),
                readonly: true,
            }
        );
        assert_eq!(
            run.mounts[2],
            RunMount::Bind {
                from: BindSource::Image {
                    reference: "macos:26.5-base".to_string()
                },
                source: "/System/Library/Fonts".to_string(),
                target: "/mnt/fonts".to_string(),
                readonly: true,
            }
        );
        assert!(run
            .display_instruction()
            .contains("--mount=type=bind,from=macos:26.5-base,source=/System/Library/Fonts,target=/mnt/fonts,ro"));
    }

    #[test]
    fn parse_run_mount_bind_rejects_rw_on_image_or_stage_sources() {
        let df = r#"
FROM macos:26.5-gui-base
RUN --mount=type=bind,from=macos:26.5-base,source=/System,target=/mnt/s,rw ls /mnt/s
"#;
        let err = parse_dockerfile(df, &ParseOptions::default()).unwrap_err();
        assert!(err.to_string().contains("read-only"), "{err}");
    }

    #[test]
    fn checked_in_ghostty_gui_dockerfile_parses_cleanly() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../images/macos/ghostty-gui.Dockerfile");
        let raw = std::fs::read_to_string(&p).expect("read ghostty-gui.Dockerfile");
        let plan = parse_dockerfile(&raw, &ParseOptions::default()).unwrap();
        assert_eq!(plan.stages.len(), 1);
        let has_stock_bind = plan.stages[0].steps.iter().any(|st| {
            matches!(
                st,
                BuildStep::Run(r) if r.mounts.iter().any(|m| matches!(
                    m,
                    RunMount::Bind {
                        from: BindSource::Image { reference },
                        source,
                        target,
                        readonly: true,
                    } if reference == "macos:26.5-base"
                        && source == "/System/Library/Fonts"
                        && target == "/mnt/stock-fonts"
                ))
            )
        });
        assert!(has_stock_bind, "expected zero-copy stock font bind mount");
    }
}
