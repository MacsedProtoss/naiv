//! Dockerfile frontend powered by the `parse-dockerfile` AST parser (`taiki-e/parse-dockerfile`),
//! lowering parsed BuildKit-compatible AST instructions into a Stage-DAG [`BuildPlan`].

use crate::plan::{
    normalize_posix_path, BaseSource, BindSource, BuildDirectives, BuildNetworkMode, BuildPlan,
    BuildStage, BuildStep, CacheSharing, CopyOp, CopySource, DiskMountAccess, DiskMountSource,
    ImportOp, ImportSource, MetaOp, RunCommand, RunMount, RunNetworkMode, RunOp,
    StartupManifestMode,
};
use anyhow::{anyhow, bail, Result};
use nai_protocol::{ImageKind, ImageRecommendConfig, MachineProfile};
use parse_dockerfile::{Command as AstCommand, Flag as AstFlag, Instruction, Source as AstSource};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// Official OCI-namespaced parser directive enabling nai's block-disk / `FROM scratch` / `IMPORT`
/// extensions inside any Dockerfile.
pub const NAI_SYNTAX_HEADER: &str = "ghcr.io/nai-vm/syntax:1";

/// Default build file lookup order when `-f/--file` is omitted:
/// `Dockerfile.nai` -> `nai.Dockerfile` -> `Containerfile` -> `Dockerfile`.
pub const DEFAULT_DOCKERFILE_NAMES: &[&str] = &[
    "Dockerfile.nai",
    "nai.Dockerfile",
    "Containerfile",
    "Dockerfile",
];

const NAI_IMPORT_SENTINEL_KEY: &str = "__nai_import__";

/// Resolve the default build file inside `context_dir` following nai's lookup precedence:
/// `Dockerfile.nai` -> `nai.Dockerfile` -> `Containerfile` -> `Dockerfile`.
/// Falls back to `<context_dir>/Dockerfile` when none of the candidates exist.
pub fn resolve_default_dockerfile(context_dir: &Path) -> PathBuf {
    for name in DEFAULT_DOCKERFILE_NAMES {
        let candidate = context_dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    context_dir.join("Dockerfile")
}

/// Returns `true` when the build file basename implies nai syntax v1 by default
/// (`Dockerfile.nai` or `nai.Dockerfile`, case-insensitive).
pub fn is_nai_dockerfile_name(name: &str) -> bool {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    base.eq_ignore_ascii_case("Dockerfile.nai") || base.eq_ignore_ascii_case("nai.Dockerfile")
}

/// Canonical names also form part of the build cache key.
pub fn normalize_compression(value: &str) -> Result<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "zstd" | "compressed" => Ok("zstd"),
        "lz4" => Ok("lz4"),
        "raw" | "none" => Ok("raw"),
        _ => bail!(
            "invalid build compression '{value}' (expected zstd, compressed, lz4, raw or none)"
        ),
    }
}

/// Normalize a machine profile string (`macos-headless`, `headless`, `macos-gui`, `gui`).
pub fn parse_profile_value(value: &str) -> Result<MachineProfile> {
    match value.trim().to_ascii_lowercase().as_str() {
        "headless" | "macos-headless" => Ok(MachineProfile::MacosHeadless),
        "gui" | "macos-gui" => Ok(MachineProfile::MacosGui),
        _ => bail!(
            "invalid machine profile '{value}' (expected macos-headless, headless, macos-gui, or gui)"
        ),
    }
}

/// Parse a build network mode (`nat` or `none`).
pub fn parse_build_network_mode(value: &str) -> Result<BuildNetworkMode> {
    match value.trim().to_ascii_lowercase().as_str() {
        "nat" | "default" => Ok(BuildNetworkMode::Nat),
        "none" => Ok(BuildNetworkMode::None),
        _ => bail!("invalid build network mode '{value}' (expected nat or none)"),
    }
}

/// Parse a strict explicit-unit memory size (`M`/`MB`/`MiB`/`G`/`GB`/`GiB`, binary 1024-based)
/// within `512 MiB ..= 128 GiB` (`131072 MiB`). Unitless numbers are rejected to avoid ambiguity.
pub fn parse_explicit_size_mib(value: &str) -> Result<u64> {
    const MIN_MIB: u64 = 512;
    const MAX_MIB: u64 = 128 * 1024;
    let s = value.trim();
    if s.is_empty() {
        bail!("memory size cannot be empty (expected e.g. 4G or 4096M)");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| {
            anyhow!(
                "invalid memory size '{value}': explicit unit required (expected M/MiB/G/GiB, e.g. 8G or 4096M)"
            )
        })?;
    let (num_part, unit_part) = s.split_at(split);
    if num_part.is_empty() {
        bail!("invalid memory size '{value}' (expected e.g. 8G or 4096M)");
    }
    let num: u64 = num_part
        .parse()
        .map_err(|_| anyhow!("invalid memory size '{value}'"))?;
    let mib = match unit_part.trim().to_ascii_lowercase().as_str() {
        "m" | "mb" | "mib" => num,
        "g" | "gb" | "gib" => num
            .checked_mul(1024)
            .ok_or_else(|| anyhow!("memory size '{value}' overflows"))?,
        _ => bail!(
            "invalid memory size unit in '{value}' (expected M, MB, MiB, G, GB, or GiB)"
        ),
    };
    if !(MIN_MIB..=MAX_MIB).contains(&mib) {
        bail!("memory size '{value}' ({mib} MiB) out of range (expected 512M..=128G)");
    }
    Ok(mib)
}

/// Parse a duration (`<u64>[s|m|h]`, unitless defaults to seconds) within `1s..=24h`.
pub fn parse_duration_secs(value: &str) -> Result<u64> {
    const MIN_SECS: u64 = 1;
    const MAX_SECS: u64 = 24 * 3600;
    let s = value.trim();
    if s.is_empty() {
        bail!("duration cannot be empty (expected e.g. 600s, 30m, or 1h)");
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split);
    if num_part.is_empty() {
        bail!("invalid duration '{value}' (expected e.g. 600s, 30m, or 1h)");
    }
    let num: u64 = num_part
        .parse()
        .map_err(|_| anyhow!("invalid duration '{value}'"))?;
    let secs = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "s" => num,
        "m" => num
            .checked_mul(60)
            .ok_or_else(|| anyhow!("duration '{value}' overflows"))?,
        "h" => num
            .checked_mul(3600)
            .ok_or_else(|| anyhow!("duration '{value}' overflows"))?,
        _ => bail!("invalid duration unit in '{value}' (expected s, m, or h)"),
    };
    if !(MIN_SECS..=MAX_SECS).contains(&secs) {
        bail!("duration '{value}' ({secs}s) out of range (expected 1s..=24h)");
    }
    Ok(secs)
}

/// Parse and validate a display spec `<W>x<H>` or `<W>x<H>@<scale>x` (`640..=7680` x `480..=4320`, scale `1..=3`).
pub fn parse_display_spec(value: &str) -> Result<String> {
    let s = value.trim();
    let (dims, scale) = match s.split_once('@') {
        Some((d, sc)) => {
            let sc_lower = sc.to_ascii_lowercase();
            let sc_num = sc_lower
                .strip_suffix('x')
                .ok_or_else(|| {
                    anyhow!(
                        "invalid display spec '{value}' (expected <W>x<H> or <W>x<H>@<1-3>x)"
                    )
                })?
                .parse::<u32>()
                .map_err(|_| {
                    anyhow!(
                        "invalid display scale in '{value}' (expected @1x, @2x, or @3x)"
                    )
                })?;
            if !(1..=3).contains(&sc_num) {
                bail!("display scale in '{value}' out of range (expected 1..=3)");
            }
            (d, Some(sc_num))
        }
        None => (s, None),
    };
    let (w_str, h_str) = dims
        .split_once('x')
        .or_else(|| dims.split_once('X'))
        .ok_or_else(|| {
            anyhow!("invalid display spec '{value}' (expected <W>x<H> or <W>x<H>@<1-3>x)")
        })?;
    let w: u32 = w_str
        .parse()
        .map_err(|_| anyhow!("invalid display width in '{value}'"))?;
    let h: u32 = h_str
        .parse()
        .map_err(|_| anyhow!("invalid display height in '{value}'"))?;
    if !(640..=7680).contains(&w) || !(480..=4320).contains(&h) {
        bail!(
            "display resolution '{w}x{h}' out of range (expected 640..=7680 x 480..=4320)"
        );
    }
    Ok(match scale {
        Some(sc) => format!("{w}x{h}@{sc}x"),
        None => format!("{w}x{h}"),
    })
}

fn parse_directive_bool(value: &str, key: &str, line: usize) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => bail!(
            "line {line}: invalid boolean '{value}' for # {key} directive (expected true, false, 1, 0, yes, or no)"
        ),
    }
}

fn parse_cpus_value(value: &str) -> Result<u32> {
    let n: u32 = value
        .trim()
        .parse()
        .map_err(|_| anyhow!("invalid vCPU count '{value}' (expected integer 1..=64)"))?;
    if !(1..=64).contains(&n) {
        bail!("vCPU count '{value}' out of range (expected 1..=64)");
    }
    Ok(n)
}

/// Parse leading `# nai-*` build-time directives from the top comment block of a Dockerfile.
/// Stops immediately at the first non-empty, non-comment line (aligned with Docker parser directives).
pub fn parse_nai_directives(input: &str) -> Result<BuildDirectives> {
    let mut out = BuildDirectives::default();
    let mut seen = std::collections::HashSet::<String>::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(comment) = line.strip_prefix('#') else {
            break;
        };
        let Some((raw_key, raw_val)) = comment.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        if !key.starts_with("nai-")
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            continue;
        }
        if !seen.insert(key.clone()) {
            bail!("line {line_no}: duplicate # {key} directive");
        }
        let val = raw_val.trim();
        if val.is_empty() {
            bail!("line {line_no}: empty value for # {key} directive");
        }

        match key.as_str() {
            "nai-compression" => {
                out.compression = Some(
                    normalize_compression(val)
                        .map_err(|e| anyhow!("line {line_no}: {e}"))?
                        .to_owned(),
                );
            }
            "nai-squash" => {
                out.squash = Some(parse_directive_bool(val, &key, line_no)?);
            }
            "nai-snapshot" => {
                out.snapshot = Some(parse_directive_bool(val, &key, line_no)?);
            }
            "nai-capture-aux" => {
                out.capture_aux = Some(parse_directive_bool(val, &key, line_no)?);
            }
            "nai-startup-manifest" => {
                out.startup_manifest = Some(match val.to_ascii_lowercase().as_str() {
                    "inherit" => StartupManifestMode::Inherit,
                    "none" => StartupManifestMode::None,
                    _ => bail!(
                        "line {line_no}: invalid # nai-startup-manifest value '{val}' (expected inherit or none)"
                    ),
                });
            }
            "nai-build-cpus" => {
                out.build_cpus =
                    Some(parse_cpus_value(val).map_err(|e| anyhow!("line {line_no}: {e}"))?);
            }
            "nai-build-memory" => {
                out.build_memory_mb = Some(
                    parse_explicit_size_mib(val).map_err(|e| anyhow!("line {line_no}: {e}"))?,
                );
            }
            "nai-build-network" => {
                out.build_network = Some(
                    parse_build_network_mode(val).map_err(|e| anyhow!("line {line_no}: {e}"))?,
                );
            }
            "nai-build-timeout" => {
                out.build_timeout_secs = Some(
                    parse_duration_secs(val).map_err(|e| anyhow!("line {line_no}: {e}"))?,
                );
            }
            _ => {
                bail!("line {line_no}: unknown # {key} directive");
            }
        }
    }

    Ok(out)
}

/// Well-known runtime recommendation labels parsed from `org.nai-vm.*` OCI labels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedRecommendLabels {
    pub profile: Option<MachineProfile>,
    pub recommend: ImageRecommendConfig,
    /// `None` = not set (inherit from base); `Some(None)` = explicitly cleared (`""`); `Some(Some(s))` = overridden.
    pub boot_args: Option<Option<String>>,
}

/// Parse and strictly validate well-known `org.nai-vm.*` runtime recommendation labels.
pub fn parse_recommend_labels(labels: &BTreeMap<String, String>) -> Result<ParsedRecommendLabels> {
    let mut parsed = ParsedRecommendLabels::default();

    if let Some(v) = labels.get("org.nai-vm.recommend.profile") {
        parsed.profile = Some(
            parse_profile_value(v)
                .map_err(|e| anyhow!("LABEL org.nai-vm.recommend.profile: {e}"))?,
        );
    }
    if let Some(v) = labels.get("org.nai-vm.recommend.cpus") {
        parsed.recommend.cpus = Some(
            parse_cpus_value(v).map_err(|e| anyhow!("LABEL org.nai-vm.recommend.cpus: {e}"))?,
        );
    }
    if let Some(v) = labels.get("org.nai-vm.recommend.memory") {
        parsed.recommend.memory_mb = Some(
            parse_explicit_size_mib(v)
                .map_err(|e| anyhow!("LABEL org.nai-vm.recommend.memory: {e}"))?,
        );
    }
    if let Some(v) = labels.get("org.nai-vm.recommend.display") {
        parsed.recommend.display = Some(
            parse_display_spec(v)
                .map_err(|e| anyhow!("LABEL org.nai-vm.recommend.display: {e}"))?,
        );
    }
    if let Some(v) = labels.get("org.nai-vm.boot-args") {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            parsed.boot_args = Some(None);
        } else {
            parsed.boot_args = Some(Some(trimmed.to_string()));
        }
    }

    Ok(parsed)
}

/// Extract the first `# syntax=<ref>` parser directive from leading comment lines, if present.
fn detect_syntax_directive(input: &str) -> Option<&str> {
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(comment) = trimmed.strip_prefix('#') else {
            break;
        };
        let rest = comment.trim();
        if let Some((k, v)) = rest.split_once('=') {
            if k.trim().eq_ignore_ascii_case("syntax") {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Decide whether nai syntax v1 extensions are active:
/// 1. An explicit `# syntax=<ref>` directive always takes precedence over the filename.
/// 2. Otherwise, `Dockerfile.nai` / `nai.Dockerfile` implicitly enable `ghcr.io/nai-vm/syntax:1`.
/// 3. All other filenames (including `Dockerfile`, `Containerfile`, inline, stdin) stay strict Docker.
fn is_nai_syntax_v1_enabled(input: &str, dockerfile_name: Option<&str>) -> bool {
    if let Some(explicit) = detect_syntax_directive(input) {
        return explicit.eq_ignore_ascii_case(NAI_SYNTAX_HEADER);
    }
    dockerfile_name.is_some_and(is_nai_dockerfile_name)
}

/// Preprocess top-level `IMPORT ...` lines (only when `# syntax=ghcr.io/nai-vm/syntax:1` is enabled) into
/// `LABEL __nai_import__="<json-encoded-raw>"` lines so `parse-dockerfile` parses the rest of the
/// Dockerfile with exact line numbers preserved.
fn preprocess_nai_imports(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 64);
    let lines: Vec<&str> = input.split('\n').collect();
    let mut i = 0usize;
    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim_start();
        let is_import = trimmed
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("IMPORT"))
            && trimmed
                .as_bytes()
                .get(6)
                .is_some_and(|b| b.is_ascii_whitespace());
        if is_import {
            let mut joined = trimmed[6..].trim().to_string();
            let mut extra_lines = 0usize;
            while joined.ends_with('\\') && i + 1 < lines.len() {
                joined.pop();
                joined.push(' ');
                i += 1;
                extra_lines += 1;
                joined.push_str(lines[i].trim());
            }
            let encoded = serde_json::to_string(&joined).unwrap_or_else(|_| "\"\"".to_string());
            out.push_str(&format!("LABEL {NAI_IMPORT_SENTINEL_KEY}={encoded}"));
            // Emit blank comment lines so subsequent line numbers remain 1:1 with original file!
            for _ in 0..extra_lines {
                out.push_str("\n#");
            }
        } else {
            out.push_str(raw);
        }
        if i + 1 < lines.len() {
            out.push('\n');
        }
        i += 1;
    }
    out
}

/// Options controlling Dockerfile parsing.
#[derive(Clone, Debug, Default)]
pub struct ParseOptions {
    /// CLI `--build-arg KEY=VAL` overrides.
    pub build_args: BTreeMap<String, String>,
    /// Optional `--target <stage-name>` override.
    pub target: Option<String>,
    /// Optional source Dockerfile filename/path (e.g. `"Dockerfile.nai"`), used to implicitly
    /// enable `ghcr.io/nai-vm/syntax:1` when no explicit `# syntax=` directive is present.
    pub dockerfile_name: Option<String>,
}

/// Compute 1-based line number for a byte offset inside `input`.
fn line_of_offset(input: &str, offset: usize) -> usize {
    let clamped = offset.min(input.len());
    input[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Parse a Dockerfile string via `parse-dockerfile` into a validated Stage-DAG [`BuildPlan`].
pub fn parse_dockerfile(input: &str, opts: &ParseOptions) -> Result<BuildPlan> {
    let nai_syntax_v1 = is_nai_syntax_v1_enabled(input, opts.dockerfile_name.as_deref());
    let preprocessed;
    let parse_src: &str = if nai_syntax_v1 {
        preprocessed = preprocess_nai_imports(input);
        &preprocessed
    } else {
        input
    };
    let ast =
        parse_dockerfile::parse(parse_src).map_err(|e| anyhow!("Dockerfile syntax error: {e}"))?;

    // 1. Evaluate global ARGs declared before the first `FROM`.
    let mut global_args: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut global_values: HashMap<String, String> = HashMap::new();
    for arg_inst in ast.global_args() {
        let line_no = line_of_offset(parse_src, arg_inst.arg.span.start);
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
        let from_line = line_of_offset(parse_src, from.from.span.start);

        let mut base_platform: Option<String> = None;
        for flag in &from.options {
            let name = flag.name.value.as_ref();
            if name == "platform" {
                let raw = flag.value.as_ref().map(|v| v.value.as_ref()).unwrap_or("");
                base_platform = Some(expand_vars(raw, &global_values));
            } else {
                bail!("Dockerfile line {from_line}: unsupported FROM flag '--{name}'");
            }
        }

        let expanded_ref = expand_vars(from.image.value.as_ref(), &global_values);
        if expanded_ref.trim().is_empty() {
            bail!("Dockerfile line {from_line}: empty FROM image reference");
        }
        let base = if expanded_ref.trim().eq_ignore_ascii_case("scratch") {
            if !nai_syntax_v1 {
                bail!(
                    "Dockerfile line {from_line}: `FROM scratch` host assembly requires `# syntax={NAI_SYNTAX_HEADER}`"
                );
            }
            BaseSource::Scratch
        } else if let Some(&parent_idx) = stage_names.get(&expanded_ref.to_ascii_lowercase()) {
            BaseSource::Stage(parent_idx)
        } else {
            BaseSource::ImageRef {
                reference: expanded_ref,
            }
        };
        let is_scratch = matches!(base, BaseSource::Scratch);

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
                    let pairs =
                        parse_env_pairs(env_inst.arguments.value.as_ref(), &scope, line_no)?;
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
                    let line_no = line_of_offset(parse_src, l_inst.label.span.start);
                    let raw_args = l_inst.arguments.value.as_ref().trim();
                    if nai_syntax_v1 && raw_args.starts_with(&format!("{NAI_IMPORT_SENTINEL_KEY}="))
                    {
                        let json_part = raw_args
                            .strip_prefix(&format!("{NAI_IMPORT_SENTINEL_KEY}="))
                            .unwrap_or("");
                        let raw_import: String = serde_json::from_str(json_part).map_err(|e| {
                            anyhow!("Dockerfile line {line_no}: malformed IMPORT payload: {e}")
                        })?;
                        let mut scope = global_values.clone();
                        for (k, v) in merged_vars(&stage_args, &stage_env) {
                            scope.insert(k, v);
                        }
                        let op = parse_import_op(
                            &raw_import,
                            &scope,
                            &stage_names,
                            stage_idx,
                            is_scratch,
                            line_no,
                        )?;
                        steps.push(BuildStep::Import(op));
                    } else {
                        let scope = merged_vars(&stage_args, &stage_env);
                        let pairs = parse_kv_pairs(raw_args, &scope, line_no, "LABEL")?;
                        steps.push(BuildStep::Meta(MetaOp::Label { pairs }));
                    }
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
                    let (argv, shell_form) =
                        lower_cmd_or_entrypoint(&cmd_inst.arguments, &cur_shell);
                    steps.push(BuildStep::Meta(MetaOp::Cmd { argv, shell_form }));
                }
                Instruction::Entrypoint(ep_inst) => {
                    let (argv, shell_form) =
                        lower_cmd_or_entrypoint(&ep_inst.arguments, &cur_shell);
                    steps.push(BuildStep::Meta(MetaOp::Entrypoint { argv, shell_form }));
                }
                Instruction::Copy(cp_inst) => {
                    let line_no = line_of_offset(parse_src, cp_inst.copy.span.start);
                    if is_scratch {
                        bail!("Dockerfile line {line_no}: COPY is not allowed in `FROM scratch` (use IMPORT)");
                    }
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
                    let line_no = line_of_offset(parse_src, add_inst.add.span.start);
                    if is_scratch {
                        bail!("Dockerfile line {line_no}: ADD is not allowed in `FROM scratch` (use IMPORT)");
                    }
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
                    let line_no = line_of_offset(parse_src, run_inst.run.span.start);
                    if is_scratch {
                        bail!("Dockerfile line {line_no}: RUN is not allowed in zero-VM `FROM scratch` stage");
                    }
                    let scope = merged_vars(&stage_args, &stage_env);
                    let op = lower_run(
                        run_inst,
                        &cur_shell,
                        &scope,
                        &stage_names,
                        stage_idx,
                        nai_syntax_v1,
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
        directives: parse_nai_directives(input)?,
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
                bail!(
                    "Dockerfile line {line_no}: multiple heredoc sources in {kw} are not supported"
                );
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
    nai_syntax_v1: bool,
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
                nai_syntax_v1,
                line_no,
            )?),
            "network" => {
                network = match val.as_str() {
                    "default" => RunNetworkMode::Default,
                    "none" => RunNetworkMode::None,
                    other => {
                        bail!("Dockerfile line {line_no}: unsupported RUN --network='{other}'")
                    }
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
    nai_syntax_v1: bool,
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
        "disk" => {
            if !nai_syntax_v1 {
                bail!(
                    "Dockerfile line {line_no}: --mount=type=disk requires `# syntax={NAI_SYNTAX_HEADER}`"
                );
            }
            let id = kv.get("id").cloned().ok_or_else(|| {
                anyhow!("Dockerfile line {line_no}: --mount=type=disk requires id=<name>")
            })?;
            if id.is_empty()
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                bail!(
                    "Dockerfile line {line_no}: invalid disk mount id '{id}' (use [a-zA-Z0-9_-])"
                );
            }
            let source = if let Some(from_spec) = kv.get("from") {
                let (st_ref, disk_id) = from_spec.split_once(':').ok_or_else(|| {
                    anyhow!(
                        "Dockerfile line {line_no}: --mount=type=disk from='{from_spec}' must have form <stage>:<disk_id>"
                    )
                })?;
                let stage_idx = resolve_stage_ref(st_ref, stage_names, prior_stage_count, line_no)?;
                DiskMountSource::FromStage {
                    stage_idx,
                    disk_id: disk_id.trim().to_string(),
                }
            } else if let Some(sz_raw) = kv.get("size") {
                let size_bytes = parse_disk_size_bytes(sz_raw, line_no)?;
                DiskMountSource::NewSparse { size_bytes }
            } else {
                bail!(
                    "Dockerfile line {line_no}: --mount=type=disk requires either size=<N>G or from=<stage>:<id>"
                );
            };
            let mode = match kv.get("mode").map(|s| s.to_ascii_lowercase()).as_deref() {
                None => match source {
                    DiskMountSource::NewSparse { .. } => DiskMountAccess::ReadWrite,
                    DiskMountSource::FromStage { .. } => DiskMountAccess::Cow,
                },
                Some("rw" | "readwrite") => DiskMountAccess::ReadWrite,
                Some("cow") => DiskMountAccess::Cow,
                Some("ro" | "readonly") => DiskMountAccess::ReadOnly,
                Some(other) => {
                    bail!("Dockerfile line {line_no}: invalid --mount=type=disk mode='{other}' (expected rw, cow, or ro)")
                }
            };
            Ok(RunMount::Disk { id, source, mode })
        }
        "bind" => {
            let target = kv
                .get("target")
                .or_else(|| kv.get("dst"))
                .or_else(|| kv.get("destination"))
                .cloned()
                .ok_or_else(|| {
                    anyhow!("Dockerfile line {line_no}: --mount=type=bind requires target=<path>")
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
                kv.get("rw")
                    .or_else(|| kv.get("readwrite"))
                    .map(String::as_str),
                Some("true" | "1")
            );
            let explicit_ro = matches!(
                kv.get("ro")
                    .or_else(|| kv.get("readonly"))
                    .map(String::as_str),
                Some("true" | "1")
            );
            let readonly = !explicit_rw || explicit_ro;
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
                    anyhow!("Dockerfile line {line_no}: --mount=type=cache requires target=<path>")
                })?;
            let id = kv.get("id").cloned().unwrap_or_else(|| target.clone());
            let sharing = match kv.get("sharing").map(String::as_str) {
                None | Some("shared") => CacheSharing::Shared,
                Some("private") => CacheSharing::Private,
                Some("locked") => CacheSharing::Locked,
                Some(other) => {
                    bail!("Dockerfile line {line_no}: invalid cache mount sharing '{other}'")
                }
            };
            let readonly = matches!(
                kv.get("ro")
                    .or_else(|| kv.get("readonly"))
                    .map(String::as_str),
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
            let mode = kv
                .get("mode")
                .cloned()
                .unwrap_or_else(|| "0400".to_string());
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

fn resolve_stage_ref(
    spec: &str,
    stage_names: &HashMap<String, usize>,
    prior_stage_count: usize,
    line_no: usize,
) -> Result<usize> {
    let key = spec.trim().to_ascii_lowercase();
    if let Some(&idx) = stage_names.get(&key) {
        return Ok(idx);
    }
    if let Ok(idx) = spec.trim().parse::<usize>() {
        if idx < prior_stage_count {
            return Ok(idx);
        }
    }
    bail!("Dockerfile line {line_no}: unknown upstream stage '{spec}'")
}

fn parse_disk_size_bytes(raw: &str, line_no: usize) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("Dockerfile line {line_no}: empty disk size");
    }
    let upper = s.to_ascii_uppercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = upper
        .strip_suffix("GIB")
        .or_else(|| upper.strip_suffix('G'))
    {
        (n, 1024 * 1024 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("MIB")
        .or_else(|| upper.strip_suffix('M'))
    {
        (n, 1024 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("KIB")
        .or_else(|| upper.strip_suffix('K'))
    {
        (n, 1024)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1)
    } else {
        (upper.as_str(), 1)
    };
    let n: u64 = num_str.trim().parse().map_err(|_| {
        anyhow!("Dockerfile line {line_no}: invalid disk size '{raw}' (e.g. 64G, 512M)")
    })?;
    let bytes = n
        .checked_mul(mult)
        .ok_or_else(|| anyhow!("Dockerfile line {line_no}: disk size overflow '{raw}'"))?;
    if bytes < 1024 * 1024 {
        bail!("Dockerfile line {line_no}: disk size '{raw}' must be >= 1M");
    }
    Ok(bytes)
}

fn parse_import_op(
    raw: &str,
    scope: &HashMap<String, String>,
    stage_names: &HashMap<String, usize>,
    prior_stage_count: usize,
    is_scratch: bool,
    line_no: usize,
) -> Result<ImportOp> {
    let tokens = split_shell_words(raw, line_no)?;
    if tokens.is_empty() {
        bail!("Dockerfile line {line_no}: IMPORT requires arguments");
    }
    let mut from_raw: Option<String> = None;
    let mut disk: Option<String> = None;
    let mut diff_base: Option<(usize, String)> = None;
    let mut lineage: Option<String> = None;
    let mut aux: Option<String> = None;
    let mut kernel: Option<String> = None;
    let mut kind: Option<ImageKind> = None;

    for tok in tokens {
        let exp = expand_vars(&tok, scope);
        if let Some(v) = exp.strip_prefix("--from=") {
            from_raw = Some(unquote(v));
        } else if let Some((k, v)) = exp.split_once('=') {
            let val = unquote(v);
            match k.trim().to_ascii_lowercase().as_str() {
                "disk" => disk = Some(val),
                "diff-base" | "diff_base" => {
                    let (st_ref, d_id) = val.split_once(':').ok_or_else(|| {
                        anyhow!(
                            "Dockerfile line {line_no}: IMPORT diff-base='{val}' must have form <stage>:<disk_id>"
                        )
                    })?;
                    let idx = resolve_stage_ref(st_ref, stage_names, prior_stage_count, line_no)?;
                    diff_base = Some((idx, d_id.trim().to_string()));
                }
                "lineage" => lineage = Some(val),
                "aux" => aux = Some(val),
                "kernel" => kernel = Some(val),
                "kind" => {
                    kind = Some(match val.to_ascii_lowercase().as_str() {
                        "macos" => ImageKind::Macos,
                        "linux" => ImageKind::Linux,
                        "data-disk" | "datadisk" => ImageKind::DataDisk,
                        other => bail!(
                            "Dockerfile line {line_no}: invalid IMPORT kind='{other}' (expected macos, linux, or data-disk)"
                        ),
                    });
                }
                other => bail!("Dockerfile line {line_no}: unsupported IMPORT option '{other}'"),
            }
        } else {
            bail!("Dockerfile line {line_no}: unexpected IMPORT token '{exp}'");
        }
    }

    let from = match from_raw {
        None => ImportSource::Context,
        Some(ref s) => {
            let key = s.trim().to_ascii_lowercase();
            if let Some(&idx) = stage_names.get(&key) {
                ImportSource::Stage(idx)
            } else if let Ok(idx) = s.trim().parse::<usize>() {
                if idx >= prior_stage_count {
                    bail!("Dockerfile line {line_no}: IMPORT --from={idx} references non-existent stage");
                }
                ImportSource::Stage(idx)
            } else {
                ImportSource::Image(s.trim().to_string())
            }
        }
    };

    if !is_scratch {
        // In non-scratch stages, IMPORT is restricted to detached non-disk kernel/aux attachment.
        if disk.is_some()
            || diff_base.is_some()
            || kind.is_some()
            || (kernel.is_none() && aux.is_none())
        {
            bail!(
                "Dockerfile line {line_no}: IMPORT in non-scratch stages only supports `kernel=` or `aux=` attachment (use `FROM scratch` for full disk/image assembly)"
            );
        }
    }

    Ok(ImportOp {
        from,
        disk,
        diff_base,
        lineage,
        aux,
        kernel,
        kind,
    })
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

    #[test]
    fn nai_syntax_v1_rejects_disk_and_scratch_without_syntax_header() {
        let no_hdr_disk = "FROM macos:26.5-base\nRUN --mount=type=disk,id=d,size=4G true\n";
        assert!(parse_dockerfile(no_hdr_disk, &ParseOptions::default())
            .unwrap_err()
            .to_string()
            .contains(NAI_SYNTAX_HEADER));

        let no_hdr_scratch = "FROM scratch\nLABEL a=b\n";
        assert!(parse_dockerfile(no_hdr_scratch, &ParseOptions::default())
            .unwrap_err()
            .to_string()
            .contains(NAI_SYNTAX_HEADER));
    }

    #[test]
    fn dockerfile_nai_implicitly_enables_v1_and_explicit_syntax_overrides_filename() {
        let raw_nai_df = r#"
FROM macos:26.5-base AS builder
RUN --mount=type=disk,id=out,size=4G true

FROM scratch
IMPORT --from=builder disk=out kind=data-disk
"#;
        // Plain Dockerfile / Containerfile without `# syntax=` stays strict Docker.
        assert!(parse_dockerfile(
            raw_nai_df,
            &ParseOptions {
                dockerfile_name: Some("Dockerfile".to_string()),
                ..Default::default()
            }
        )
        .is_err());
        assert!(parse_dockerfile(
            raw_nai_df,
            &ParseOptions {
                dockerfile_name: Some("Containerfile".to_string()),
                ..Default::default()
            }
        )
        .is_err());

        // `Dockerfile.nai` and `nai.Dockerfile` implicitly enable `ghcr.io/nai-vm/syntax:1`.
        for name in ["Dockerfile.nai", "dir/Dockerfile.nai", "nai.Dockerfile"] {
            let plan = parse_dockerfile(
                raw_nai_df,
                &ParseOptions {
                    dockerfile_name: Some(name.to_string()),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| panic!("expected {name} to implicitly enable nai syntax v1: {e}"));
            assert_eq!(plan.stages.len(), 2);
            assert_eq!(plan.stages[1].base, BaseSource::Scratch);
        }

        // Explicit `# syntax=docker/dockerfile:1` overrides `Dockerfile.nai` back to strict mode.
        let explicit_docker = format!("# syntax=docker/dockerfile:1\n{raw_nai_df}");
        assert!(parse_dockerfile(
            &explicit_docker,
            &ParseOptions {
                dockerfile_name: Some("Dockerfile.nai".to_string()),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn resolve_default_dockerfile_follows_precedence() {
        let dir = tempfile::tempdir().unwrap();
        // Empty dir falls back to `<ctx>/Dockerfile`
        assert_eq!(
            resolve_default_dockerfile(dir.path()),
            dir.path().join("Dockerfile")
        );

        std::fs::write(dir.path().join("Dockerfile"), "FROM a\n").unwrap();
        assert_eq!(
            resolve_default_dockerfile(dir.path()),
            dir.path().join("Dockerfile")
        );

        std::fs::write(dir.path().join("Containerfile"), "FROM b\n").unwrap();
        assert_eq!(
            resolve_default_dockerfile(dir.path()),
            dir.path().join("Containerfile")
        );

        std::fs::write(dir.path().join("nai.Dockerfile"), "FROM c\n").unwrap();
        assert_eq!(
            resolve_default_dockerfile(dir.path()),
            dir.path().join("nai.Dockerfile")
        );

        std::fs::write(dir.path().join("Dockerfile.nai"), "FROM d\n").unwrap();
        assert_eq!(
            resolve_default_dockerfile(dir.path()),
            dir.path().join("Dockerfile.nai")
        );
    }

    #[test]
    fn checked_in_m3_nai_syntax_dockerfiles_parse_all_targets_and_dags() {
        let images_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/macos");

        // 1. layered.Dockerfile: verify all 4 targets select exact minimal topological stage subsets!
        let layered_raw = std::fs::read_to_string(images_dir.join("layered.Dockerfile")).unwrap();
        for (target, expected_names) in [
            ("headless", vec!["l0-preboot", "l1-core", "headless"]),
            (
                "apfs-builder",
                vec!["l0-preboot", "l1-core", "l1-apfs-builder", "apfs-builder"],
            ),
            (
                "gui-base",
                vec!["l0-preboot", "l1-core", "l2-gui-base", "gui-base"],
            ),
            (
                "desktop-minimal",
                vec![
                    "l0-preboot",
                    "l1-core",
                    "l2-desktop-minimal",
                    "desktop-minimal",
                ],
            ),
        ] {
            let plan = parse_dockerfile(
                &layered_raw,
                &ParseOptions {
                    target: Some(target.to_string()),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| {
                panic!("failed to parse layered.Dockerfile target '{target}': {e}")
            });
            let names: Vec<&str> = plan
                .required_stages()
                .into_iter()
                .map(|i| plan.stages[i].name.as_deref().unwrap())
                .collect();
            assert_eq!(names, expected_names, "DAG mismatch for target '{target}'");
            assert_eq!(plan.stages[plan.target_stage].base, BaseSource::Scratch);
        }

        // 2. kernel.Dockerfile
        let kernel_raw = std::fs::read_to_string(images_dir.join("kernel.Dockerfile")).unwrap();
        let kplan = parse_dockerfile(&kernel_raw, &ParseOptions::default()).unwrap();
        assert_eq!(kplan.stages.len(), 2);
        assert_eq!(kplan.stages[1].base, BaseSource::Scratch);

        // 3. sim-disk.Dockerfile
        let sim_raw = std::fs::read_to_string(images_dir.join("sim-disk.Dockerfile")).unwrap();
        let splan = parse_dockerfile(&sim_raw, &ParseOptions::default()).unwrap();
        assert_eq!(splan.stages.len(), 2);
        assert_eq!(splan.stages[1].base, BaseSource::Scratch);

        // 4. xnu-builder.Dockerfile (standard Docker syntax + developer-supplied KDK.dmg bind mount)
        let xnu_raw = std::fs::read_to_string(images_dir.join("xnu-builder.Dockerfile")).unwrap();
        let xplan = parse_dockerfile(
            &xnu_raw,
            &ParseOptions {
                build_args: BTreeMap::from([(
                    "KDK_DMG".to_string(),
                    "KDK_26.5_25F71.dmg".to_string(),
                )]),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(xplan.stages.len(), 1);
        let has_kdk_bind = xplan.stages[0].steps.iter().any(|st| {
            matches!(
                st,
                BuildStep::Run(r) if r.mounts.iter().any(|m| matches!(
                    m,
                    RunMount::Bind {
                        from: BindSource::Context,
                        source,
                        target,
                        readonly: true,
                    } if source == "KDK_26.5_25F71.dmg" && target == "/tmp/KDK.dmg"
                ))
            )
        });
        assert!(
            has_kdk_bind,
            "expected developer-supplied KDK.dmg read-only context bind mount"
        );

        // 5. dev.Dockerfile (CLT via softwareupdate + deduplicated Homebrew stage via `FROM clt-${VARIANT}`)
        let dev_raw = std::fs::read_to_string(images_dir.join("dev.Dockerfile")).unwrap();
        for (variant, target, expected_names) in [
            (None, None, vec!["clt-stock", "clt-minimal", "dev"]),
            (Some("stock"), None, vec!["clt-stock", "dev"]),
            (None, Some("clt-stock"), vec!["clt-stock"]),
        ] {
            let mut build_args = BTreeMap::new();
            if let Some(v) = variant {
                build_args.insert("VARIANT".to_string(), v.to_string());
            }
            let plan = parse_dockerfile(
                &dev_raw,
                &ParseOptions {
                    target: target.map(str::to_string),
                    build_args,
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| {
                panic!("failed to parse dev.Dockerfile variant={variant:?} target={target:?}: {e}")
            });
            let names: Vec<&str> = plan
                .required_stages()
                .into_iter()
                .map(|i| plan.stages[i].name.as_deref().unwrap())
                .collect();
            assert_eq!(
                names, expected_names,
                "DAG mismatch for dev.Dockerfile variant={variant:?} target={target:?}"
            );
        }
    }
}

#[test]
fn compression_is_a_leading_directive_only() {
    let parse = |text: &str| parse_dockerfile(text, &ParseOptions::default());
    let df = "# syntax=ghcr.io/nai-vm/syntax:1\n# nai-compression = LZ4\nFROM base\n";
    assert_eq!(
        parse(df).unwrap().directives.compression.as_deref(),
        Some("lz4")
    );
    assert_eq!(
        parse("FROM base\n# nai-compression=raw\n")
            .unwrap()
            .directives
            .compression,
        None
    );
    for bad in [
        "# nai-compression=zstd4",
        "# nai-compression=",
        "# nai-compression=raw\n# nai-compression=lz4",
    ] {
        assert!(parse(&format!("{bad}\nFROM base\n")).is_err());
    }
}

#[test]
fn parse_all_nai_directives_and_reject_invalid() {
    let df = "\
# syntax=ghcr.io/nai-vm/syntax:1
# nai-vm macOS 26.5 base image (human comment without '=' must be ignored)

# nai-compression = LZ4
# nai-squash = yes
# nai-snapshot = true
# nai-capture-aux = 1
# nai-startup-manifest = none
# nai-build-cpus = 8
# nai-build-memory = 16G
# nai-build-network = none
# nai-build-timeout = 30m

FROM base
# nai-unknown-after-from = ignored
RUN echo ok
";
    let plan = parse_dockerfile(df, &ParseOptions::default()).unwrap();
    let d = &plan.directives;
    assert_eq!(d.compression.as_deref(), Some("lz4"));
    assert_eq!(d.squash, Some(true));
    assert_eq!(d.snapshot, Some(true));
    assert_eq!(d.capture_aux, Some(true));
    assert_eq!(d.startup_manifest, Some(StartupManifestMode::None));
    assert_eq!(d.build_cpus, Some(8));
    assert_eq!(d.build_memory_mb, Some(16 * 1024));
    assert_eq!(d.build_network, Some(BuildNetworkMode::None));
    assert_eq!(d.build_timeout_secs, Some(1800));

    // Fail-fast cases: unknown directive, duplicate, empty, unitless memory, out-of-range
    for bad in [
        "# nai-compresion=lz4",
        "# nai-squash=maybe",
        "# nai-squash=",
        "# nai-squash=true\n# nai-squash=false",
        "# nai-startup-manifest=skip",
        "# nai-build-cpus=0",
        "# nai-build-cpus=65",
        "# nai-build-memory=8",
        "# nai-build-memory=256M",
        "# nai-build-memory=256G",
        "# nai-build-network=host",
        "# nai-build-timeout=0s",
        "# nai-build-timeout=25h",
    ] {
        let err = parse_dockerfile(&format!("{bad}\nFROM base\n"), &ParseOptions::default())
            .expect_err(&format!("expected error for: {bad}"));
        assert!(
            err.to_string().contains("line "),
            "error should report line number for '{bad}', got: {err}"
        );
    }
}

#[test]
fn parse_recommend_labels_valid_and_invalid() {
    let mut labels = BTreeMap::new();
    labels.insert(
        "org.nai-vm.recommend.profile".to_string(),
        "gui".to_string(),
    );
    labels.insert("org.nai-vm.recommend.cpus".to_string(), "8".to_string());
    labels.insert(
        "org.nai-vm.recommend.memory".to_string(),
        "16GiB".to_string(),
    );
    labels.insert(
        "org.nai-vm.recommend.display".to_string(),
        "1920x1080@2x".to_string(),
    );
    labels.insert("org.nai-vm.boot-args".to_string(), "-v".to_string());

    let parsed = parse_recommend_labels(&labels).unwrap();
    assert_eq!(parsed.profile, Some(MachineProfile::MacosGui));
    assert_eq!(parsed.recommend.cpus, Some(8));
    assert_eq!(parsed.recommend.memory_mb, Some(16 * 1024));
    assert_eq!(parsed.recommend.display.as_deref(), Some("1920x1080@2x"));
    assert_eq!(parsed.boot_args, Some(Some("-v".to_string())));

    // Explicit empty boot-args clears inherited value
    let mut clear_labels = BTreeMap::new();
    clear_labels.insert("org.nai-vm.boot-args".to_string(), "   ".to_string());
    let cleared = parse_recommend_labels(&clear_labels).unwrap();
    assert_eq!(cleared.boot_args, Some(None));

    // Invalid display / unitless memory / invalid profile must fail fast
    for (k, v) in [
        ("org.nai-vm.recommend.profile", "desktop"),
        ("org.nai-vm.recommend.cpus", "128"),
        ("org.nai-vm.recommend.memory", "16"),
        ("org.nai-vm.recommend.display", "320x200"),
        ("org.nai-vm.recommend.display", "1920x1080@4x"),
    ] {
        let mut bad = BTreeMap::new();
        bad.insert(k.to_string(), v.to_string());
        assert!(
            parse_recommend_labels(&bad).is_err(),
            "expected error for LABEL {k}={v}"
        );
    }
}
