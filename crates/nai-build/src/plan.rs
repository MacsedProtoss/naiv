//! Stage-DAG Intermediate Representation (`BuildPlan`) produced by the Dockerfile frontend and
//! consumed by `BuildOrchestrator` + `BuildExecutor`.

use nai_protocol::{ImageKind, ImageRuntimeConfig, MachineType, RootfsFsKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// Startup manifest inheritance mode declared via `# nai-startup-manifest=<inherit|none>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartupManifestMode {
    Inherit,
    None,
}

/// Default build-time VM network mode declared via `# nai-build-network=<nat|none>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuildNetworkMode {
    Nat,
    None,
}

/// Leading `# nai-*` build-time directives parsed from the top comment block of a Dockerfile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildDirectives {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub squash: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_aux: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_manifest: Option<StartupManifestMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_network: Option<BuildNetworkMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_timeout_secs: Option<u64>,
}

/// Complete parsed Dockerfile represented as a multi-stage DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildPlan {
    /// Leading `# nai-*` build-time directives.
    #[serde(default)]
    pub directives: BuildDirectives,
    pub stages: Vec<BuildStage>,
    /// Index into `stages` of the final target stage (defaults to the last stage; overridden by `--target`).
    pub target_stage: usize,
    /// Global `ARG` defaults declared before the first `FROM`.
    pub global_args: BTreeMap<String, Option<String>>,
}

impl BuildPlan {
    /// Return the ordered list of stage indices required to build `target_stage`, in topological
    /// dependency order (dependencies strictly before dependents).
    pub fn required_stages(&self) -> Vec<usize> {
        let mut visited = HashSet::new();
        let mut order = Vec::new();
        fn dfs(
            idx: usize,
            stages: &[BuildStage],
            visited: &mut HashSet<usize>,
            order: &mut Vec<usize>,
        ) {
            if !visited.insert(idx) {
                return;
            }
            if let Some(stage) = stages.get(idx) {
                if let BaseSource::Stage(dep) = stage.base {
                    dfs(dep, stages, visited, order);
                }
                for step in &stage.steps {
                    match step {
                        BuildStep::Copy(cp) => {
                            if let CopySource::Stage { stage_idx, .. } = cp.source {
                                dfs(stage_idx, stages, visited, order);
                            }
                        }
                        BuildStep::Run(run) => {
                            for m in &run.mounts {
                                match m {
                                    RunMount::Bind {
                                        from: BindSource::Stage { stage_idx },
                                        ..
                                    } => {
                                        dfs(*stage_idx, stages, visited, order);
                                    }
                                    RunMount::Disk {
                                        source: DiskMountSource::FromStage { stage_idx, .. },
                                        ..
                                    } => {
                                        dfs(*stage_idx, stages, visited, order);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        BuildStep::Import(imp) => {
                            if let ImportSource::Stage(stage_idx) = imp.from {
                                dfs(stage_idx, stages, visited, order);
                            }
                            if let Some((base_stage_idx, _)) = &imp.diff_base {
                                dfs(*base_stage_idx, stages, visited, order);
                            }
                        }
                        BuildStep::Meta(_) => {}
                    }
                }
                order.push(idx);
            }
        }
        dfs(self.target_stage, &self.stages, &mut visited, &mut order);
        order
    }
}

/// One `FROM ... [AS name]` build stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildStage {
    pub index: usize,
    pub name: Option<String>,
    pub base: BaseSource,
    pub base_platform: Option<String>,
    pub steps: Vec<BuildStep>,
}

/// Base source of a `FROM` instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BaseSource {
    /// External OCI image or local `images.json` name.
    ImageRef { reference: String },
    /// Reference to an earlier stage in the same Dockerfile (`FROM <stage>`).
    Stage(usize),
    /// Zero-VM host-side assembly stage (`FROM scratch`, requires `# syntax=ghcr.io/nai-vm/syntax:1`).
    Scratch,
}

/// Source referenced by an `IMPORT` instruction under `# syntax=ghcr.io/nai-vm/syntax:1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportSource {
    /// Build context directory (default when `--from=` is omitted).
    Context,
    /// Earlier stage in the same Dockerfile (`--from=<stage-name|index>`).
    Stage(usize),
    /// External or local registered image (`--from=<image-ref>`).
    Image(String),
}

/// Host-side layer/artifact import instruction (`IMPORT` under `# syntax=ghcr.io/nai-vm/syntax:1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOp {
    pub from: ImportSource,
    /// Optional disk ID produced by an upstream `RUN --mount=type=disk,id=<id>` stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    /// Optional diff base `(stage_idx, disk_id)` for host-side `import_raw_diff_to_layer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_base: Option<(usize, String)>,
    /// Optional lineage JSON path exported from `from` stage (`os_version`, `os_build`, `dyld_uuid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<String>,
    /// Optional NVRAM `aux.img` path exported from `from` stage or context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux: Option<String>,
    /// Optional detached `kernelcache.im4p` path exported from `from` stage or context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    /// Optional output image kind override (`macos`, `linux`, or `data-disk`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ImageKind>,
    /// Versioned machine contract selected by IMPORT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<MachineType>,
    /// Optional rootfs filesystem kind override (`apfs` or `ext4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs: Option<RootfsFsKind>,
}

impl ImportOp {
    pub fn display_instruction(&self) -> String {
        let mut parts = vec!["IMPORT".to_string()];
        match &self.from {
            ImportSource::Context => {}
            ImportSource::Stage(s) => parts.push(format!("--from=stage:{s}")),
            ImportSource::Image(r) => parts.push(format!("--from={r}")),
        }
        if let Some(ref d) = self.disk {
            parts.push(format!("disk={d}"));
        }
        if let Some((bs, bd)) = &self.diff_base {
            parts.push(format!("diff-base=stage:{bs}:{bd}"));
        }
        if let Some(ref l) = self.lineage {
            parts.push(format!("lineage={l}"));
        }
        if let Some(ref a) = self.aux {
            parts.push(format!("aux={a}"));
        }
        if let Some(ref k) = self.kernel {
            parts.push(format!("kernel={k}"));
        }
        if let Some(kind) = self.kind {
            let ks = match kind {
                ImageKind::System => "system",
                ImageKind::DataDisk => "data-disk",
            };
            parts.push(format!("kind={ks}"));
        }
        if let Some(boot) = self.boot {
            let bs = match boot {
                MachineType::Vphone600apV1 => "vphone600ap-v1",
                MachineType::VmappleV1 => "vmapple-v1",
                MachineType::NaiVirtArm64V1 => "nai-virt-arm64-v1",
            };
            parts.push(format!("machine={bs}"));
        }
        if let Some(fs) = self.fs {
            let fss = match fs {
                RootfsFsKind::Apfs => "apfs",
                RootfsFsKind::Ext4 => "ext4",
            };
            parts.push(format!("fs={fss}"));
        }
        parts.join(" ")
    }
}

/// One normalized build step inside a stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BuildStep {
    /// Pure metadata instruction (`ENV`, `WORKDIR`, `USER`, `CMD`, `ENTRYPOINT`, `EXPOSE`, `LABEL`,
    /// `ARG`, `SHELL`). Never writes disk or seals a layer, yet participates in subsequent
    /// `CacheKey` calculation.
    Meta(MetaOp),
    /// Filesystem copy (`COPY` or local `ADD`) from context, earlier stage, or external image.
    Copy(CopyOp),
    /// Command execution inside the build session (`RUN`).
    Run(RunOp),
    /// Zero-VM host-side layer/metadata/kernel import (`IMPORT` under `# syntax=ghcr.io/nai-vm/syntax:1`).
    Import(ImportOp),
}

impl BuildStep {
    /// Human-readable one-line summary for build logs and OCI `history.created_by` (redacts secret values).
    pub fn display_instruction(&self) -> String {
        match self {
            BuildStep::Meta(m) => m.display_instruction(),
            BuildStep::Copy(c) => c.display_instruction(),
            BuildStep::Run(r) => r.display_instruction(),
            BuildStep::Import(i) => i.display_instruction(),
        }
    }

    pub fn mutates_disk(&self) -> bool {
        !matches!(self, BuildStep::Meta(_) | BuildStep::Import(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MetaOp {
    Arg {
        name: String,
        value: Option<String>,
    },
    Env {
        pairs: Vec<(String, String)>,
    },
    Workdir {
        /// Always normalized POSIX path (resolved against prior WORKDIR).
        path: String,
    },
    User {
        user: String,
    },
    Cmd {
        argv: Vec<String>,
        shell_form: bool,
    },
    Entrypoint {
        argv: Vec<String>,
        shell_form: bool,
    },
    Expose {
        ports: Vec<String>,
    },
    Label {
        pairs: Vec<(String, String)>,
    },
    Shell {
        argv: Vec<String>,
    },
    Volume {
        paths: Vec<String>,
    },
}

impl MetaOp {
    pub fn display_instruction(&self) -> String {
        match self {
            MetaOp::Arg { name, value } => match value {
                Some(v) => format!("ARG {name}={v}"),
                None => format!("ARG {name}"),
            },
            MetaOp::Env { pairs } => {
                let joined = pairs
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("ENV {joined}")
            }
            MetaOp::Workdir { path } => format!("WORKDIR {path}"),
            MetaOp::User { user } => format!("USER {user}"),
            MetaOp::Cmd { argv, .. } => {
                format!("CMD {}", serde_json::to_string(argv).unwrap_or_default())
            }
            MetaOp::Entrypoint { argv, .. } => {
                format!(
                    "ENTRYPOINT {}",
                    serde_json::to_string(argv).unwrap_or_default()
                )
            }
            MetaOp::Expose { ports } => format!("EXPOSE {}", ports.join(" ")),
            MetaOp::Label { pairs } => {
                let joined = pairs
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("LABEL {joined}")
            }
            MetaOp::Shell { argv } => {
                format!("SHELL {}", serde_json::to_string(argv).unwrap_or_default())
            }
            MetaOp::Volume { paths } => {
                format!(
                    "VOLUME {}",
                    serde_json::to_string(paths).unwrap_or_default()
                )
            }
        }
    }

    /// Apply this metadata step onto an in-memory `ImageRuntimeConfig`.
    pub fn apply_to_runtime_config(&self, cfg: &mut ImageRuntimeConfig) {
        match self {
            MetaOp::Arg { .. } | MetaOp::Shell { .. } => {}
            MetaOp::Env { pairs } => {
                for (k, v) in pairs {
                    cfg.env.insert(k.clone(), v.clone());
                }
            }
            MetaOp::Workdir { path } => {
                cfg.workdir = Some(path.clone());
            }
            MetaOp::User { user } => {
                cfg.user = Some(user.clone());
            }
            MetaOp::Cmd { argv, .. } => {
                cfg.cmd = argv.clone();
            }
            MetaOp::Entrypoint { argv, .. } => {
                cfg.entrypoint = argv.clone();
                // Docker spec: setting ENTRYPOINT resets inherited CMD unless CMD is set afterwards.
                cfg.cmd.clear();
            }
            MetaOp::Expose { ports } => {
                for p in ports {
                    if !cfg.exposed_ports.contains(p) {
                        cfg.exposed_ports.push(p.clone());
                    }
                }
            }
            MetaOp::Label { pairs } => {
                for (k, v) in pairs {
                    cfg.labels.insert(k.clone(), v.clone());
                }
            }
            MetaOp::Volume { paths } => {
                for p in paths {
                    if !cfg.volumes.contains(p) {
                        cfg.volumes.push(p.clone());
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CopySource {
    Context {
        paths: Vec<String>,
    },
    Inline {
        filename: String,
        content: Vec<u8>,
    },
    Stage {
        stage_idx: usize,
        paths: Vec<String>,
    },
    Image {
        reference: String,
        paths: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyOp {
    pub source: CopySource,
    /// Normalized POSIX destination path inside the guest (trailing `/` preserved when directory).
    pub dest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chmod: Option<String>,
    #[serde(default)]
    pub unpack_archive: bool,
    #[serde(default = "default_true")]
    pub strip_quarantine: bool,
}

fn default_true() -> bool {
    true
}

impl CopyOp {
    pub fn display_instruction(&self) -> String {
        let verb = if self.unpack_archive { "ADD" } else { "COPY" };
        let mut flags = Vec::new();
        if let CopySource::Stage { stage_idx, .. } = &self.source {
            flags.push(format!("--from=stage:{stage_idx}"));
        } else if let CopySource::Image { reference, .. } = &self.source {
            flags.push(format!("--from={reference}"));
        }
        if let Some(ref c) = self.chown {
            flags.push(format!("--chown={c}"));
        }
        if let Some(ref m) = self.chmod {
            flags.push(format!("--chmod={m}"));
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!("{} ", flags.join(" "))
        };
        let srcs = match &self.source {
            CopySource::Context { paths }
            | CopySource::Stage { paths, .. }
            | CopySource::Image { paths, .. } => paths.join(" "),
            CopySource::Inline { filename, .. } => format!("<<{filename}"),
        };
        format!("{verb} {flag_str}{srcs} {}", self.dest)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunCommand {
    Shell { script: String, shell: Vec<String> },
    Exec { argv: Vec<String> },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheSharing {
    #[default]
    Shared,
    Private,
    Locked,
}

/// Source of a standard Docker BuildKit `RUN --mount=type=bind` mount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BindSource {
    /// Build context directory (default when `from=` is omitted).
    Context,
    /// Earlier stage in the same Dockerfile (`from=<stage-name|index>`).
    Stage { stage_idx: usize },
    /// External or local OCI image (`from=<image-ref>`, e.g. `from=macos:26.5-base`).
    Image { reference: String },
}

fn fnv1a_64_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in input.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

impl BindSource {
    /// Deterministic short slot identifier (`<= 18` ASCII bytes, fitting safely within
    /// `VIRTIO_BLK_ID_BYTES = 20` for VirtIO-BLK serial matching and `virtio-fs` tags).
    pub fn slot_id(&self, readonly: bool) -> String {
        match self {
            BindSource::Context => {
                if readonly {
                    "bind-ctx-ro".to_string()
                } else {
                    "bind-ctx-rw".to_string()
                }
            }
            BindSource::Stage { stage_idx } => format!("bind-stg-{stage_idx}"),
            BindSource::Image { reference } => {
                let digest = fnv1a_64_hex(reference);
                format!("bind-img-{}", &digest[..8])
            }
        }
    }
}

fn default_bind_readonly() -> bool {
    true
}

/// Backing source of a `# syntax=ghcr.io/nai-vm/syntax:1` `RUN --mount=type=disk` block device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiskMountSource {
    /// Allocate a fresh host sparse raw disk of `size_bytes`.
    NewSparse { size_bytes: u64 },
    /// Derive from a disk artifact produced by an earlier stage (`from=<stage>:<disk_id>`).
    FromStage { stage_idx: usize, disk_id: String },
}

/// Access mode for a `RUN --mount=type=disk` block device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskMountAccess {
    #[default]
    ReadWrite,
    /// Host APFS `clonefile` CoW clone of the upstream stage disk before RW attachment.
    Cow,
    ReadOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunMount {
    /// Standard Docker BuildKit `RUN --mount=type=bind[,from=...],source=...,target=...[,ro|rw]`.
    Bind {
        from: BindSource,
        source: String,
        target: String,
        #[serde(default = "default_bind_readonly")]
        readonly: bool,
    },
    /// `# syntax=ghcr.io/nai-vm/syntax:1` host sparse/CoW raw `virtio-blk` disk mount (`$NAI_DISK_<ID>`).
    Disk {
        id: String,
        source: DiskMountSource,
        #[serde(default)]
        mode: DiskMountAccess,
    },
    Cache {
        id: String,
        target: String,
        #[serde(default)]
        sharing: CacheSharing,
        #[serde(default)]
        readonly: bool,
    },
    Secret {
        id: String,
        target: String,
        #[serde(default = "default_secret_mode")]
        mode: String,
        #[serde(default)]
        required: bool,
    },
}

impl RunMount {
    /// Environment variable name exposed to Guest `RUN` commands for a `type=disk` mount
    /// (e.g. `id = "preboot"` -> `"NAI_DISK_PREBOOT"`).
    pub fn disk_env_var(disk_id: &str) -> String {
        let upper: String = disk_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("NAI_DISK_{upper}")
    }

    /// VirtIO-BLK serial identifier for a `type=disk` mount (<= 20 bytes).
    pub fn disk_serial(disk_id: &str) -> String {
        let mut s = format!("disk-{disk_id}");
        if s.len() > 20 {
            let hex = fnv1a_64_hex(disk_id);
            s = format!("disk-{}", &hex[..12]);
        }
        s
    }
}

fn default_secret_mode() -> String {
    "0400".to_string()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunNetworkMode {
    #[default]
    Default,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOp {
    pub command: RunCommand,
    #[serde(default)]
    pub mounts: Vec<RunMount>,
    #[serde(default)]
    pub network: RunNetworkMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl RunOp {
    /// Human-readable instruction string; secret mounts record ONLY their `id` & `target` (never values).
    pub fn display_instruction(&self) -> String {
        let mut prefix = String::from("RUN ");
        for m in &self.mounts {
            match m {
                RunMount::Bind {
                    from,
                    source,
                    target,
                    readonly,
                } => {
                    let from_str = match from {
                        BindSource::Context => String::new(),
                        BindSource::Stage { stage_idx } => format!(",from=stage:{stage_idx}"),
                        BindSource::Image { reference } => format!(",from={reference}"),
                    };
                    let mode_str = if *readonly { ",ro" } else { ",rw" };
                    prefix.push_str(&format!(
                        "--mount=type=bind{from_str},source={source},target={target}{mode_str} "
                    ));
                }
                RunMount::Disk { id, source, mode } => {
                    let src_str = match source {
                        DiskMountSource::NewSparse { size_bytes } => {
                            format!("size={size_bytes}")
                        }
                        DiskMountSource::FromStage { stage_idx, disk_id } => {
                            format!("from=stage:{stage_idx}:{disk_id}")
                        }
                    };
                    let mode_str = match mode {
                        DiskMountAccess::ReadWrite => "rw",
                        DiskMountAccess::Cow => "cow",
                        DiskMountAccess::ReadOnly => "ro",
                    };
                    prefix.push_str(&format!(
                        "--mount=type=disk,id={id},{src_str},mode={mode_str} "
                    ));
                }
                RunMount::Cache { id, target, .. } => {
                    prefix.push_str(&format!("--mount=type=cache,id={id},target={target} "));
                }
                RunMount::Secret { id, target, .. } => {
                    prefix.push_str(&format!("--mount=type=secret,id={id},target={target} "));
                }
            }
        }
        if self.network == RunNetworkMode::None {
            prefix.push_str("--network=none ");
        }
        match &self.command {
            RunCommand::Shell { script, .. } => {
                let compact = script.lines().collect::<Vec<_>>().join(" \\n ");
                format!("{prefix}{compact}")
            }
            RunCommand::Exec { argv } => {
                format!(
                    "{prefix}{}",
                    serde_json::to_string(argv).unwrap_or_default()
                )
            }
        }
    }
}

/// Normalize a POSIX path relative to `base_workdir`, collapsing `.` and `..` without touching host FS.
pub fn normalize_posix_path(base_workdir: &str, raw: &str) -> String {
    let trailing_slash = raw.ends_with('/') && raw != "/";
    let combined = if raw.starts_with('/') {
        raw.to_string()
    } else if base_workdir.ends_with('/') {
        format!("{base_workdir}{raw}")
    } else {
        format!("{base_workdir}/{raw}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    };
    if trailing_slash && out != "/" {
        out.push('/');
    }
    out
}

/// Helper to return a `PathBuf` copy of a normalized guest path.
pub fn guest_path_buf(base_workdir: &str, raw: &str) -> PathBuf {
    PathBuf::from(normalize_posix_path(base_workdir, raw))
}
