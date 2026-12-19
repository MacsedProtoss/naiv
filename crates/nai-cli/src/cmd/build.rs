use crate::error::ExitCodeError;
use anyhow::Result;
use clap::{Args, ValueEnum};
use std::path::PathBuf;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum BuildProgress {
    Auto,
    Plain,
    Tty,
}

#[derive(Args, Debug)]
pub struct BuildArgs {
    /// Build context directory (default `.`).
    #[arg(default_value = ".")]
    pub context: PathBuf,
    /// Path to the Dockerfile (default `<CONTEXT>/Dockerfile`).
    #[arg(short = 'f', long = "file")]
    pub file: Option<PathBuf>,
    /// Name and optionally tag in `name:tag` format (repeatable).
    #[arg(short = 't', long = "tag")]
    pub tags: Vec<String>,
    /// Set build-time variables (`KEY=VALUE`, repeatable).
    #[arg(long = "build-arg")]
    pub build_args: Vec<String>,
    /// Set the target build stage to build.
    #[arg(long)]
    pub target: Option<String>,
    /// Do not use cache when building the image.
    #[arg(long)]
    pub no_cache: bool,
    /// Squash all changes relative to `FROM` into a single `.zstd.obd` delta layer.
    #[arg(long)]
    pub squash: bool,
    /// Type of progress output (`auto`, `plain`, `tty`).
    #[arg(long, value_enum, default_value_t = BuildProgress::Auto)]
    pub progress: BuildProgress,
    /// Override default machine profile of the built image (`headless` or `gui`).
    #[arg(long)]
    pub profile: Option<String>,
    /// Number of vCPUs allocated to the temporary builder VM.
    #[arg(long, alias = "cpu")]
    pub cpus: Option<u32>,
    /// Memory allocated to the temporary builder VM (e.g. `4G`, `4096M`, or MiB).
    #[arg(short = 'm', long = "memory", aliases = ["mem", "ram-mb"])]
    pub memory: Option<String>,
    /// Keep the temporary builder VM if a build step fails (for debugging).
    #[arg(long)]
    pub keep_failed_vm: bool,
    /// Explicitly capture modified `aux.img` instead of inheriting from `FROM`.
    #[arg(long)]
    pub capture_aux: bool,
}

pub fn handle(_args: BuildArgs) -> Result<()> {
    Err(ExitCodeError::new(
        2,
        "`nai build` is not yet implemented.",
    )
    .with_hint(
        "use `nai image import-raw`, `nai image import-ipsw`, or `nai snapshot create` in the meantime.",
    )
    .into())
}
