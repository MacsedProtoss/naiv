//! CLI argument definitions and platform dispatch for `nai image init`, `nai image ipsw`, and
//! hidden `nai __internal-mkrootfs` (macOS Apple Silicon host-only implementation lives in
//! `init_macos.rs`).

use crate::client::NaiClient;
use crate::output::OutputCtx;
use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use std::path::PathBuf;

#[cfg(target_os = "macos")]
#[path = "init_macos.rs"]
mod host;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum InitVariant {
    /// Unmodified Apple SSV macOS base + offline Data injection of `nai-agent` (default).
    Stock,
    /// Layered minimal headless macOS (`preboot + core`, default Rosetta-stripped).
    Headless,
    /// Layered minimal GUI macOS (`preboot + core + gui`, shares Layer 0/1 with headless).
    Gui,
}

impl InitVariant {
    #[allow(dead_code)]
    pub fn as_lineage_variant(self) -> &'static str {
        match self {
            Self::Stock => "stock",
            Self::Headless | Self::Gui => "minimal",
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct InitArgs {
    /// Target macOS release (`macos:latest`, `macos:26.5`, or `macos:26.5-25F71`).
    #[arg(default_value = "macos:latest")]
    pub target: String,

    /// Base image variant: `stock` (default), `headless` (minimal CLI), or `gui` (minimal desktop).
    #[arg(long, value_enum, default_value_t = InitVariant::Stock)]
    pub variant: InitVariant,

    /// Custom kernel registered via `nai kernel` (e.g. `naios`) or path to a local `.im4p` file.
    #[arg(long)]
    pub kernel: Option<String>,

    /// Explicit source: local `.ipsw` path, official IPSW URL, or local base image name.
    #[arg(long, help_heading = "Advanced Options")]
    pub from: Option<String>,

    /// Rootless Builder VM image for APFS offline preparation (never invokes host `sudo`).
    #[arg(long, env = "NAI_BUILDER_IMAGE", help_heading = "Advanced Options")]
    pub builder_image: Option<String>,

    /// Additional or custom output image tag(s) (repeatable).
    #[arg(short = 't', long = "tag", help_heading = "Advanced Options")]
    pub tags: Vec<String>,

    /// Logical virtual disk capacity (e.g. `64G`, `100G`).
    #[arg(long, default_value = "64G", help_heading = "Advanced Options")]
    pub disk_size: String,

    /// Default guest administrator account name.
    #[arg(long, default_value = "nai", help_heading = "Advanced Options")]
    pub user: String,

    /// Default guest administrator account password.
    #[arg(long, default_value = "nai", help_heading = "Advanced Options")]
    pub password: String,

    /// Skip capturing a default local APFS Warm Snapshot after initialization.
    #[arg(long = "no-snapshot", help_heading = "Advanced Options")]
    pub no_snapshot: bool,

    /// Keep x86_64/Rosetta slices when building `headless`/`gui` variants (stripped by default).
    #[arg(long = "keep-rosetta", help_heading = "Advanced Options")]
    pub keep_rosetta: bool,

    /// Escape hatch: skip injecting `nai-agent` (raw OS import only).
    #[arg(long = "no-agent", help_heading = "Advanced Options")]
    pub no_agent: bool,
}

#[derive(Subcommand, Debug)]
pub enum IpswCmd {
    /// List cached local IPSW files (add `--remote` to query Apple's public IPSW catalog).
    Ls {
        #[arg(long)]
        remote: bool,
    },
    /// Remove cached `.ipsw` downloads from `<data_dir>/cache/ipsw/`.
    Prune {
        /// Keep the newest cached IPSW file and remove older ones.
        #[arg(long)]
        keep_latest: bool,
    },
}

/// Hidden internal worker subcommand (`nai __internal-mkrootfs`) invoked either under `sudo` on
/// host or mounted read-only via `virtio-fs` inside a rootless `--builder-image` VM.
#[derive(Subcommand, Debug)]
pub enum InternalMkrootfsCmd {
    /// Prepare a Stock macOS `root.raw` Data volume offline (leaves SSV System untouched).
    Stock {
        #[arg(long)]
        root_disk: PathBuf,
        #[arg(long)]
        is_block_dev: bool,
        #[arg(long)]
        agent_bin: Option<PathBuf>,
        #[arg(long)]
        inject_agent: bool,
        #[arg(long)]
        user: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
    /// Run pure-Rust `layered` minimal stripping (`preboot + core [+ gui]`).
    Layered {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        os_tag: String,
        #[arg(long, default_value_t = 64)]
        virtual_size_gib: u64,
        #[arg(long)]
        with_gui: bool,
        #[arg(long)]
        strip_rosetta: bool,
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long)]
        netinit_bin: Option<PathBuf>,
        #[arg(long, default_value = "admin")]
        gui_user: String,
        #[arg(long, default_value = "admin")]
        gui_password: String,
        #[arg(long, default_value = "zstd")]
        compression: String,
        #[arg(long)]
        raw_only: bool,
        #[arg(long)]
        keep_raw: bool,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
}

pub fn handle_internal_mkrootfs(cmd: InternalMkrootfsCmd) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        host::handle_internal_mkrootfs(cmd)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cmd;
        anyhow::bail!("`nai __internal-mkrootfs` is only supported on Apple Silicon macOS hosts")
    }
}

pub async fn handle_init(client: &NaiClient, args: InitArgs, out: OutputCtx) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        if client.is_remote() {
            anyhow::bail!(
                "`nai image init` builds local macOS APFS base images and is only supported on a local macOS host (not over `--endpoint`)"
            );
        }
        host::handle_init(client, args, out).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (client, args, out);
        anyhow::bail!(
            "`nai image init` builds local macOS APFS base images and is only supported on Apple Silicon macOS hosts"
        )
    }
}

pub async fn handle_ipsw(client: &NaiClient, sub: IpswCmd, out: OutputCtx) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        host::handle_ipsw(client, sub, out).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (client, sub, out);
        anyhow::bail!(
            "`nai image ipsw` manages local macOS IPSW caches and is only supported on Apple Silicon macOS hosts"
        )
    }
}
