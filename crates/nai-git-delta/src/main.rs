//! `nai-git-delta` CLI (`naiv git-delta ...`).
//!
//! Default output format is a standard PAX/USTAR `tar` stream with OCI `.wh.` whiteouts
//! (zero `/tmp` worktree staging, pipes directly into `naiv pack --tar -`). Pass `--format jsonl`
//! to emit a JSONL `FsOp` manifest for debugging or `naiv pack --apply -`.

use anyhow::{bail, Result};
use clap::{Parser, ValueEnum};
use nai_git_delta::{
    create_pipe_scratch_dir, detect_local_branch, produce_full_git_ops,
    produce_incremental_git_ops, stream_full_git_tar, stream_incremental_git_tar, write_ops_jsonl,
    FsOp,
};
use std::io::BufWriter;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Tar,
    Jsonl,
}

#[derive(Parser)]
#[command(
    name = "nai-git-delta",
    about = "Emit a minimal Git delta stream (default: standard tar with OCI .wh. whiteouts) to pipe into `naiv pack --tar -`"
)]
struct Cli {
    /// Local Git repository path (default `.`).
    #[arg(default_value = ".")]
    repo: PathBuf,

    /// Previous synced commit SHA (omit or pass empty string for a clean full base snapshot).
    #[arg(long)]
    from_commit: Option<String>,

    /// Git branch name written to `.git/HEAD` & `.git/refs/heads/<branch>`. Auto-detected when not detached.
    #[arg(long)]
    branch: Option<String>,

    /// Target Git revision to snapshot or sync to (default `HEAD`).
    #[arg(long, default_value = "HEAD")]
    rev: String,

    /// Canonical `origin` remote URL written to `.git/config` (strips HTTP credentials if omitted).
    #[arg(long)]
    remote_url: Option<String>,

    /// Destination prefix inside the target disk (default `/`, e.g. `/repo`).
    #[arg(long, default_value = "/")]
    dest: String,

    /// Output stream format (`tar` zero-/tmp streaming default, or `jsonl` manifest).
    #[arg(long, value_enum, default_value_t = OutputFormat::Tar)]
    format: OutputFormat,

    /// Optional caller-owned scratch directory (only used with `--format jsonl`).
    #[arg(long)]
    scratch: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let branch = match cli
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b) => b.to_string(),
        None => match detect_local_branch(&cli.repo) {
            Some(b) => b,
            None => bail!(
                "repository at {} is on a detached HEAD; pass --branch <name>",
                cli.repo.display()
            ),
        },
    };
    let old_sha = cli
        .from_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if cli.format == OutputFormat::Tar {
        let stdout = std::io::stdout();
        let writer = BufWriter::with_capacity(256 * 1024, stdout.lock());
        match old_sha {
            Some(old) => {
                stream_incremental_git_tar(
                    &cli.repo,
                    &branch,
                    old,
                    &cli.rev,
                    &cli.dest,
                    cli.remote_url.as_deref(),
                    writer,
                )?;
            }
            None => {
                stream_full_git_tar(
                    &cli.repo,
                    &branch,
                    &cli.rev,
                    &cli.dest,
                    cli.remote_url.as_deref(),
                    writer,
                )?;
            }
        }
        return Ok(());
    }

    let (scratch_dir, emit_cleanup) = match cli.scratch {
        Some(p) => {
            std::fs::create_dir_all(&p)?;
            (p, false)
        }
        None => (create_pipe_scratch_dir()?, true),
    };

    let res = match old_sha {
        Some(old) => produce_incremental_git_ops(
            &cli.repo,
            &branch,
            old,
            &cli.rev,
            &cli.dest,
            cli.remote_url.as_deref(),
            &scratch_dir,
        ),
        None => produce_full_git_ops(
            &cli.repo,
            &branch,
            &cli.rev,
            &cli.dest,
            cli.remote_url.as_deref(),
            &scratch_dir,
        ),
    };

    let mut ops = match res {
        Ok(ops) => ops,
        Err(e) => {
            if emit_cleanup {
                let _ = std::fs::remove_dir_all(&scratch_dir);
            }
            return Err(e);
        }
    };

    if ops.is_empty() {
        if emit_cleanup {
            let _ = std::fs::remove_dir_all(&scratch_dir);
        }
        return Ok(());
    }

    if emit_cleanup {
        ops.push(FsOp::CleanupDir { path: scratch_dir });
    }
    write_ops_jsonl(&ops, std::io::stdout().lock())?;
    Ok(())
}
