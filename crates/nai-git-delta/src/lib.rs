//! `nai-git-delta` — standalone pure-Rust Git incremental change-set producer.
//!
//! Zero C dependencies, zero OCI/APFS/ext4 coupling. Produces a standard JSONL `FsOp` stream
//! (worktree diff via single-process `git cat-file --batch` + append-only `.pack/.idx/.rev` +
//! updated refs/index) designed to pipe straight into `naiv pack --apply -` (or any other consumer).

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use url::Url;
use walkdir::WalkDir;

/// Standard JSONL wire operation exchanged over pipes with `naiv pack --apply -`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FsOp {
    Mkdir {
        path: String,
        #[serde(default = "default_dir_mode")]
        mode: u16,
    },
    Put {
        path: String,
        src: PathBuf,
        #[serde(default = "default_file_mode")]
        mode: u16,
        #[serde(default)]
        mtime_sec: u64,
        #[serde(default)]
        mtime_nsec: u32,
    },
    Symlink {
        path: String,
        target: String,
    },
    Delete {
        path: String,
    },
    CleanupDir {
        path: PathBuf,
    },
}

fn default_dir_mode() -> u16 {
    0o755
}

fn default_file_mode() -> u16 {
    0o644
}

pub fn write_ops_jsonl<W: Write>(ops: &[FsOp], mut out: W) -> Result<()> {
    for op in ops {
        serde_json::to_writer(&mut out, op)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}

pub fn normalize_disk_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_string());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            bail!("unsafe path component in '{raw}'");
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn join_disk_path(prefix: &str, rel: &str) -> String {
    let clean = rel.trim_start_matches('/');
    if prefix == "/" {
        format!("/{clean}")
    } else if clean.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{clean}")
    }
}

fn validate_rel_path(rel: &str) -> Result<()> {
    ensure!(
        !rel.is_empty() && !rel.starts_with('/'),
        "invalid relative path: {rel}"
    );
    for seg in rel.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != ".." && !seg.contains('\0'),
            "unsafe path segment in '{rel}'"
        );
    }
    Ok(())
}

/// Strip embedded `userinfo@` credentials from `http://` / `https://` Git remote URLs using `url`.
pub fn strip_http_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut u) = Url::parse(trimmed) {
        if matches!(u.scheme(), "http" | "https")
            && (!u.username().is_empty() || u.password().is_some())
        {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            return u.to_string();
        }
    }
    trimmed.to_string()
}

fn run_git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .with_context(|| format!("invoke git {:?}", args))?;
    if !out.status.success() {
        bail!(
            "git {:?} failed in {} (exit {:?}): {}",
            args,
            repo.display(),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

fn run_git_str(repo: &Path, args: &[&str]) -> Result<String> {
    let bytes = run_git(repo, args)?;
    Ok(String::from_utf8_lossy(&bytes).trim().to_string())
}

pub fn detect_local_branch(repo: &Path) -> Option<String> {
    run_git_str(repo, &["symbolic-ref", "--short", "-q", "HEAD"])
        .ok()
        .filter(|s| !s.is_empty())
}

pub fn git_head_info(
    repo: &Path,
    rev: &str,
    remote_url_override: Option<&str>,
) -> Result<(String, u64, Option<String>)> {
    let sha = run_git_str(
        repo,
        &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
    )?;
    let ts_str = run_git_str(repo, &["show", "-s", "--format=%ct", &sha])?;
    let ts: u64 = ts_str.parse().unwrap_or(1_700_000_000);
    let url = match remote_url_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => Some(strip_http_url_credentials(explicit)),
        None => run_git_str(repo, &["remote", "get-url", "origin"])
            .ok()
            .map(|u| strip_http_url_credentials(&u)),
    };
    Ok((sha, ts, url))
}

fn ensure_commit_present(repo: &Path, sha: &str) -> Result<bool> {
    let ok = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        return Ok(true);
    }
    let _ = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["fetch", "--no-tags", "origin", sha])
        .status();
    let ok_after = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok_after {
        return Ok(true);
    }
    let _ = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["fetch", "--unshallow", "--no-tags", "origin"])
        .status();
    Ok(Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false))
}

fn normalize_git_config(repo: &Path) -> Result<()> {
    for (k, v) in [
        ("core.ignorecase", "false"),
        ("core.checkStat", "minimal"),
        ("core.trustctime", "false"),
        ("gc.auto", "0"),
        ("fetch.unpackLimit", "1"),
        ("transfer.unpackLimit", "1"),
        ("receive.unpackLimit", "1"),
    ] {
        run_git(repo, &["config", k, v])?;
    }
    Ok(())
}

/// Extract multiple blobs in ONE single `git cat-file --batch` subprocess.
fn batch_read_blobs(repo: &Path, shas: &[String]) -> Result<Vec<Vec<u8>>> {
    if shas.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn git cat-file --batch")?;

    let mut stdin = child.stdin.take().context("take git cat-file stdin")?;
    let input_shas = shas.to_vec();
    let writer_thread = std::thread::spawn(move || -> std::io::Result<()> {
        for sha in &input_shas {
            stdin.write_all(sha.as_bytes())?;
            stdin.write_all(b"\n")?;
        }
        stdin.flush()?;
        Ok(())
    });

    let stdout = child.stdout.take().context("take git cat-file stdout")?;
    let mut reader = BufReader::with_capacity(256 * 1024, stdout);
    let mut results = Vec::with_capacity(shas.len());
    let mut header = String::new();

    for expected_sha in shas {
        header.clear();
        let n = reader.read_line(&mut header)?;
        ensure!(
            n > 0,
            "unexpected EOF from git cat-file --batch for {expected_sha}"
        );
        let parts: Vec<&str> = header.trim_end().split_whitespace().collect();
        ensure!(
            parts.len() >= 3 && parts[1] != "missing",
            "git cat-file --batch missing/unexpected header: {}",
            header.trim_end()
        );
        let size: usize = parts[2]
            .parse()
            .with_context(|| format!("parse blob size in '{}'", header.trim_end()))?;
        let mut buf = vec![0u8; size];
        reader.read_exact(&mut buf)?;
        let mut nl = [0u8; 1];
        reader.read_exact(&mut nl)?;
        results.push(buf);
    }

    writer_thread
        .join()
        .map_err(|_| anyhow::anyhow!("cat-file stdin writer panicked"))??;
    let status = child.wait()?;
    ensure!(
        status.success(),
        "git cat-file --batch exited with {status}"
    );
    Ok(results)
}

/// Produce a full cold base `FsOp` list in `scratch_dir` (`git init` + `fetch` + `repack -a -d --write-bitmap-index`).
pub fn produce_full_git_ops(
    src_repo: &Path,
    branch: &str,
    rev: &str,
    dest_raw: &str,
    remote_url_override: Option<&str>,
    scratch_dir: &Path,
) -> Result<Vec<FsOp>> {
    let dest = normalize_disk_path(dest_raw)?;
    let (new_commit, _, repo_url) = git_head_info(src_repo, rev, remote_url_override)?;
    let stage = scratch_dir.join("stage");
    if stage.exists() {
        std::fs::remove_dir_all(&stage)?;
    }
    std::fs::create_dir_all(&stage)?;

    run_git(&stage, &["init", "--quiet"])?;
    normalize_git_config(&stage)?;
    let src_str = src_repo.display().to_string();
    run_git(
        &stage,
        &["fetch", "--quiet", "--no-tags", &src_str, &new_commit],
    )?;
    run_git(&stage, &["checkout", "--quiet", "-B", branch, "FETCH_HEAD"])?;
    if let Some(ref url) = repo_url {
        run_git(&stage, &["remote", "add", "origin", url])?;
        run_git(
            &stage,
            &[
                "update-ref",
                &format!("refs/remotes/origin/{branch}"),
                &new_commit,
            ],
        )?;
        let _ = run_git(
            &stage,
            &[
                "branch",
                &format!("--set-upstream-to=origin/{branch}"),
                branch,
            ],
        );
    }
    let fetch_head = stage.join(".git/FETCH_HEAD");
    if fetch_head.exists() {
        let _ = std::fs::remove_file(&fetch_head);
    }
    run_git(
        &stage,
        &["repack", "-a", "-d", "-q", "--write-bitmap-index"],
    )?;
    let logs_dir = stage.join(".git/logs");
    if logs_dir.exists() {
        let _ = std::fs::remove_dir_all(&logs_dir);
    }
    let _ = Command::new("git")
        .arg("-C")
        .arg(&stage)
        .args(["update-index", "--refresh", "-q"])
        .status();

    let mut ops = Vec::new();
    if dest != "/" {
        ops.push(FsOp::Mkdir {
            path: dest.clone(),
            mode: 0o755,
        });
    }
    for entry in WalkDir::new(&stage).follow_links(false).sort_by_file_name() {
        let entry = entry?;
        let path = entry.path();
        if path == stage {
            continue;
        }
        let rel = path.strip_prefix(&stage)?;
        let rel_str = rel.to_str().context("non-UTF-8 path in staged repo")?;
        if rel_str.starts_with(".git/logs")
            || rel_str == ".git/FETCH_HEAD"
            || rel_str == ".git/ORIG_HEAD"
            || rel_str == ".git/COMMIT_EDITMSG"
        {
            continue;
        }
        validate_rel_path(rel_str)?;
        let disk_path = join_disk_path(&dest, rel_str);
        let meta = entry.metadata()?;
        let ft = meta.file_type();
        if ft.is_dir() {
            ops.push(FsOp::Mkdir {
                path: disk_path,
                mode: (meta.mode() & 0o777) as u16,
            });
        } else if ft.is_symlink() {
            let target = std::fs::read_link(path)?;
            ops.push(FsOp::Symlink {
                path: disk_path,
                target: target.to_str().context("non-UTF-8 symlink")?.to_string(),
            });
        } else if ft.is_file() {
            ops.push(FsOp::Put {
                path: disk_path,
                src: path.to_path_buf(),
                mode: (meta.mode() & 0o777) as u16,
                mtime_sec: meta.mtime().max(0) as u64,
                mtime_nsec: meta.mtime_nsec().clamp(0, 999_999_999) as u32,
            });
        }
    }
    Ok(ops)
}

/// Produce a minimal incremental `FsOp` list (`old_sha -> rev`) strictly ordered as
/// `Delete` (files + newly-empty dirs) -> `Mkdir` -> `Put` / `Symlink`, plus append-only `.pack/.idx/.rev`.
pub fn produce_incremental_git_ops(
    src_repo: &Path,
    branch: &str,
    old_sha: &str,
    rev: &str,
    dest_raw: &str,
    remote_url_override: Option<&str>,
    scratch_dir: &Path,
) -> Result<Vec<FsOp>> {
    let dest = normalize_disk_path(dest_raw)?;
    let (new_commit, commit_ts, _) = git_head_info(src_repo, rev, remote_url_override)?;
    if old_sha.eq_ignore_ascii_case(&new_commit) {
        return Ok(Vec::new());
    }
    ensure!(
        ensure_commit_present(src_repo, old_sha)?,
        "previous commit {old_sha} not found in {} (and targeted fetch failed)",
        src_repo.display()
    );

    let wt_scratch = scratch_dir.join("wt");
    let git_scratch = scratch_dir.join("git");
    std::fs::create_dir_all(&wt_scratch)?;
    std::fs::create_dir_all(&git_scratch)?;

    let raw_diff = run_git(
        src_repo,
        &["diff", "--raw", "-z", "--no-renames", old_sha, &new_commit],
    )?;

    struct PendingBlob {
        rel: String,
        sha: String,
        mode: String,
    }

    let mut del_files: Vec<String> = Vec::new();
    let mut del_candidate_dirs: BTreeSet<String> = BTreeSet::new();
    let mut needed_dirs: BTreeSet<String> = BTreeSet::new();
    let mut pending_blobs: Vec<PendingBlob> = Vec::new();
    let mut gitlink_dirs: Vec<String> = Vec::new();

    let parts: Vec<&[u8]> = raw_diff.split(|&b| b == 0).collect();
    let mut idx = 0usize;
    while idx + 1 < parts.len() {
        let hdr_bytes = parts[idx];
        if hdr_bytes.is_empty() {
            break;
        }
        let path_bytes = parts[idx + 1];
        idx += 2;

        let hdr = std::str::from_utf8(hdr_bytes).context("parse git diff header")?;
        let rel = std::str::from_utf8(path_bytes).context("non-UTF-8 path in git diff")?;
        validate_rel_path(rel)?;

        let tokens: Vec<&str> = hdr.split_whitespace().collect();
        ensure!(tokens.len() >= 5, "unexpected git diff --raw header: {hdr}");
        let new_mode = tokens[1];
        let new_blob_sha = tokens[3];
        let status = tokens[4];

        if status == "D" {
            del_files.push(rel.to_string());
            let mut cur = Path::new(rel).parent();
            while let Some(p) = cur {
                if let Some(s) = p.to_str().filter(|s| !s.is_empty()) {
                    del_candidate_dirs.insert(s.to_string());
                }
                cur = p.parent();
            }
            continue;
        }

        if let Some(parent) = Path::new(rel).parent() {
            let mut acc = String::new();
            for c in parent.components() {
                let s = c.as_os_str().to_str().context("non-UTF-8 dir")?;
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(s);
                needed_dirs.insert(acc.clone());
            }
        }

        if new_mode == "160000" {
            gitlink_dirs.push(rel.to_string());
        } else {
            pending_blobs.push(PendingBlob {
                rel: rel.to_string(),
                sha: new_blob_sha.to_string(),
                mode: new_mode.to_string(),
            });
        }
    }

    let mut empty_dirs_to_delete: Vec<String> = Vec::new();
    if !del_candidate_dirs.is_empty() {
        let new_tree_out = run_git(
            src_repo,
            &["ls-tree", "-r", "-d", "--name-only", "-z", &new_commit],
        )?;
        let live_dirs: HashSet<&str> = new_tree_out
            .split(|&b| b == 0)
            .filter_map(|s| std::str::from_utf8(s).ok())
            .filter(|s| !s.is_empty())
            .collect();
        for d in del_candidate_dirs {
            if !live_dirs.contains(d.as_str()) {
                empty_dirs_to_delete.push(d);
            }
        }
        empty_dirs_to_delete.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| b.cmp(a))
        });
    }

    let shas: Vec<String> = pending_blobs.iter().map(|b| b.sha.clone()).collect();
    let payloads = batch_read_blobs(src_repo, &shas)?;

    let mut ops = Vec::with_capacity(
        del_files.len() + empty_dirs_to_delete.len() + needed_dirs.len() + pending_blobs.len() + 8,
    );
    for rel in del_files {
        ops.push(FsOp::Delete {
            path: join_disk_path(&dest, &rel),
        });
    }
    for dir in empty_dirs_to_delete {
        ops.push(FsOp::Delete {
            path: join_disk_path(&dest, &dir),
        });
    }
    for dir in needed_dirs {
        ops.push(FsOp::Mkdir {
            path: join_disk_path(&dest, &dir),
            mode: 0o755,
        });
    }
    for dir in gitlink_dirs {
        ops.push(FsOp::Mkdir {
            path: join_disk_path(&dest, &dir),
            mode: 0o755,
        });
    }
    for (item, payload) in pending_blobs.into_iter().zip(payloads.into_iter()) {
        let disk_path = join_disk_path(&dest, &item.rel);
        if item.mode == "120000" {
            let target = String::from_utf8(payload)
                .with_context(|| format!("non-UTF-8 symlink target for {}", item.rel))?;
            ops.push(FsOp::Symlink {
                path: disk_path,
                target,
            });
        } else {
            let host_out = wt_scratch.join(&item.rel);
            if let Some(p) = host_out.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&host_out, &payload)?;
            let mode: u16 = if item.mode == "100755" { 0o755 } else { 0o644 };
            ops.push(FsOp::Put {
                path: disk_path,
                src: host_out,
                mode,
                mtime_sec: commit_ts,
                mtime_nsec: 0,
            });
        }
    }

    let obj_list = run_git(
        src_repo,
        &["rev-list", "--objects", &new_commit, &format!("^{old_sha}")],
    )?;
    if !obj_list.is_empty() {
        let mut packer = Command::new("git")
            .arg("-C")
            .arg(src_repo)
            .args(["pack-objects", "--quiet", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn git pack-objects")?;
        {
            packer.stdin.as_mut().unwrap().write_all(&obj_list)?;
        }
        let pack_out = packer.wait_with_output()?;
        ensure!(
            pack_out.status.success(),
            "git pack-objects failed: {}",
            String::from_utf8_lossy(&pack_out.stderr).trim()
        );
        if !pack_out.stdout.is_empty() {
            let tmp_pack = git_scratch.join("delta.pack");
            std::fs::write(&tmp_pack, &pack_out.stdout)?;
            let idx_out = Command::new("git")
                .args([
                    "index-pack",
                    "--rev-index",
                    "-o",
                    &git_scratch.join("delta.idx").display().to_string(),
                    &tmp_pack.display().to_string(),
                ])
                .output()
                .context("run git index-pack")?;
            ensure!(
                idx_out.status.success(),
                "git index-pack failed: {}",
                String::from_utf8_lossy(&idx_out.stderr).trim()
            );
            let stdout_s = String::from_utf8_lossy(&idx_out.stdout);
            let pack_hash = stdout_s
                .split_whitespace()
                .last()
                .filter(|s| s.len() >= 40)
                .context("parse pack hash from git index-pack")?
                .to_string();

            for (src_name, ext) in [
                ("delta.pack", "pack"),
                ("delta.idx", "idx"),
                ("delta.rev", "rev"),
            ] {
                let p = git_scratch.join(src_name);
                if p.is_file() {
                    ops.push(FsOp::Put {
                        path: join_disk_path(
                            &dest,
                            &format!(".git/objects/pack/pack-{pack_hash}.{ext}"),
                        ),
                        src: p,
                        mode: 0o444,
                        mtime_sec: commit_ts,
                        mtime_nsec: 0,
                    });
                }
            }
        }
    }

    let head_path = git_scratch.join("HEAD");
    std::fs::write(&head_path, format!("ref: refs/heads/{branch}\n"))?;
    ops.push(FsOp::Put {
        path: join_disk_path(&dest, ".git/HEAD"),
        src: head_path,
        mode: 0o644,
        mtime_sec: commit_ts,
        mtime_nsec: 0,
    });

    let branch_ref_path = git_scratch.join("branch_ref");
    std::fs::write(&branch_ref_path, format!("{new_commit}\n"))?;
    ops.push(FsOp::Put {
        path: join_disk_path(&dest, &format!(".git/refs/heads/{branch}")),
        src: branch_ref_path.clone(),
        mode: 0o644,
        mtime_sec: commit_ts,
        mtime_nsec: 0,
    });
    ops.push(FsOp::Put {
        path: join_disk_path(&dest, &format!(".git/refs/remotes/origin/{branch}")),
        src: branch_ref_path,
        mode: 0o644,
        mtime_sec: commit_ts,
        mtime_nsec: 0,
    });

    let index_path = git_scratch.join("index");
    let src_at_target = run_git_str(src_repo, &["rev-parse", "HEAD"])
        .map(|h| h.eq_ignore_ascii_case(&new_commit))
        .unwrap_or(false)
        && run_git_str(src_repo, &["status", "--porcelain"])
            .map(|s| s.is_empty())
            .unwrap_or(false);
    if src_at_target && src_repo.join(".git/index").is_file() {
        std::fs::copy(src_repo.join(".git/index"), &index_path)?;
    } else {
        let rt_out = Command::new("git")
            .arg("-C")
            .arg(src_repo)
            .env("GIT_INDEX_FILE", &index_path)
            .args(["read-tree", &new_commit])
            .output()
            .context("build .git/index via git read-tree")?;
        ensure!(
            rt_out.status.success(),
            "git read-tree failed: {}",
            String::from_utf8_lossy(&rt_out.stderr).trim()
        );
    }
    ops.push(FsOp::Put {
        path: join_disk_path(&dest, ".git/index"),
        src: index_path,
        mode: 0o644,
        mtime_sec: commit_ts,
        mtime_nsec: 0,
    });

    Ok(ops)
}

pub fn create_pipe_scratch_dir() -> Result<PathBuf> {
    let p = std::env::temp_dir().join(format!("nai-git-delta-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&p)?;
    Ok(p)
}

fn tar_rel_path(dest_prefix: &str, rel: &str) -> String {
    let clean_dest = dest_prefix.trim_matches('/');
    let clean_rel = rel.trim_start_matches('/');
    if clean_dest.is_empty() {
        clean_rel.to_string()
    } else if clean_rel.is_empty() {
        clean_dest.to_string()
    } else {
        format!("{clean_dest}/{clean_rel}")
    }
}

fn tar_whiteout_path(dest_prefix: &str, rel: &str) -> String {
    let full = tar_rel_path(dest_prefix, rel);
    match full.rsplit_once('/') {
        Some((parent, name)) => format!("{parent}/.wh.{name}"),
        None => format!(".wh.{full}"),
    }
}

fn tar_append_bytes<W: Write>(
    tb: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
    mode: u32,
    mtime: u64,
) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_mode(mode);
    h.set_size(data.len() as u64);
    h.set_mtime(mtime);
    h.set_cksum();
    tb.append_data(&mut h, path, data)?;
    Ok(())
}

fn tar_append_dir<W: Write>(
    tb: &mut tar::Builder<W>,
    path: &str,
    mode: u32,
    mtime: u64,
) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Directory);
    h.set_mode(mode);
    h.set_size(0);
    h.set_mtime(mtime);
    h.set_cksum();
    tb.append_data(&mut h, path, std::io::empty())?;
    Ok(())
}

fn tar_append_symlink<W: Write>(
    tb: &mut tar::Builder<W>,
    path: &str,
    target: &str,
    mtime: u64,
) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_mode(0o777);
    h.set_size(0);
    h.set_mtime(mtime);
    tb.append_link(&mut h, path, target)?;
    Ok(())
}

/// Stream a clean full Git snapshot directly into `writer` as a standard `tar` archive
/// (auto-cleans its own temp staging dir; zero `CleanupDir` records!).
pub fn stream_full_git_tar<W: Write>(
    src_repo: &Path,
    branch: &str,
    rev: &str,
    dest_raw: &str,
    remote_url_override: Option<&str>,
    writer: W,
) -> Result<usize> {
    let dest = normalize_disk_path(dest_raw)?;
    let tmp = tempfile::tempdir().context("create temp stage dir for full git tar")?;
    let ops = produce_full_git_ops(
        src_repo,
        branch,
        rev,
        &dest,
        remote_url_override,
        tmp.path(),
    )?;
    let mut tb = tar::Builder::new(writer);
    let mut count = 0usize;
    for op in &ops {
        match op {
            FsOp::Mkdir { path, mode } => {
                let rel = path.trim_start_matches('/');
                if !rel.is_empty() {
                    tar_append_dir(&mut tb, rel, u32::from(*mode), 0)?;
                    count += 1;
                }
            }
            FsOp::Symlink { path, target } => {
                tar_append_symlink(&mut tb, path.trim_start_matches('/'), target, 0)?;
                count += 1;
            }
            FsOp::Put {
                path,
                src,
                mode,
                mtime_sec,
                ..
            } => {
                let mut f = std::fs::File::open(src)?;
                let len = f.metadata()?.len();
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_mode(u32::from(*mode));
                h.set_size(len);
                h.set_mtime(*mtime_sec);
                h.set_cksum();
                tb.append_data(&mut h, path.trim_start_matches('/'), &mut f)?;
                count += 1;
            }
            FsOp::Delete { .. } | FsOp::CleanupDir { .. } => {}
        }
    }
    tb.finish()?;
    Ok(count)
}

/// Stream a minimal incremental Git delta (`old_sha -> rev`) directly into `writer` as a standard
/// `tar` archive with OCI `.wh.` whiteouts — **ZERO `/tmp` worktree files written to disk!**
pub fn stream_incremental_git_tar<W: Write>(
    src_repo: &Path,
    branch: &str,
    old_sha: &str,
    rev: &str,
    dest_raw: &str,
    remote_url_override: Option<&str>,
    writer: W,
) -> Result<usize> {
    let dest = normalize_disk_path(dest_raw)?;
    let (new_commit, commit_ts, _) = git_head_info(src_repo, rev, remote_url_override)?;
    if old_sha.eq_ignore_ascii_case(&new_commit) {
        return Ok(0);
    }
    ensure!(
        ensure_commit_present(src_repo, old_sha)?,
        "previous commit {old_sha} not found in {} (and targeted fetch failed)",
        src_repo.display()
    );

    let raw_diff = run_git(
        src_repo,
        &["diff", "--raw", "-z", "--no-renames", old_sha, &new_commit],
    )?;

    struct PendingBlob {
        rel: String,
        sha: String,
        mode: String,
    }

    let mut del_files: Vec<String> = Vec::new();
    let mut del_candidate_dirs: BTreeSet<String> = BTreeSet::new();
    let mut needed_dirs: BTreeSet<String> = BTreeSet::new();
    let mut pending_blobs: Vec<PendingBlob> = Vec::new();
    let mut gitlink_dirs: Vec<String> = Vec::new();

    let parts: Vec<&[u8]> = raw_diff.split(|&b| b == 0).collect();
    let mut idx = 0usize;
    while idx + 1 < parts.len() {
        let hdr_bytes = parts[idx];
        if hdr_bytes.is_empty() {
            break;
        }
        let path_bytes = parts[idx + 1];
        idx += 2;
        let hdr = std::str::from_utf8(hdr_bytes).context("parse git diff header")?;
        let rel = std::str::from_utf8(path_bytes).context("non-UTF-8 path in git diff")?;
        validate_rel_path(rel)?;
        let tokens: Vec<&str> = hdr.split_whitespace().collect();
        ensure!(tokens.len() >= 5, "unexpected git diff --raw header: {hdr}");
        let new_mode = tokens[1];
        let new_blob_sha = tokens[3];
        let status = tokens[4];

        if status == "D" {
            del_files.push(rel.to_string());
            let mut cur = Path::new(rel).parent();
            while let Some(p) = cur {
                if let Some(s) = p.to_str().filter(|s| !s.is_empty()) {
                    del_candidate_dirs.insert(s.to_string());
                }
                cur = p.parent();
            }
            continue;
        }
        if let Some(parent) = Path::new(rel).parent() {
            let mut acc = String::new();
            for c in parent.components() {
                let s = c.as_os_str().to_str().context("non-UTF-8 dir")?;
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(s);
                needed_dirs.insert(acc.clone());
            }
        }
        if new_mode == "160000" {
            gitlink_dirs.push(rel.to_string());
        } else {
            pending_blobs.push(PendingBlob {
                rel: rel.to_string(),
                sha: new_blob_sha.to_string(),
                mode: new_mode.to_string(),
            });
        }
    }

    let mut empty_dirs_to_delete: Vec<String> = Vec::new();
    if !del_candidate_dirs.is_empty() {
        let new_tree_out = run_git(
            src_repo,
            &["ls-tree", "-r", "-d", "--name-only", "-z", &new_commit],
        )?;
        let live_dirs: HashSet<&str> = new_tree_out
            .split(|&b| b == 0)
            .filter_map(|s| std::str::from_utf8(s).ok())
            .filter(|s| !s.is_empty())
            .collect();
        for d in del_candidate_dirs {
            if !live_dirs.contains(d.as_str()) {
                empty_dirs_to_delete.push(d);
            }
        }
        empty_dirs_to_delete.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| b.cmp(a))
        });
    }

    let shas: Vec<String> = pending_blobs.iter().map(|b| b.sha.clone()).collect();
    let payloads = batch_read_blobs(src_repo, &shas)?;

    let mut tb = tar::Builder::new(writer);
    let mut count = 0usize;

    // 1. OCI `.wh.` whiteouts first (deleted files, then deepest-first emptied dirs).
    for rel in del_files {
        tar_append_bytes(
            &mut tb,
            &tar_whiteout_path(&dest, &rel),
            &[],
            0o644,
            commit_ts,
        )?;
        count += 1;
    }
    for dir in empty_dirs_to_delete {
        tar_append_bytes(
            &mut tb,
            &tar_whiteout_path(&dest, &dir),
            &[],
            0o644,
            commit_ts,
        )?;
        count += 1;
    }

    // 2. Directories + worktree blobs directly from memory into tar stream (ZERO /tmp files!).
    for dir in needed_dirs.into_iter().chain(gitlink_dirs.into_iter()) {
        tar_append_dir(&mut tb, &tar_rel_path(&dest, &dir), 0o755, commit_ts)?;
        count += 1;
    }
    for (item, payload) in pending_blobs.into_iter().zip(payloads.into_iter()) {
        let tpath = tar_rel_path(&dest, &item.rel);
        if item.mode == "120000" {
            let target = String::from_utf8(payload)
                .with_context(|| format!("non-UTF-8 symlink target for {}", item.rel))?;
            tar_append_symlink(&mut tb, &tpath, &target, commit_ts)?;
        } else {
            let mode = if item.mode == "100755" { 0o755 } else { 0o644 };
            tar_append_bytes(&mut tb, &tpath, &payload, mode, commit_ts)?;
        }
        count += 1;
    }

    // 3. Append-only incremental `.git/objects/pack/pack-<hash>.{pack,idx,rev}` (scoped temp dir auto-cleaned).
    let git_tmp = tempfile::tempdir().context("create scoped temp dir for git index-pack")?;
    let obj_list = run_git(
        src_repo,
        &["rev-list", "--objects", &new_commit, &format!("^{old_sha}")],
    )?;
    if !obj_list.is_empty() {
        let mut packer = Command::new("git")
            .arg("-C")
            .arg(src_repo)
            .args(["pack-objects", "--quiet", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn git pack-objects")?;
        {
            packer.stdin.as_mut().unwrap().write_all(&obj_list)?;
        }
        let pack_out = packer.wait_with_output()?;
        ensure!(
            pack_out.status.success(),
            "git pack-objects failed: {}",
            String::from_utf8_lossy(&pack_out.stderr).trim()
        );
        if !pack_out.stdout.is_empty() {
            let tmp_pack = git_tmp.path().join("delta.pack");
            std::fs::write(&tmp_pack, &pack_out.stdout)?;
            let idx_out = Command::new("git")
                .args([
                    "index-pack",
                    "--rev-index",
                    "-o",
                    &git_tmp.path().join("delta.idx").display().to_string(),
                    &tmp_pack.display().to_string(),
                ])
                .output()
                .context("run git index-pack")?;
            ensure!(
                idx_out.status.success(),
                "git index-pack failed: {}",
                String::from_utf8_lossy(&idx_out.stderr).trim()
            );
            let stdout_s = String::from_utf8_lossy(&idx_out.stdout);
            let pack_hash = stdout_s
                .split_whitespace()
                .last()
                .filter(|s| s.len() >= 40)
                .context("parse pack hash from git index-pack")?
                .to_string();

            tar_append_bytes(
                &mut tb,
                &tar_rel_path(&dest, &format!(".git/objects/pack/pack-{pack_hash}.pack")),
                &pack_out.stdout,
                0o444,
                commit_ts,
            )?;
            count += 1;
            for (src_name, ext) in [("delta.idx", "idx"), ("delta.rev", "rev")] {
                let p = git_tmp.path().join(src_name);
                if p.is_file() {
                    let bytes = std::fs::read(&p)?;
                    tar_append_bytes(
                        &mut tb,
                        &tar_rel_path(&dest, &format!(".git/objects/pack/pack-{pack_hash}.{ext}")),
                        &bytes,
                        0o444,
                        commit_ts,
                    )?;
                    count += 1;
                }
            }
        }
    }

    // 4. HEAD, branch refs, and `.git/index` straight into tar stream!
    let head_bytes = format!("ref: refs/heads/{branch}\n");
    tar_append_bytes(
        &mut tb,
        &tar_rel_path(&dest, ".git/HEAD"),
        head_bytes.as_bytes(),
        0o644,
        commit_ts,
    )?;
    let ref_bytes = format!("{new_commit}\n");
    tar_append_bytes(
        &mut tb,
        &tar_rel_path(&dest, &format!(".git/refs/heads/{branch}")),
        ref_bytes.as_bytes(),
        0o644,
        commit_ts,
    )?;
    tar_append_bytes(
        &mut tb,
        &tar_rel_path(&dest, &format!(".git/refs/remotes/origin/{branch}")),
        ref_bytes.as_bytes(),
        0o644,
        commit_ts,
    )?;

    let src_at_target = run_git_str(src_repo, &["rev-parse", "HEAD"])
        .map(|h| h.eq_ignore_ascii_case(&new_commit))
        .unwrap_or(false)
        && run_git_str(src_repo, &["status", "--porcelain"])
            .map(|s| s.is_empty())
            .unwrap_or(false);
    let idx_bytes = if src_at_target && src_repo.join(".git/index").is_file() {
        std::fs::read(src_repo.join(".git/index"))?
    } else {
        let index_path = git_tmp.path().join("index");
        let rt_out = Command::new("git")
            .arg("-C")
            .arg(src_repo)
            .env("GIT_INDEX_FILE", &index_path)
            .args(["read-tree", &new_commit])
            .output()
            .context("build .git/index via git read-tree")?;
        ensure!(
            rt_out.status.success(),
            "git read-tree failed: {}",
            String::from_utf8_lossy(&rt_out.stderr).trim()
        );
        std::fs::read(&index_path)?
    };
    tar_append_bytes(
        &mut tb,
        &tar_rel_path(&dest, ".git/index"),
        &idx_bytes,
        0o644,
        commit_ts,
    )?;
    count += 4;

    tb.finish()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_crate_strips_http_credentials_and_preserves_ssh() {
        assert_eq!(
            strip_http_url_credentials("https://x-access-token:ghs_secret@github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(
            strip_http_url_credentials("http://user:pass@git.example.com:8080/a/b.git"),
            "http://git.example.com:8080/a/b.git"
        );
        assert_eq!(
            strip_http_url_credentials("git@github.com:org/repo.git"),
            "git@github.com:org/repo.git"
        );
    }

    #[test]
    fn jsonl_wire_format_matches_nai_pack_contract() {
        let ops = vec![
            FsOp::Delete {
                path: "/old".into(),
            },
            FsOp::Mkdir {
                path: "/dir".into(),
                mode: 0o755,
            },
            FsOp::Put {
                path: "/dir/f".into(),
                src: PathBuf::from("/tmp/f"),
                mode: 0o644,
                mtime_sec: 42,
                mtime_nsec: 0,
            },
            FsOp::Symlink {
                path: "/l".into(),
                target: "dir/f".into(),
            },
            FsOp::CleanupDir {
                path: PathBuf::from("/tmp/s"),
            },
        ];
        let mut buf = Vec::new();
        write_ops_jsonl(&ops, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].contains(r#""op":"delete""#));
        assert!(lines[4].contains(r#""op":"cleanup_dir""#));
        for (raw, exp) in lines.iter().zip(ops.iter()) {
            let parsed: FsOp = serde_json::from_str(raw).unwrap();
            assert_eq!(&parsed, exp);
        }
    }
}
