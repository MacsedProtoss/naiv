//! Universal JSONL file-operation stream (`FsOp`) and host/disk directory diffing.
//!
//! This is the narrow UNIX pipe connecting any producer (`nai-git-delta`, local host directory scan,
//! or custom user script) to the APFS/ext4 OverlayBD disk applier (`nai-pack`).

use anyhow::{bail, ensure, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

/// Minimal rsync-equivalent file metadata read directly from host (`lstat`) or from an APFS/ext4
/// volume (single source of truth, zero shadow manifest files).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryStat {
    pub kind: EntryKind,
    pub mode: u16,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mtime_sec: u64,
    #[serde(default)]
    pub mtime_nsec: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

/// Single filesystem mutation record exchanged over JSONL streams (`--apply -`).
#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Producer-emitted cleanup marker: `nai-pack --apply` removes this temporary scratch directory
    /// after committing all operations (enables race-free `producer | naiv pack --apply -` pipes).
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

/// Normalize a disk path (`"/"`, `"node_modules"`, `"/node_modules/"`) to `"/"` or `"/node_modules"`.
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

/// Guard against Zip-Slip / path traversal when unpacking untrusted filesystem directory entries.
pub fn validate_entry_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\0'),
        "refusing unsafe directory entry name '{name}'"
    );
    Ok(())
}

pub fn join_disk_path(prefix: &str, rel: &str) -> String {
    let clean = rel.trim_start_matches('/');
    if prefix == "/" {
        format!("/{clean}")
    } else if clean.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{clean}")
    }
}

pub fn build_exclude_globset(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        builder.add(Glob::new(p).with_context(|| format!("invalid exclude glob '{p}'"))?);
        if !p.contains('/') {
            builder.add(Glob::new(&format!("**/{p}"))?);
            builder.add(Glob::new(&format!("{p}/**"))?);
            builder.add(Glob::new(&format!("**/{p}/**"))?);
        }
    }
    builder.build().context("compile exclude globset")
}

/// Scan a local host directory via `walkdir` + `globset` without following symlinks.
pub fn scan_host_dir(src_root: &Path, excludes: &GlobSet) -> Result<BTreeMap<String, EntryStat>> {
    ensure!(
        src_root.is_dir(),
        "source directory does not exist or is not a directory: {}",
        src_root.display()
    );
    let mut out = BTreeMap::new();
    let iter = WalkDir::new(src_root)
        .follow_links(false)
        .sort_by_file_name();
    for entry in iter {
        let entry = entry.with_context(|| format!("walk {}", src_root.display()))?;
        let path = entry.path();
        if path == src_root {
            continue;
        }
        let rel = path.strip_prefix(src_root).context("strip source root")?;
        let rel_str = rel
            .to_str()
            .with_context(|| format!("non-UTF-8 path: {}", rel.display()))?;
        if excludes.is_match(rel_str) {
            continue;
        }
        let meta = entry
            .metadata()
            .with_context(|| format!("lstat {}", path.display()))?;
        let ft = meta.file_type();
        let mode = (meta.mode() & 0o777) as u16;
        let mtime_sec = meta.mtime().max(0) as u64;
        let mtime_nsec = meta.mtime_nsec().clamp(0, 999_999_999) as u32;

        if ft.is_dir() {
            out.insert(
                rel_str.to_string(),
                EntryStat {
                    kind: EntryKind::Dir,
                    mode,
                    size: 0,
                    mtime_sec,
                    mtime_nsec,
                    symlink_target: None,
                },
            );
        } else if ft.is_symlink() {
            let tgt =
                std::fs::read_link(path).with_context(|| format!("readlink {}", path.display()))?;
            let tgt_str = tgt
                .to_str()
                .with_context(|| format!("non-UTF-8 symlink target at {}", path.display()))?
                .to_string();
            out.insert(
                rel_str.to_string(),
                EntryStat {
                    kind: EntryKind::Symlink,
                    mode: 0o777,
                    size: tgt_str.len() as u64,
                    mtime_sec,
                    mtime_nsec,
                    symlink_target: Some(tgt_str),
                },
            );
        } else if ft.is_file() {
            out.insert(
                rel_str.to_string(),
                EntryStat {
                    kind: EntryKind::File,
                    mode,
                    size: meta.len(),
                    mtime_sec,
                    mtime_nsec,
                    symlink_target: None,
                },
            );
        }
    }
    Ok(out)
}

fn entry_matches(disk: &EntryStat, host: &EntryStat, compare_nsec: bool) -> bool {
    if disk.kind != host.kind || disk.mode != host.mode {
        return false;
    }
    match host.kind {
        EntryKind::Dir => true,
        EntryKind::Symlink => disk.symlink_target == host.symlink_target,
        EntryKind::File => {
            disk.size == host.size
                && disk.mtime_sec == host.mtime_sec
                && (!compare_nsec || disk.mtime_nsec == host.mtime_nsec)
        }
    }
}

/// Diff a host directory (`host_entries`) directly against the existing APFS/ext4 disk subtree
/// (`disk_entries`) under `dest_prefix`.
///
/// Emits strictly ordered operations: `Delete` (files/symlinks, then deepest-first dirs) ->
/// `Mkdir` (shallowest-first) -> `Put` / `Symlink`. Handles `file <-> dir` replacements cleanly!
pub fn diff_host_against_disk(
    src_root: &Path,
    dest_prefix: &str,
    disk_entries: Option<&BTreeMap<String, EntryStat>>,
    host_entries: &BTreeMap<String, EntryStat>,
    compare_nsec: bool,
) -> Vec<FsOp> {
    let mut del_non_dirs = Vec::new();
    let mut del_dirs = Vec::new();

    if let Some(existing) = disk_entries {
        for (rel, old) in existing {
            match host_entries.get(rel) {
                None => {
                    if old.kind == EntryKind::Dir {
                        del_dirs.push(rel.clone());
                    } else {
                        del_non_dirs.push(rel.clone());
                    }
                }
                Some(new) if old.kind != new.kind => {
                    if old.kind == EntryKind::Dir {
                        del_dirs.push(rel.clone());
                    } else {
                        del_non_dirs.push(rel.clone());
                    }
                }
                _ => {}
            }
        }
    }

    // Delete deepest directories first so rmdir/unlink succeeds cleanly.
    del_dirs.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| b.cmp(a))
    });

    let mut ops = Vec::new();
    for rel in del_non_dirs {
        ops.push(FsOp::Delete {
            path: join_disk_path(dest_prefix, &rel),
        });
    }
    for rel in del_dirs {
        ops.push(FsOp::Delete {
            path: join_disk_path(dest_prefix, &rel),
        });
    }

    if dest_prefix != "/" && disk_entries.is_none() {
        ops.push(FsOp::Mkdir {
            path: dest_prefix.to_string(),
            mode: 0o755,
        });
    }

    let mut new_dirs: Vec<(&String, &EntryStat)> = Vec::new();
    let mut new_files: Vec<(&String, &EntryStat)> = Vec::new();

    for (rel, ent) in host_entries {
        let same = disk_entries
            .and_then(|m| m.get(rel))
            .is_some_and(|old| entry_matches(old, ent, compare_nsec));
        if same {
            continue;
        }
        if ent.kind == EntryKind::Dir {
            new_dirs.push((rel, ent));
        } else {
            new_files.push((rel, ent));
        }
    }

    new_dirs.sort_by(|(a, _), (b, _)| {
        a.matches('/')
            .count()
            .cmp(&b.matches('/').count())
            .then_with(|| a.cmp(b))
    });

    for (rel, ent) in new_dirs {
        ops.push(FsOp::Mkdir {
            path: join_disk_path(dest_prefix, rel),
            mode: ent.mode,
        });
    }
    for (rel, ent) in new_files {
        let path = join_disk_path(dest_prefix, rel);
        match ent.kind {
            EntryKind::File => ops.push(FsOp::Put {
                path,
                src: src_root.join(rel),
                mode: ent.mode,
                mtime_sec: ent.mtime_sec,
                mtime_nsec: ent.mtime_nsec,
            }),
            EntryKind::Symlink => ops.push(FsOp::Symlink {
                path,
                target: ent.symlink_target.clone().unwrap_or_default(),
            }),
            EntryKind::Dir => {}
        }
    }

    ops
}

pub fn write_ops_jsonl<W: Write>(ops: &[FsOp], mut out: W) -> Result<()> {
    for op in ops {
        serde_json::to_writer(&mut out, op)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}

pub fn read_ops_jsonl<R: BufRead>(reader: R) -> Result<(Vec<FsOp>, Vec<PathBuf>)> {
    let mut ops = Vec::new();
    let mut cleanup_dirs = Vec::new();
    for (lineno, line) in reader.lines().enumerate() {
        let line = line.with_context(|| format!("read JSONL line {}", lineno + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let op: FsOp = serde_json::from_str(trimmed)
            .with_context(|| format!("parse JSONL op at line {}", lineno + 1))?;
        match op {
            FsOp::CleanupDir { path } => cleanup_dirs.push(path),
            other => ops.push(other),
        }
    }
    Ok((ops, cleanup_dirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_orders_deletes_before_mkdirs_for_file_dir_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let mut disk = BTreeMap::new();
        disk.insert(
            "foo".into(),
            EntryStat {
                kind: EntryKind::File,
                mode: 0o644,
                size: 10,
                mtime_sec: 1,
                mtime_nsec: 0,
                symlink_target: None,
            },
        );
        disk.insert(
            "old".into(),
            EntryStat {
                kind: EntryKind::Dir,
                mode: 0o755,
                size: 0,
                mtime_sec: 1,
                mtime_nsec: 0,
                symlink_target: None,
            },
        );
        disk.insert(
            "old/sub".into(),
            EntryStat {
                kind: EntryKind::Dir,
                mode: 0o755,
                size: 0,
                mtime_sec: 1,
                mtime_nsec: 0,
                symlink_target: None,
            },
        );
        disk.insert(
            "old/sub/f.txt".into(),
            EntryStat {
                kind: EntryKind::File,
                mode: 0o644,
                size: 3,
                mtime_sec: 1,
                mtime_nsec: 0,
                symlink_target: None,
            },
        );

        let mut host = BTreeMap::new();
        host.insert(
            "foo".into(),
            EntryStat {
                kind: EntryKind::Dir,
                mode: 0o755,
                size: 0,
                mtime_sec: 2,
                mtime_nsec: 0,
                symlink_target: None,
            },
        );
        host.insert(
            "foo/bar.txt".into(),
            EntryStat {
                kind: EntryKind::File,
                mode: 0o644,
                size: 5,
                mtime_sec: 2,
                mtime_nsec: 0,
                symlink_target: None,
            },
        );

        let ops = diff_host_against_disk(tmp.path(), "/", Some(&disk), &host, false);
        assert!(matches!(&ops[0], FsOp::Delete { path } if path == "/foo"));
        assert!(matches!(&ops[1], FsOp::Delete { path } if path == "/old/sub/f.txt"));
        assert!(matches!(&ops[2], FsOp::Delete { path } if path == "/old/sub"));
        assert!(matches!(&ops[3], FsOp::Delete { path } if path == "/old"));
        assert!(matches!(&ops[4], FsOp::Mkdir { path, .. } if path == "/foo"));
        assert!(matches!(&ops[5], FsOp::Put { path, .. } if path == "/foo/bar.txt"));
    }

    #[test]
    fn jsonl_roundtrip_and_zip_slip_guard() {
        let ops = vec![
            FsOp::Delete { path: "/a".into() },
            FsOp::Symlink {
                path: "/l".into(),
                target: "b".into(),
            },
            FsOp::CleanupDir {
                path: PathBuf::from("/tmp/x"),
            },
        ];
        let mut buf = Vec::new();
        write_ops_jsonl(&ops, &mut buf).unwrap();
        let (parsed, cleanups) = read_ops_jsonl(&buf[..]).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(cleanups, vec![PathBuf::from("/tmp/x")]);
        assert!(validate_entry_name("..").is_err());
        assert!(validate_entry_name("a/b").is_err());
        assert!(validate_entry_name("normal.txt").is_ok());
    }
}
