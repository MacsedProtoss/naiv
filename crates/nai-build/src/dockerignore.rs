//! `.dockerignore` parser/matcher backed by `globset`'s linear-time DFA engine (with `!`
//! negation, `**` double-star rules, and BuildKit-compatible per-Dockerfile `<file>.dockerignore`
//! lookup) plus a deterministic, path-traversal-safe build context collector.

use anyhow::{bail, Context, Result};
use globset::{GlobBuilder, GlobMatcher};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug)]
struct IgnoreRule {
    negated: bool,
    pattern: String,
    exact: GlobMatcher,
    /// Matches any descendant path under `pattern/` (used for non-negated directory rules like `target`).
    subtree: Option<GlobMatcher>,
}

/// Compiled `.dockerignore` rule set powered by `globset` (last matching rule wins, per Docker
/// BuildKit specification).
#[derive(Clone, Debug, Default)]
pub struct DockerIgnore {
    rules: Vec<IgnoreRule>,
}

impl DockerIgnore {
    pub fn parse(content: &str) -> Self {
        let mut rules = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, pat_raw) = if let Some(rest) = line.strip_prefix('!') {
                (true, rest.trim())
            } else {
                (false, line)
            };
            let normalized = normalize_ignore_pattern(pat_raw);
            if normalized.is_empty() {
                continue;
            }
            let Ok(exact_glob) = compile_glob(&normalized) else {
                continue;
            };
            let subtree = if !negated {
                compile_glob(&format!("{normalized}/**")).ok()
            } else {
                None
            };
            rules.push(IgnoreRule {
                negated,
                pattern: normalized,
                exact: exact_glob,
                subtree,
            });
        }
        Self { rules }
    }

    /// Load `<context_dir>/.dockerignore` if present.
    pub fn from_context_dir(context_dir: &Path) -> Result<Self> {
        Self::for_dockerfile(context_dir, None)
    }

    /// Multi-Dockerfile ignore lookup chain:
    /// 1. `<dockerfile_path>.dockerignore` (e.g., `Dockerfile.nai.dockerignore`) if present
    /// 2. `<context_dir>/.naiignore`
    /// 3. `<context_dir>/.containerignore`
    /// 4. `<context_dir>/.dockerignore`
    pub fn for_dockerfile(context_dir: &Path, dockerfile_path: Option<&Path>) -> Result<Self> {
        if let Some(df) = dockerfile_path {
            let mut per_df = df.as_os_str().to_os_string();
            per_df.push(".dockerignore");
            let per_df_path = PathBuf::from(per_df);
            if per_df_path.is_file() {
                let text = std::fs::read_to_string(&per_df_path)
                    .with_context(|| format!("read {}", per_df_path.display()))?;
                return Ok(Self::parse(&text));
            }
        }
        for name in [".naiignore", ".containerignore", ".dockerignore"] {
            let candidate = context_dir.join(name);
            if candidate.is_file() {
                let text = std::fs::read_to_string(&candidate)
                    .with_context(|| format!("read {}", candidate.display()))?;
                return Ok(Self::parse(&text));
            }
        }
        Ok(Self::default())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Return `true` when `rel_path` (POSIX forward-slash relative path inside context root, e.g.
    /// `"target/debug/app"`) is excluded by `.dockerignore`.
    pub fn is_ignored(&self, rel_path: &str) -> bool {
        let clean = normalize_rel_path(rel_path);
        if clean.is_empty() {
            return false;
        }
        let mut ignored = false;
        for rule in &self.rules {
            let matched = rule.exact.is_match(&clean)
                || rule
                    .subtree
                    .as_ref()
                    .map(|m| m.is_match(&clean))
                    .unwrap_or(false);
            if matched {
                ignored = !rule.negated;
            }
        }
        ignored
    }

    /// Return `true` if `dir_rel` is ignored AND no subsequent negation rule could possibly rescue
    /// any file underneath it (safe fast-prune for huge `node_modules` / `.git` / `target` trees).
    pub fn can_prune_dir(&self, dir_rel: &str) -> bool {
        if !self.is_ignored(dir_rel) {
            return false;
        }
        let clean = normalize_rel_path(dir_rel);
        let dir_prefix = format!("{clean}/");
        for rule in &self.rules {
            if !rule.negated {
                continue;
            }
            if rule.pattern.contains("**")
                || rule.pattern.starts_with(&dir_prefix)
                || rule.pattern == clean
                || rule.exact.is_match(&clean)
            {
                return false;
            }
            if let Some(first_seg) = rule.pattern.split('/').next() {
                if let Some(dir_first) = clean.split('/').next() {
                    if compile_glob(first_seg)
                        .map(|m| m.is_match(dir_first))
                        .unwrap_or(true)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }
}

fn compile_glob(pattern: &str) -> Result<GlobMatcher> {
    Ok(GlobBuilder::new(pattern)
        .literal_separator(true)
        .backslash_escape(true)
        .build()
        .with_context(|| format!("compile glob '{pattern}'"))?
        .compile_matcher())
}

fn normalize_ignore_pattern(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(r) = s.strip_prefix("./") {
        s = r.to_string();
    }
    s.trim_start_matches('/').trim_end_matches('/').to_string()
}

pub fn normalize_rel_path(raw: &str) -> String {
    let s = raw.replace('\\', "/");
    let parts: Vec<&str> = s
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    parts.join("/")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextEntryKind {
    File,
    Dir,
    Symlink,
}

/// Deterministic, metadata-normalized entry collected from the build context for `COPY` / caching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextEntry {
    /// Path relative to the matched `COPY` source root (used for staging & cache hashing).
    pub staged_rel_path: String,
    /// Path relative to the build context root.
    pub context_rel_path: String,
    /// Absolute path on host filesystem.
    pub host_path: PathBuf,
    pub kind: ContextEntryKind,
    /// POSIX permission bits (`mode & 0o7777`).
    pub mode: u32,
    pub symlink_target: Option<String>,
}

/// Validate a context-relative pattern does not escape the build context via `..` or absolute paths.
fn sanitize_context_pattern(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty COPY source path");
    }
    let clean = trimmed.trim_start_matches('/');
    let p = Path::new(clean);
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::ParentDir => {
                if parts.pop().is_none() {
                    bail!("COPY source '{}' escapes build context directory", raw);
                }
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(parts.join("/"))
}

/// Collect all non-ignored entries from `context_root` matching Docker `COPY` `patterns`, sorted
/// lexicographically by `(staged_rel_path, context_rel_path)` for 100% deterministic hashing.
pub fn collect_context_entries(
    context_root: &Path,
    ignore: &DockerIgnore,
    patterns: &[String],
) -> Result<Vec<ContextEntry>> {
    let canonical_root = std::fs::canonicalize(context_root)
        .with_context(|| format!("canonicalize build context '{}'", context_root.display()))?;

    let mut collected: BTreeMap<String, ContextEntry> = BTreeMap::new();

    for raw_pat in patterns {
        let pat = sanitize_context_pattern(raw_pat)?;
        let has_glob = pat.contains('*') || pat.contains('?') || pat.contains('[');

        if pat.is_empty() {
            walk_context_tree(
                &canonical_root,
                &canonical_root,
                "",
                "",
                ignore,
                &mut collected,
            )?;
            continue;
        }

        if !has_glob {
            let target = canonical_root.join(&pat);
            let meta = std::fs::symlink_metadata(&target).with_context(|| {
                format!("COPY source '{}' not found in build context", raw_pat)
            })?;
            if meta.file_type().is_dir() {
                walk_context_tree(
                    &canonical_root,
                    &target,
                    &pat,
                    "",
                    ignore,
                    &mut collected,
                )?;
            } else if !ignore.is_ignored(&pat) {
                let basename = target
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| pat.clone());
                let entry = make_entry(&basename, &pat, &target, &meta)?;
                collected.insert(entry.staged_rel_path.clone(), entry);
            }
        } else {
            let matcher = compile_glob(&pat)?;
            let mut matched_any = false;
            let mut all_ctx = BTreeMap::new();
            walk_context_tree(
                &canonical_root,
                &canonical_root,
                "",
                "",
                ignore,
                &mut all_ctx,
            )?;
            for entry in all_ctx.into_values() {
                if matcher.is_match(&entry.context_rel_path) {
                    matched_any = true;
                    if entry.kind == ContextEntryKind::Dir {
                        walk_context_tree(
                            &canonical_root,
                            &entry.host_path,
                            &entry.context_rel_path,
                            "",
                            ignore,
                            &mut collected,
                        )?;
                    } else {
                        let basename = entry
                            .host_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| entry.context_rel_path.clone());
                        let mut renamed = entry;
                        renamed.staged_rel_path = basename;
                        collected.insert(renamed.staged_rel_path.clone(), renamed);
                    }
                }
            }
            if !matched_any {
                bail!("COPY pattern '{}' matched no files in build context", raw_pat);
            }
        }
    }

    Ok(collected.into_values().collect())
}

fn walk_context_tree(
    _root: &Path,
    dir: &Path,
    ctx_prefix: &str,
    staged_prefix: &str,
    ignore: &DockerIgnore,
    out: &mut BTreeMap<String, ContextEntry>,
) -> Result<()> {
    let mut children: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("read directory '{}'", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    children.sort_by_key(|e| e.file_name());

    for child in children {
        let name = child.file_name().to_string_lossy().into_owned();
        let ctx_rel = if ctx_prefix.is_empty() {
            name.clone()
        } else {
            format!("{ctx_prefix}/{name}")
        };
        let staged_rel = if staged_prefix.is_empty() {
            name.clone()
        } else {
            format!("{staged_prefix}/{name}")
        };
        let path = child.path();
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("stat '{}'", path.display()))?;

        if meta.file_type().is_dir() {
            if ignore.can_prune_dir(&ctx_rel) {
                continue;
            }
            if !ignore.is_ignored(&ctx_rel) {
                let entry = make_entry(&staged_rel, &ctx_rel, &path, &meta)?;
                out.insert(entry.staged_rel_path.clone(), entry);
            }
            walk_context_tree(_root, &path, &ctx_rel, &staged_rel, ignore, out)?;
        } else if !ignore.is_ignored(&ctx_rel) {
            let entry = make_entry(&staged_rel, &ctx_rel, &path, &meta)?;
            out.insert(entry.staged_rel_path.clone(), entry);
        }
    }
    Ok(())
}

fn make_entry(
    staged_rel: &str,
    ctx_rel: &str,
    host_path: &Path,
    meta: &std::fs::Metadata,
) -> Result<ContextEntry> {
    let ft = meta.file_type();
    let (kind, symlink_target) = if ft.is_symlink() {
        let target = std::fs::read_link(host_path)
            .with_context(|| format!("readlink '{}'", host_path.display()))?
            .to_string_lossy()
            .into_owned();
        (ContextEntryKind::Symlink, Some(target))
    } else if ft.is_dir() {
        (ContextEntryKind::Dir, None)
    } else {
        (ContextEntryKind::File, None)
    };
    Ok(ContextEntry {
        staged_rel_path: staged_rel.to_string(),
        context_rel_path: ctx_rel.to_string(),
        host_path: host_path.to_path_buf(),
        kind,
        mode: meta.mode() & 0o7777,
        symlink_target,
    })
}

/// Stage collected context entries into an isolated temporary staging directory (preserving
/// relative layout, symlinks, and file permissions) for `cp_upload` or `virtio-fs` `copy_from_path`.
pub fn stage_entries_to_dir(entries: &[ContextEntry], staging_dir: &Path) -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    std::fs::create_dir_all(staging_dir)?;
    for entry in entries {
        let dst = staging_dir.join(&entry.staged_rel_path);
        match entry.kind {
            ContextEntryKind::Dir => {
                std::fs::create_dir_all(&dst)?;
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(entry.mode));
            }
            ContextEntryKind::Symlink => {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let _ = std::fs::remove_file(&dst);
                let target = entry.symlink_target.as_deref().unwrap_or("");
                symlink(target, &dst)?;
            }
            ContextEntryKind::File => {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let cloned = try_clonefile(&entry.host_path, &dst);
                if !cloned {
                    std::fs::copy(&entry.host_path, &dst).with_context(|| {
                        format!(
                            "stage copy '{}' -> '{}'",
                            entry.host_path.display(),
                            dst.display()
                        )
                    })?;
                }
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(entry.mode));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn try_clonefile(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    }
    let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
        return false;
    };
    let _ = std::fs::remove_file(dst);
    unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) == 0 }
}

#[cfg(not(target_os = "macos"))]
fn try_clonefile(_src: &Path, _dst: &Path) -> bool {
    false
}
