//! Semi-automated atomic capability pack recorder & macOS upgrade differ
//! (`nai-mkrootfs trace-feature`).
//!
//! Runs a feature's `smoke.sh` inside a Stock macOS VM while sampling `fs_usage -w -f filesys`
//! and `launchctl list`, filters out runtime noise and libraries already bundled inside
//! `dyld_shared_cache_arm64e` (including `dylibsTrie` aliases!), expands static Mach-O
//! `LC_LOAD_DYLIB` transitive closure via `crate::deps`, and emits a clean candidate
//! `feature.toml` (plus an optional `[overlays."<major>"]` upgrade diff against an existing
//! `feature.toml`).

use crate::deps::{
    parse_macho_deps, resolve_in_root, CacheCheckMode, DyldCacheIndex,
};
use crate::profile::{
    FeatureFiles, FeatureLaunchd, FeatureOverlay, FeaturePack, FeatureSmoke,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct TraceFeatureArgs {
    pub name: String,
    pub description: String,
    pub requires: Vec<String>,
    pub smoke_script: PathBuf,
    pub root_dir: PathBuf,
    pub dyld_cache: Option<PathBuf>,
    /// Optional existing `feature.toml` (or feature dir) to diff against when upgrading macOS.
    pub baseline_feature: Option<PathBuf>,
    /// Optional pre-captured `fs_usage -w -f filesys` output (enables offline replay & CI unit tests).
    pub from_fs_usage_log: Option<PathBuf>,
    /// Optional extra seed binaries (relative to `root_dir`) for static Mach-O closure expansion.
    pub seed_binaries: Vec<String>,
    /// Optional target macOS major version (e.g. `"27"`) used when formatting `[overlays."<major>"]`.
    pub overlay_major: Option<String>,
}

/// Differences between a baseline `feature.toml` and a newly traced candidate `FeaturePack`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureDiff {
    pub added_binaries: Vec<String>,
    pub removed_binaries: Vec<String>,
    pub added_frameworks: Vec<String>,
    pub removed_frameworks: Vec<String>,
    pub added_dexts: Vec<String>,
    pub removed_dexts: Vec<String>,
    pub added_fonts: Vec<String>,
    pub removed_fonts: Vec<String>,
    pub added_launchd: Vec<String>,
    pub removed_launchd: Vec<String>,
}

impl FeatureDiff {
    pub fn is_empty(&self) -> bool {
        self.added_binaries.is_empty()
            && self.removed_binaries.is_empty()
            && self.added_frameworks.is_empty()
            && self.removed_frameworks.is_empty()
            && self.added_dexts.is_empty()
            && self.removed_dexts.is_empty()
            && self.added_fonts.is_empty()
            && self.removed_fonts.is_empty()
            && self.added_launchd.is_empty()
            && self.removed_launchd.is_empty()
    }

    pub fn to_overlay(&self) -> FeatureOverlay {
        FeatureOverlay {
            binaries_add: self.added_binaries.clone(),
            frameworks_add: self.added_frameworks.clone(),
            dexts_add: self.added_dexts.clone(),
            fonts_add: self.added_fonts.clone(),
            paths_add: Vec::new(),
            optional_add: Vec::new(),
            launchd_enable_add: self.added_launchd.clone(),
            launchd_disable_add: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceFeatureResult {
    pub candidate: FeaturePack,
    pub candidate_toml: String,
    pub traced_raw_paths: usize,
    pub static_closure_added: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<FeatureDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_toml: Option<String>,
}

/// Extract absolute filesystem paths from `fs_usage -w -f filesys` output lines.
pub fn parse_fs_usage_paths(log_text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in log_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Only inspect path-bearing filesystem syscalls
        let interesting = trimmed.contains("open")
            || trimmed.contains("stat")
            || trimmed.contains("getattrlist")
            || trimmed.contains("execve")
            || trimmed.contains("posix_spawn")
            || trimmed.contains("access")
            || trimmed.contains("readlink");
        if !interesting {
            continue;
        }
        // Find the first `/...` path token (stopping before trailing timing / process column).
        if let Some(pos) = trimmed.find(" /") {
            let after = &trimmed[pos + 1..];
            // `fs_usage -w` pads path with 2+ spaces before elapsed time `0.000012`
            let path_part = after
                .split("  ")
                .next()
                .unwrap_or(after)
                .trim();
            // Strip any trailing `(F=...)` or `F=...` descriptor annotation
            let clean = path_part
                .split(" F=")
                .next()
                .unwrap_or(path_part)
                .trim_end_matches('/');
            if clean.starts_with('/') && !clean.contains('\t') {
                out.insert(clean.to_string());
            }
        }
    }
    out
}

/// Return true for noisy/ephemeral OS paths that never belong in a declarative `feature.toml`.
fn is_noise_path(abs_path: &str) -> bool {
    const NOISE_PREFIXES: &[&str] = &[
        "/dev",
        "/tmp",
        "/private/tmp",
        "/private/var/tmp",
        "/private/var/folders",
        "/private/var/run",
        "/private/var/db/dyld",
        "/private/var/db/diagnostics",
        "/private/var/log",
        "/Users",
        "/Volumes",
        "/System/Volumes/Data/private/tmp",
        "/System/Volumes/Data/private/var/folders",
        "/System/Volumes/Preboot",
    ];
    if NOISE_PREFIXES
        .iter()
        .any(|p| abs_path == *p || abs_path.starts_with(&format!("{p}/")))
    {
        return true;
    }
    if abs_path.ends_with(".DS_Store") || abs_path.ends_with("/.") || abs_path == "/" {
        return true;
    }
    false
}

/// Collapse an inner bundle path (e.g. `.../DiskImages2.framework/Versions/A/DiskImages2`) to its
/// top-level bundle directory (`System/Library/PrivateFrameworks/DiskImages2.framework`).
fn collapse_bundle_path(rel_path: &str) -> Option<(BundleKind, String)> {
    for (suffix, kind) in [
        (".framework", BundleKind::Framework),
        (".dext", BundleKind::Dext),
    ] {
        if let Some(idx) = rel_path.find(suffix) {
            let end = idx + suffix.len();
            let after = rel_path.as_bytes().get(end);
            if after.is_none() || after == Some(&b'/') {
                return Some((kind, rel_path[..end].to_string()));
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BundleKind {
    Framework,
    Dext,
}

fn is_builtin_core_binary(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "bin/sh"
            | "bin/bash"
            | "bin/zsh"
            | "bin/cp"
            | "bin/rm"
            | "bin/mv"
            | "bin/mkdir"
            | "bin/echo"
            | "bin/cat"
            | "bin/test"
            | "bin/ls"
            | "sbin/mount"
            | "sbin/mount_apfs"
            | "sbin/umount"
            | "usr/bin/awk"
            | "usr/bin/mktemp"
            | "usr/bin/true"
            | "usr/bin/false"
            | "usr/bin/env"
            | "usr/lib/dyld"
    )
}

fn normalize_rel(abs_path: &str) -> String {
    abs_path
        .trim_start_matches("/System/Volumes/Data")
        .trim_start_matches('/')
        .to_string()
}

/// Expand static Mach-O `LC_LOAD_DYLIB` dependencies of candidate binaries/frameworks on `root_dir`,
/// skipping everything already present inside `cache_index`.
fn expand_static_closure(
    root_dir: &Path,
    seed_rel_paths: &BTreeSet<String>,
    cache_index: &DyldCacheIndex,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut discovered = BTreeSet::new();
    let mut queue: Vec<String> = seed_rel_paths.iter().cloned().collect();

    while let Some(rel) = queue.pop() {
        if !visited.insert(rel.clone()) {
            continue;
        }
        let host = root_dir.join(&rel);
        if !host.is_file() {
            continue;
        }
        let Ok(Some(deps)) = parse_macho_deps(&host) else {
            continue;
        };
        for dep in &deps.dependencies {
            if dep.weak {
                continue;
            }
            let name = dep.install_name.as_str();
            if name.starts_with('@') {
                continue;
            }
            if cache_index.path_to_index.contains_key(name) {
                continue;
            }
            if let Some((rvirt, _rhost)) = resolve_in_root(root_dir, name) {
                let child_rel = normalize_rel(&rvirt);
                if !seed_rel_paths.contains(&child_rel) {
                    discovered.insert(child_rel.clone());
                }
                if !visited.contains(&child_rel) {
                    queue.push(child_rel);
                }
            }
        }
    }
    discovered
}

/// Compute structured diff between `baseline` and `candidate`.
pub fn diff_feature_packs(baseline: &FeaturePack, candidate: &FeaturePack) -> FeatureDiff {
    let diff_vec = |old: &[String], new: &[String]| -> (Vec<String>, Vec<String>) {
        let os: BTreeSet<&str> = old.iter().map(String::as_str).collect();
        let ns: BTreeSet<&str> = new.iter().map(String::as_str).collect();
        let added = ns.difference(&os).map(|s| s.to_string()).collect();
        let removed = os.difference(&ns).map(|s| s.to_string()).collect();
        (added, removed)
    };
    let (added_binaries, removed_binaries) =
        diff_vec(&baseline.files.binaries, &candidate.files.binaries);
    let (added_frameworks, removed_frameworks) =
        diff_vec(&baseline.files.frameworks, &candidate.files.frameworks);
    let (added_dexts, removed_dexts) = diff_vec(&baseline.files.dexts, &candidate.files.dexts);
    let (added_fonts, removed_fonts) = diff_vec(&baseline.files.fonts, &candidate.files.fonts);
    let (added_launchd, removed_launchd) =
        diff_vec(&baseline.launchd.enable, &candidate.launchd.enable);

    FeatureDiff {
        added_binaries,
        removed_binaries,
        added_frameworks,
        removed_frameworks,
        added_dexts,
        removed_dexts,
        added_fonts,
        removed_fonts,
        added_launchd,
        removed_launchd,
    }
}

fn capture_live_fs_usage(smoke_script: &Path) -> Result<(String, BTreeSet<String>)> {
    let tmp_log = tempfile::NamedTempFile::new().context("create temp fs_usage log")?;
    let log_file = tmp_log.reopen()?;

    let mut fsu = Command::new("/usr/bin/fs_usage")
        .args(["-w", "-f", "filesys"])
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::null())
        .spawn()
        .context("spawn /usr/bin/fs_usage (requires root inside Stock VM)")?;

    // Give fs_usage a brief moment to attach kdebug buffer
    std::thread::sleep(Duration::from_millis(200));

    let before_ld = sample_active_launchd_labels();
    let status = Command::new("/bin/sh")
        .arg(smoke_script)
        .status()
        .with_context(|| format!("execute smoke script '{}'", smoke_script.display()))?;
    let after_ld = sample_active_launchd_labels();

    let _ = fsu.kill();
    let _ = fsu.wait();

    if !status.success() {
        bail!(
            "smoke script '{}' exited with status {status}",
            smoke_script.display()
        );
    }

    let raw = fs::read_to_string(tmp_log.path()).unwrap_or_default();
    let newly_active: BTreeSet<String> = after_ld.difference(&before_ld).cloned().collect();
    Ok((raw, newly_active))
}

fn sample_active_launchd_labels() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(out) = Command::new("/bin/launchctl").arg("list").output() {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 && cols[0] != "-" {
                    set.insert(cols[2].to_string());
                }
            }
        }
    }
    set
}

/// Record (or replay) `fs_usage` for a `smoke.sh` script, merge static Mach-O `LC_LOAD_DYLIB`
/// dependencies (excluding `dyld_shared_cache` + aliases), and synthesize a candidate `feature.toml`.
pub fn trace_feature(args: &TraceFeatureArgs) -> Result<TraceFeatureResult> {
    let cache_path = args.dyld_cache.clone().or_else(|| {
        for rel in [
            "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
            "System/Library/dyld/dyld_shared_cache_arm64e",
        ] {
            let p = args.root_dir.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    });

    let cache_index = match &cache_path {
        Some(p) => DyldCacheIndex::load(p, CacheCheckMode::Index)?,
        None => DyldCacheIndex::empty(),
    };

    let (raw_log, mut launchd_enable) = match &args.from_fs_usage_log {
        Some(log_path) => {
            let raw = fs::read_to_string(log_path)
                .with_context(|| format!("read fs_usage log '{}'", log_path.display()))?;
            (raw, BTreeSet::new())
        }
        None => capture_live_fs_usage(&args.smoke_script)?,
    };

    let raw_paths = parse_fs_usage_paths(&raw_log);
    let traced_raw_paths = raw_paths.len();

    let mut filtered_rels: BTreeSet<String> = BTreeSet::new();
    for abs in &raw_paths {
        if is_noise_path(abs) {
            continue;
        }
        if cache_index.path_to_index.contains_key(abs) {
            continue;
        }
        let rel = normalize_rel(abs);
        if rel.is_empty() || is_builtin_core_binary(&rel) {
            continue;
        }
        filtered_rels.insert(rel);
    }
    for seed in &args.seed_binaries {
        let rel = normalize_rel(seed);
        if !rel.is_empty() {
            filtered_rels.insert(rel);
        }
    }

    let static_added = expand_static_closure(&args.root_dir, &filtered_rels, &cache_index);
    let static_closure_added = static_added.len();
    filtered_rels.extend(static_added);

    let mut binaries = BTreeSet::new();
    let mut frameworks = BTreeSet::new();
    let mut dexts = BTreeSet::new();
    let mut fonts = BTreeSet::new();
    let mut paths = BTreeSet::new();

    for rel in &filtered_rels {
        if let Some(plist_name) = rel
            .strip_prefix("System/Library/LaunchDaemons/")
            .or_else(|| rel.strip_prefix("System/Library/LaunchAgents/"))
            .and_then(|n| n.strip_suffix(".plist"))
        {
            launchd_enable.insert(plist_name.to_string());
            continue;
        }
        if let Some((bkind, bundle_rel)) = collapse_bundle_path(rel) {
            match bkind {
                BundleKind::Framework => {
                    frameworks.insert(bundle_rel);
                }
                BundleKind::Dext => {
                    let fname = bundle_rel.rsplit('/').next().unwrap_or(&bundle_rel);
                    dexts.insert(fname.to_string());
                }
            }
            continue;
        }
        if let Some(font_file) = rel.strip_prefix("System/Library/Fonts/") {
            if !font_file.contains('/') {
                fonts.insert(font_file.to_string());
                continue;
            }
        }
        if rel.starts_with("usr/bin/")
            || rel.starts_with("usr/sbin/")
            || rel.starts_with("sbin/")
            || rel.starts_with("bin/")
            || rel.starts_with("usr/libexec/")
        {
            binaries.insert(rel.clone());
            continue;
        }
        if rel.starts_with("System/Library/") || rel.starts_with("usr/lib/") {
            paths.insert(rel.clone());
        }
    }

    let smoke_name = args
        .smoke_script
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("smoke.sh")
        .to_string();

    let candidate = FeaturePack {
        name: args.name.clone(),
        description: if args.description.is_empty() {
            format!("Auto-traced capability pack for {}", args.name)
        } else {
            args.description.clone()
        },
        requires: if args.requires.is_empty() {
            vec!["core".to_string()]
        } else {
            args.requires.clone()
        },
        min_macos: Some("26.0".to_string()),
        files: FeatureFiles {
            binaries: binaries.into_iter().collect(),
            frameworks: frameworks.into_iter().collect(),
            dexts: dexts.into_iter().collect(),
            fonts: fonts.into_iter().collect(),
            paths: paths.into_iter().collect(),
            optional: Vec::new(),
        },
        launchd: FeatureLaunchd {
            enable: launchd_enable.into_iter().collect(),
            disable: Vec::new(),
        },
        overlays: BTreeMap::new(),
        smoke: Some(FeatureSmoke {
            script: smoke_name,
            timeout_secs: 60,
        }),
        base_dir: PathBuf::new(),
    };

    let candidate_toml = toml::to_string_pretty(&candidate)?;

    let (diff, overlay_toml) = match &args.baseline_feature {
        Some(base_path) => {
            let base = FeaturePack::load(base_path)?;
            let d = diff_feature_packs(&base, &candidate);
            let ov_toml = if !d.is_empty() {
                let major = args.overlay_major.as_deref().unwrap_or("27");
                let mut map = BTreeMap::new();
                map.insert(major.to_string(), d.to_overlay());
                #[derive(Serialize)]
                struct OvWrap {
                    overlays: BTreeMap<String, FeatureOverlay>,
                }
                Some(toml::to_string_pretty(&OvWrap { overlays: map })?)
            } else {
                None
            };
            (Some(d), ov_toml)
        }
        None => (None, None),
    };

    Ok(TraceFeatureResult {
        candidate,
        candidate_toml,
        traced_raw_paths,
        static_closure_added,
        diff,
        overlay_toml,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_feature_parses_fs_usage_collapses_bundles_and_diffs_upgrade_overlay() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("sbin")).unwrap();

        let log_path = tmp.path().join("fs_usage.log");
        fs::write(
            &log_path,
            r#"
12:00:01.001  open              /usr/bin/hdiutil                                                     0.000012   sh
12:00:01.002  open              /sbin/newfs_apfs                                                     0.000010   sh
12:00:01.003  stat64            /System/Library/PrivateFrameworks/DiskImages2.framework/Versions/A/DiskImages2  0.000008   hdiutil
12:00:01.004  stat64            /System/Library/PrivateFrameworks/DiskImages3.framework/Versions/A/Resources/Info.plist  0.000005   hdiutil
12:00:01.005  open              /System/Library/DriverExtensions/com.apple.DriverKit-AppleVirtIOUSB.dext/Contents/Info.plist  0.000004   hdiutil
12:00:01.006  open              /System/Library/LaunchDaemons/com.apple.diskimagesiod.plist          0.000003   launchd
12:00:01.007  open              /System/Library/Fonts/PingFang.ttc                                   0.000002   app
12:00:01.008  open              /private/tmp/apfs-tools-smoke.1234/test.raw                          0.000001   sh
12:00:01.009  open              /dev/null                                                            0.000001   sh
12:00:01.010  execve            /bin/sh                                                              0.000001   sh
"#,
        )
        .unwrap();

        // Baseline pack missing `DiskImages3.framework` (simulates macOS 26 -> 27 rename!)
        let base_dir = tmp.path().join("baseline");
        fs::create_dir_all(&base_dir).unwrap();
        fs::write(
            base_dir.join("feature.toml"),
            r#"
name = "apfs-tools"
requires = ["core"]

[files]
binaries = ["sbin/newfs_apfs", "usr/bin/hdiutil"]
frameworks = ["System/Library/PrivateFrameworks/DiskImages2.framework"]
dexts = ["com.apple.DriverKit-AppleVirtIOUSB.dext"]
fonts = ["PingFang.ttc"]

[launchd]
enable = ["com.apple.diskimagesiod"]
"#,
        )
        .unwrap();

        let res = trace_feature(&TraceFeatureArgs {
            name: "apfs-tools".to_string(),
            description: String::new(),
            requires: vec!["core".to_string()],
            smoke_script: PathBuf::from("smoke.sh"),
            root_dir: root,
            dyld_cache: None,
            baseline_feature: Some(base_dir),
            from_fs_usage_log: Some(log_path),
            seed_binaries: Vec::new(),
            overlay_major: Some("27".to_string()),
        })
        .unwrap();

        // Noise (`/private/tmp`, `/dev/null`, `/bin/sh`) must be filtered out;
        // bundles must be collapsed cleanly to top-level `.framework` & `.dext`.
        assert_eq!(
            res.candidate.files.binaries,
            vec!["sbin/newfs_apfs", "usr/bin/hdiutil"]
        );
        assert_eq!(
            res.candidate.files.frameworks,
            vec![
                "System/Library/PrivateFrameworks/DiskImages2.framework",
                "System/Library/PrivateFrameworks/DiskImages3.framework",
            ]
        );
        assert_eq!(
            res.candidate.files.dexts,
            vec!["com.apple.DriverKit-AppleVirtIOUSB.dext"]
        );
        assert_eq!(res.candidate.files.fonts, vec!["PingFang.ttc"]);
        assert_eq!(res.candidate.launchd.enable, vec!["com.apple.diskimagesiod"]);

        // Diff must pinpoint the exact new macOS 27 framework and emit `[overlays."27"]`!
        let diff = res.diff.as_ref().unwrap();
        assert_eq!(
            diff.added_frameworks,
            vec!["System/Library/PrivateFrameworks/DiskImages3.framework"]
        );
        assert!(diff.removed_frameworks.is_empty());
        let ov = res.overlay_toml.as_deref().unwrap();
        assert!(ov.contains("[overlays.27]") || ov.contains("[overlays.\"27\"]"), "{ov}");
        assert!(ov.contains("DiskImages3.framework"), "{ov}");
    }
}
