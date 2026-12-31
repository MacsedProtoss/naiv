//! Declarative `profile.toml` & atomic `feature.toml` (Feature Pack) loader, version overlay
//! merger, and DAG dependency resolver for `nai-mkrootfs`.

use crate::config::{
    GUI_CORESERVICES_EXCLUDES, GUI_DRIVER_EXTENSIONS, GUI_FONT_PATTERNS, GUI_FRAMEWORKS_EXCLUDES,
    GUI_PRIVATEFRAMEWORKS_EXCLUDES, USR_CORE_EXCLUDES,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Default Terminal.app path retained by legacy `layered --with-gui` when no profile overrides it.
pub const DEFAULT_SYSTEM_APP_TERMINAL: &str = "System/Applications/Utilities/Terminal.app";
/// Default Dock entry URL path for legacy `layered --with-gui`.
pub const DEFAULT_DOCK_APP_TERMINAL: &str = "/System/Applications/Utilities/Terminal.app";

/// Declarative file list inside a `feature.toml` atomic capability pack.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureFiles {
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub frameworks: Vec<String>,
    #[serde(default)]
    pub dexts: Vec<String>,
    #[serde(default)]
    pub fonts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
}

/// Launchd daemon/agent toggles inside a `feature.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureLaunchd {
    #[serde(default)]
    pub enable: Vec<String>,
    #[serde(default)]
    pub disable: Vec<String>,
}

/// Per-major-macOS-version incremental delta inside `feature.toml` (e.g. `[overlays."27"]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureOverlay {
    #[serde(default)]
    pub binaries_add: Vec<String>,
    #[serde(default)]
    pub frameworks_add: Vec<String>,
    #[serde(default)]
    pub dexts_add: Vec<String>,
    #[serde(default)]
    pub fonts_add: Vec<String>,
    #[serde(default)]
    pub paths_add: Vec<String>,
    #[serde(default)]
    pub optional_add: Vec<String>,
    #[serde(default)]
    pub launchd_enable_add: Vec<String>,
    #[serde(default)]
    pub launchd_disable_add: Vec<String>,
}

/// Mandatory runtime smoke test declaration inside `feature.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureSmoke {
    pub script: String,
    #[serde(default = "default_smoke_timeout")]
    pub timeout_secs: u64,
}

fn default_smoke_timeout() -> u64 {
    60
}

/// Atomic capability pack (`images/macos/features/<name>/feature.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeaturePack {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub min_macos: Option<String>,
    #[serde(default)]
    pub files: FeatureFiles,
    #[serde(default)]
    pub launchd: FeatureLaunchd,
    #[serde(default)]
    pub overlays: BTreeMap<String, FeatureOverlay>,
    #[serde(default)]
    pub smoke: Option<FeatureSmoke>,
    /// Directory containing `feature.toml` (populated on load, not serialized).
    #[serde(skip)]
    pub base_dir: PathBuf,
}

impl FeaturePack {
    /// Load a `FeaturePack` from either a directory containing `feature.toml` or a `.toml` file.
    pub fn load(path: &Path) -> Result<Self> {
        let (toml_path, base_dir) = if path.is_dir() {
            (path.join("feature.toml"), path.to_path_buf())
        } else {
            let parent = path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            (path.to_path_buf(), parent)
        };
        let raw = fs::read_to_string(&toml_path)
            .with_context(|| format!("read feature pack '{}'", toml_path.display()))?;
        let mut pack: FeaturePack = toml::from_str(&raw)
            .with_context(|| format!("parse feature pack '{}'", toml_path.display()))?;
        if pack.name.trim().is_empty() {
            bail!("feature pack '{}' has empty `name`", toml_path.display());
        }
        pack.base_dir = base_dir;
        Ok(pack)
    }

    /// Return a copy of this pack with `[overlays."<major>"]` merged if present.
    pub fn with_macos_major_overlay(&self, macos_major: Option<&str>) -> Self {
        let mut out = self.clone();
        let Some(major) = macos_major.and_then(|s| s.split('.').next()) else {
            return out;
        };
        if let Some(ov) = self.overlays.get(major) {
            extend_unique(&mut out.files.binaries, &ov.binaries_add);
            extend_unique(&mut out.files.frameworks, &ov.frameworks_add);
            extend_unique(&mut out.files.dexts, &ov.dexts_add);
            extend_unique(&mut out.files.fonts, &ov.fonts_add);
            extend_unique(&mut out.files.paths, &ov.paths_add);
            extend_unique(&mut out.files.optional, &ov.optional_add);
            extend_unique(&mut out.launchd.enable, &ov.launchd_enable_add);
            extend_unique(&mut out.launchd.disable, &ov.launchd_disable_add);
        }
        out
    }

    /// Enumerate all required relative source paths (binaries + frameworks + dexts + paths),
    /// normalized without leading `/`.
    pub fn required_rel_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.files.binaries {
            push_unique(&mut out, strip_leading_slash(p));
        }
        for p in &self.files.frameworks {
            push_unique(&mut out, strip_leading_slash(p));
        }
        for p in &self.files.dexts {
            let norm = strip_leading_slash(p);
            if norm.contains('/') {
                push_unique(&mut out, norm);
            } else {
                push_unique(&mut out, format!("System/Library/DriverExtensions/{norm}"));
            }
        }
        for p in &self.files.paths {
            push_unique(&mut out, strip_leading_slash(p));
        }
        out
    }

    /// Enumerate optional relative paths (missing paths do not fail staging).
    pub fn optional_rel_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.files.optional {
            push_unique(&mut out, strip_leading_slash(p));
        }
        out
    }
}

/// Topologically sort `packs` by `requires`, validating that every dependency is either a
/// provided base (`"core"`, `"gui"`, `"gui-base"`) or another pack in `packs`, and rejecting cycles.
pub fn resolve_feature_dag(
    packs: &[FeaturePack],
    available_bases: &[&str],
) -> Result<Vec<FeaturePack>> {
    let base_set: HashSet<&str> = available_bases.iter().copied().collect();
    let by_name: HashMap<&str, usize> = packs
        .iter()
        .enumerate()
        .map(|(i, p)| (p.name.as_str(), i))
        .collect();

    // 0 = unvisited, 1 = visiting (in stack), 2 = visited
    let mut state = vec![0u8; packs.len()];
    let mut order = Vec::with_capacity(packs.len());

    fn dfs(
        idx: usize,
        packs: &[FeaturePack],
        by_name: &HashMap<&str, usize>,
        base_set: &HashSet<&str>,
        state: &mut [u8],
        order: &mut Vec<usize>,
        stack: &mut Vec<String>,
    ) -> Result<()> {
        if state[idx] == 2 {
            return Ok(());
        }
        if state[idx] == 1 {
            let cycle = stack.join(" -> ");
            bail!(
                "circular feature pack dependency detected: {cycle} -> {}",
                packs[idx].name
            );
        }
        state[idx] = 1;
        stack.push(packs[idx].name.clone());
        for req in &packs[idx].requires {
            if base_set.contains(req.as_str()) {
                continue;
            }
            let dep_idx = *by_name.get(req.as_str()).ok_or_else(|| {
                anyhow!(
                    "feature pack '{}' requires '{}', which is neither an active base nor a loaded feature pack",
                    packs[idx].name,
                    req
                )
            })?;
            dfs(dep_idx, packs, by_name, base_set, state, order, stack)?;
        }
        stack.pop();
        state[idx] = 2;
        order.push(idx);
        Ok(())
    }

    let mut stack = Vec::new();
    for i in 0..packs.len() {
        dfs(
            i, packs, &by_name, &base_set, &mut state, &mut order, &mut stack,
        )?;
    }

    Ok(order.into_iter().map(|i| packs[i].clone()).collect())
}

/// Inheritance baseline for a `profile.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileBase {
    BuiltinCore,
    BuiltinGui,
    Empty,
}

impl ProfileBase {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "builtin:core" | "core" | "headless" => Ok(Self::BuiltinCore),
            "builtin:gui" | "gui" | "gui-base" => Ok(Self::BuiltinGui),
            "empty" | "none" => Ok(Self::Empty),
            other => bail!(
                "unknown profile `inherits` value '{other}' (expected 'builtin:core', 'builtin:gui', or 'empty')"
            ),
        }
    }
}

/// Escape-hatch extra rules inside `profile.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileExtra {
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    #[serde(default)]
    pub launchd_enable: Vec<String>,
    #[serde(default)]
    pub launchd_disable: Vec<String>,
}

/// GUI/user provisioning configuration inside `profile.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileProvision {
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub autologin: Option<bool>,
    /// System apps (relative to System root, e.g. `System/Applications/Utilities/Terminal.app`)
    /// to copy into Layer 2. `Some(vec![])` explicitly copies zero system apps (`gui-base`).
    #[serde(default)]
    pub system_apps: Option<Vec<String>>,
    /// App paths pinned in the initial Dock `persistent-apps` (e.g. `["/Applications/Ghostty.app"]`).
    /// `Some(vec![])` creates a clean empty Dock (`gui-base`).
    #[serde(default)]
    pub dock_apps: Option<Vec<String>>,
}

/// Declarative rootfs trimming profile (`images/macos/profiles/*.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkrootfsProfile {
    #[serde(default = "default_inherits")]
    pub inherits: String,
    #[serde(default)]
    pub strip_rosetta: Option<bool>,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub drop_features: Vec<String>,
    #[serde(default)]
    pub extra: ProfileExtra,
    #[serde(default)]
    pub provision: ProfileProvision,
    #[serde(skip)]
    pub base_dir: PathBuf,
}

fn default_inherits() -> String {
    "builtin:gui".to_string()
}

impl MkrootfsProfile {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read mkrootfs profile '{}'", path.display()))?;
        let mut p: MkrootfsProfile = toml::from_str(&raw)
            .with_context(|| format!("parse mkrootfs profile '{}'", path.display()))?;
        let _ = ProfileBase::parse(&p.inherits)?;
        p.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(p)
    }

    pub fn base_kind(&self) -> Result<ProfileBase> {
        ProfileBase::parse(&self.inherits)
    }
}

/// Materialized effective staging configuration consumed by `stage_core_system`, `stage_gui_layer2`,
/// `provision_gui_data`, and `build_layered`.
#[derive(Clone, Debug)]
pub struct ResolvedProfile {
    pub base: ProfileBase,
    pub strip_rosetta: bool,
    pub usr_core_excludes: Vec<String>,
    pub gui_coreservices_excludes: Vec<String>,
    pub gui_frameworks_excludes: Vec<String>,
    pub gui_privateframeworks_excludes: Vec<String>,
    pub gui_font_patterns: Vec<String>,
    pub gui_driver_extensions: Vec<String>,
    pub system_apps: Vec<String>,
    pub dock_apps: Vec<String>,
    pub autologin: bool,
    pub user: Option<String>,
    pub password: Option<String>,
    pub extra_include_paths: Vec<String>,
    pub extra_exclude_globs: Vec<String>,
    pub launchd_enable: BTreeSet<String>,
    pub launchd_disable: BTreeSet<String>,
    pub feature_packs: Vec<FeaturePack>,
}

impl ResolvedProfile {
    /// Legacy built-in default matching historical `nai-mkrootfs layered` behavior 1:1
    /// (retains `Terminal.app` in System/Applications and pins it in the initial Dock).
    pub fn builtin_legacy(base: ProfileBase, strip_rosetta: bool) -> Self {
        let mut usr_core_excludes = to_vec(USR_CORE_EXCLUDES);
        let mut gui_coreservices_excludes = to_vec(GUI_CORESERVICES_EXCLUDES);
        let mut gui_frameworks_excludes = to_vec(GUI_FRAMEWORKS_EXCLUDES);
        let mut gui_privateframeworks_excludes = to_vec(GUI_PRIVATEFRAMEWORKS_EXCLUDES);
        let mut gui_font_patterns = to_vec(GUI_FONT_PATTERNS);
        let mut gui_driver_extensions = to_vec(GUI_DRIVER_EXTENSIONS);

        if base == ProfileBase::Empty {
            usr_core_excludes.clear();
            gui_coreservices_excludes.clear();
            gui_frameworks_excludes.clear();
            gui_privateframeworks_excludes.clear();
            gui_font_patterns.clear();
            gui_driver_extensions.clear();
        }

        let (system_apps, dock_apps) = match base {
            ProfileBase::BuiltinGui => (
                vec![DEFAULT_SYSTEM_APP_TERMINAL.to_string()],
                vec![DEFAULT_DOCK_APP_TERMINAL.to_string()],
            ),
            ProfileBase::BuiltinCore | ProfileBase::Empty => (Vec::new(), Vec::new()),
        };

        Self {
            base,
            strip_rosetta,
            usr_core_excludes,
            gui_coreservices_excludes,
            gui_frameworks_excludes,
            gui_privateframeworks_excludes,
            gui_font_patterns,
            gui_driver_extensions,
            system_apps,
            dock_apps,
            autologin: true,
            user: None,
            password: None,
            extra_include_paths: Vec::new(),
            extra_exclude_globs: Vec::new(),
            launchd_enable: BTreeSet::new(),
            launchd_disable: BTreeSet::new(),
            feature_packs: Vec::new(),
        }
    }

    /// Resolve a `MkrootfsProfile` (plus any referenced `FeaturePack`s) for an optional macOS major
    /// version (e.g. `"26"` or `"26.5"`).
    pub fn from_profile(
        profile: &MkrootfsProfile,
        macos_major: Option<&str>,
        feature_search_dirs: &[PathBuf],
        default_strip_rosetta: bool,
    ) -> Result<Self> {
        let base = profile.base_kind()?;
        let strip_rosetta = profile.strip_rosetta.unwrap_or(default_strip_rosetta);
        let mut out = Self::builtin_legacy(base, strip_rosetta);

        // Apply named `drop_features`
        for drop in &profile.drop_features {
            match drop.trim().to_ascii_lowercase().as_str() {
                "terminal" => {
                    out.system_apps.retain(|a| !a.ends_with("Terminal.app"));
                    out.dock_apps.retain(|a| !a.ends_with("Terminal.app"));
                }
                "dock" => {
                    push_unique(&mut out.gui_coreservices_excludes, "Dock.app".to_string());
                    out.dock_apps.clear();
                    out.launchd_disable
                        .insert("com.apple.Dock.agent".to_string());
                }
                "finder" => {
                    push_unique(&mut out.gui_coreservices_excludes, "Finder.app".to_string());
                    out.launchd_disable.insert("com.apple.Finder".to_string());
                }
                "spotlight" => {
                    push_unique(
                        &mut out.gui_coreservices_excludes,
                        "Spotlight.app".to_string(),
                    );
                    out.launchd_disable
                        .insert("com.apple.Spotlight".to_string());
                    out.launchd_disable
                        .insert("com.apple.metadata.mds".to_string());
                }
                "audio" => {
                    out.launchd_disable
                        .insert("com.apple.audio.coreaudiod".to_string());
                    out.launchd_disable.insert("com.apple.audiomxd".to_string());
                }
                "wallpaper" => {
                    out.launchd_disable
                        .insert("com.apple.wallpaper.agent".to_string());
                }
                other => {
                    bail!(
                        "unknown `drop_features` entry '{other}' (supported: terminal, dock, finder, spotlight, audio, wallpaper)"
                    );
                }
            }
        }

        // Apply explicit `[provision]` overrides
        if let Some(ref apps) = profile.provision.system_apps {
            out.system_apps = apps.iter().map(|s| strip_leading_slash(s)).collect();
        }
        if let Some(ref dock) = profile.provision.dock_apps {
            out.dock_apps = dock.clone();
        }
        if let Some(auto) = profile.provision.autologin {
            out.autologin = auto;
        }
        if profile.provision.user.is_some() {
            out.user = profile.provision.user.clone();
        }
        if profile.provision.password.is_some() {
            out.password = profile.provision.password.clone();
        }

        // Apply `[extra]` escape hatches
        for inc in &profile.extra.include_paths {
            let norm = strip_leading_slash(inc);
            // If user explicitly includes a Framework/PrivateFramework/CoreService that was in the
            // built-in exclude list, lift it out of the exclude list automatically.
            if let Some(name) = norm.strip_prefix("System/Library/Frameworks/") {
                let top = name.split('/').next().unwrap_or(name);
                out.gui_frameworks_excludes.retain(|e| e != top);
            } else if let Some(name) = norm.strip_prefix("System/Library/PrivateFrameworks/") {
                let top = name.split('/').next().unwrap_or(name);
                out.gui_privateframeworks_excludes.retain(|e| e != top);
            } else if let Some(name) = norm.strip_prefix("System/Library/CoreServices/") {
                let top = name.split('/').next().unwrap_or(name);
                out.gui_coreservices_excludes.retain(|e| e != top);
            }
            push_unique(&mut out.extra_include_paths, norm);
        }
        for ex in &profile.extra.exclude_globs {
            push_unique(&mut out.extra_exclude_globs, ex.clone());
        }
        for l in &profile.extra.launchd_enable {
            out.launchd_disable.remove(l);
            out.launchd_enable.insert(l.clone());
        }
        for l in &profile.extra.launchd_disable {
            out.launchd_enable.remove(l);
            out.launchd_disable.insert(l.clone());
        }

        // Resolve and merge referenced Feature Packs
        if !profile.features.is_empty() {
            let mut loaded = Vec::with_capacity(profile.features.len());
            for spec in &profile.features {
                let pack_path = resolve_feature_path(spec, &profile.base_dir, feature_search_dirs)?;
                let pack = FeaturePack::load(&pack_path)?.with_macos_major_overlay(macos_major);
                loaded.push(pack);
            }
            let available_bases: Vec<&str> = match base {
                ProfileBase::BuiltinGui => vec!["core", "headless", "gui", "gui-base"],
                ProfileBase::BuiltinCore => vec!["core", "headless"],
                ProfileBase::Empty => vec![],
            };
            let sorted = resolve_feature_dag(&loaded, &available_bases)?;
            for pack in &sorted {
                for f in &pack.files.fonts {
                    push_unique(&mut out.gui_font_patterns, f.clone());
                }
                for d in &pack.files.dexts {
                    let base_name = d.rsplit('/').next().unwrap_or(d).to_string();
                    push_unique(&mut out.gui_driver_extensions, base_name);
                }
                for l in &pack.launchd.enable {
                    out.launchd_disable.remove(l);
                    out.launchd_enable.insert(l.clone());
                }
                for l in &pack.launchd.disable {
                    out.launchd_enable.remove(l);
                    out.launchd_disable.insert(l.clone());
                }
            }
            out.feature_packs = sorted;
        }

        Ok(out)
    }
}

fn resolve_feature_path(spec: &str, profile_dir: &Path, extra_dirs: &[PathBuf]) -> Result<PathBuf> {
    let direct = Path::new(spec);
    if direct.is_absolute() && direct.exists() {
        return Ok(direct.to_path_buf());
    }
    let rel_to_profile = profile_dir.join(spec);
    if rel_to_profile.exists() {
        return Ok(rel_to_profile);
    }
    // Check sibling `../features/<spec>` (standard `images/macos/profiles/*.toml` -> `../features/`)
    if let Some(parent) = profile_dir.parent() {
        let sibling = parent.join("features").join(spec);
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    for dir in extra_dirs {
        let cand = dir.join(spec);
        if cand.exists() {
            return Ok(cand);
        }
    }
    bail!(
        "feature pack '{spec}' not found (checked relative to '{}' and {:?})",
        profile_dir.display(),
        extra_dirs
    )
}

fn strip_leading_slash(s: &str) -> String {
    s.trim().trim_start_matches('/').to_string()
}

fn to_vec(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|&s| s.to_string()).collect()
}

fn push_unique(dst: &mut Vec<String>, item: String) {
    if !dst.contains(&item) {
        dst.push(item);
    }
}

fn extend_unique(dst: &mut Vec<String>, src: &[String]) {
    for item in src {
        push_unique(dst, item.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_pack_applies_macos_major_overlay_and_resolves_dag() {
        let tmp = tempfile::tempdir().unwrap();
        let f_a = tmp.path().join("apfs-tools");
        let f_b = tmp.path().join("builder-extra");
        fs::create_dir_all(&f_a).unwrap();
        fs::create_dir_all(&f_b).unwrap();

        fs::write(
            f_a.join("feature.toml"),
            r#"
name = "apfs-tools"
description = "APFS tooling"
requires = ["core"]

[files]
binaries = ["usr/bin/hdiutil", "sbin/newfs_apfs"]
frameworks = ["System/Library/PrivateFrameworks/DiskImages2.framework"]
optional = ["usr/libexec/diskimagesiod"]

[launchd]
enable = ["com.apple.diskimagesiod"]

[overlays."27"]
frameworks_add = ["System/Library/PrivateFrameworks/DiskImages3.framework"]

[smoke]
script = "smoke.sh"
timeout_secs = 45
"#,
        )
        .unwrap();

        fs::write(
            f_b.join("feature.toml"),
            r#"
name = "builder-extra"
requires = ["apfs-tools"]
[files]
binaries = ["usr/bin/tar"]
"#,
        )
        .unwrap();

        let pack_b = FeaturePack::load(&f_b)
            .unwrap()
            .with_macos_major_overlay(Some("27.1"));
        let pack_a = FeaturePack::load(&f_a)
            .unwrap()
            .with_macos_major_overlay(Some("27.1"));
        assert!(pack_a
            .files
            .frameworks
            .contains(&"System/Library/PrivateFrameworks/DiskImages3.framework".to_string()));

        // Pass in reverse order; DAG must emit apfs-tools before builder-extra.
        let ordered = resolve_feature_dag(&[pack_b, pack_a], &["core"]).unwrap();
        assert_eq!(ordered[0].name, "apfs-tools");
        assert_eq!(ordered[1].name, "builder-extra");
    }

    #[test]
    fn feature_dag_rejects_cycles_and_missing_deps() {
        let mk = |name: &str, req: &str| FeaturePack {
            name: name.to_string(),
            description: String::new(),
            requires: vec![req.to_string()],
            min_macos: None,
            files: FeatureFiles::default(),
            launchd: FeatureLaunchd::default(),
            overlays: BTreeMap::new(),
            smoke: None,
            base_dir: PathBuf::new(),
        };
        let err = resolve_feature_dag(&[mk("a", "b"), mk("b", "a")], &["core"]).unwrap_err();
        assert!(err.to_string().contains("circular"), "{err}");

        let err2 = resolve_feature_dag(&[mk("a", "missing-pack")], &["core"]).unwrap_err();
        assert!(err2.to_string().contains("missing-pack"), "{err2}");
    }

    #[test]
    fn profile_gui_base_drops_terminal_and_lifts_extra_framework_includes() {
        let tmp = tempfile::tempdir().unwrap();
        let prof_path = tmp.path().join("gui-base.toml");
        fs::write(
            &prof_path,
            r#"
inherits = "builtin:gui"
strip_rosetta = true
drop_features = ["terminal", "audio"]

[extra]
include_paths = ["System/Library/Frameworks/Vision.framework"]
exclude_globs = ["**/AGXMetal*"]
launchd_enable = ["com.apple.CoreML"]

[provision]
user = "nai"
autologin = true
system_apps = []
dock_apps = []
"#,
        )
        .unwrap();

        let prof = MkrootfsProfile::load(&prof_path).unwrap();
        let resolved = ResolvedProfile::from_profile(&prof, Some("26.5"), &[], true).unwrap();
        assert!(resolved.system_apps.is_empty());
        assert!(resolved.dock_apps.is_empty());
        assert!(!resolved
            .gui_frameworks_excludes
            .contains(&"Vision.framework".to_string()));
        assert!(resolved
            .launchd_disable
            .contains("com.apple.audio.coreaudiod"));
        assert!(resolved.launchd_enable.contains("com.apple.CoreML"));
        assert_eq!(resolved.user.as_deref(), Some("nai"));
    }

    #[test]
    fn checked_in_repo_profiles_and_feature_packs_parse_and_resolve() {
        let repo_images = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/macos");
        let profiles_dir = repo_images.join("profiles");
        let features_dir = repo_images.join("features");

        let core_prof = MkrootfsProfile::load(&profiles_dir.join("core.toml")).unwrap();
        let core_res = ResolvedProfile::from_profile(
            &core_prof,
            Some("26.5"),
            std::slice::from_ref(&features_dir),
            true,
        )
        .unwrap();
        assert_eq!(core_res.base, ProfileBase::BuiltinCore);
        assert!(core_res.system_apps.is_empty());

        let gui_base = MkrootfsProfile::load(&profiles_dir.join("gui-base.toml")).unwrap();
        let gui_res = ResolvedProfile::from_profile(
            &gui_base,
            Some("26.5"),
            std::slice::from_ref(&features_dir),
            true,
        )
        .unwrap();
        assert_eq!(gui_res.base, ProfileBase::BuiltinGui);
        assert!(gui_res
            .feature_packs
            .iter()
            .any(|pack| pack.name == "audio"));
        assert!(gui_res
            .launchd_enable
            .contains("com.apple.audio.coreaudiod"));
        assert!(
            gui_res.system_apps.is_empty(),
            "gui-base must not ship opinionated system apps"
        );
        assert!(
            gui_res.dock_apps.is_empty(),
            "gui-base must keep an empty Dock"
        );
        assert!(gui_res
            .gui_coreservices_excludes
            .iter()
            .any(|e| e == "Finder.app"));
        assert!(!gui_res
            .gui_coreservices_excludes
            .iter()
            .any(|e| e == "Dock.app"));
        assert!(gui_res
            .launchd_disable
            .contains("com.apple.wallpaper.agent"));
        assert!(gui_res
            .extra_exclude_globs
            .iter()
            .any(|g| g.contains("AGXMetal")));

        let desktop_min =
            MkrootfsProfile::load(&profiles_dir.join("desktop-minimal.toml")).unwrap();
        let desktop_res = ResolvedProfile::from_profile(
            &desktop_min,
            Some("26.5"),
            std::slice::from_ref(&features_dir),
            true,
        )
        .unwrap();
        assert!(!desktop_res
            .gui_coreservices_excludes
            .iter()
            .any(|e| e == "Finder.app"));
        assert!(!desktop_res
            .gui_coreservices_excludes
            .iter()
            .any(|e| e == "Dock.app"));
        assert_eq!(
            desktop_res.system_apps,
            vec!["System/Applications/Utilities/Terminal.app"]
        );
        assert_eq!(
            desktop_res.dock_apps,
            vec!["/System/Applications/Utilities/Terminal.app"]
        );

        for (fname, expected_base) in [
            ("apfs-tools", "core"),
            ("cjk-fonts", "gui-base"),
            ("camera-uvc", "gui-base"),
            ("audio", "gui-base"),
        ] {
            let fdir = features_dir.join(fname);
            let pack = FeaturePack::load(&fdir).unwrap();
            assert_eq!(pack.name, fname);
            let smoke = pack.smoke.as_ref().expect("feature must define [smoke]");
            assert!(
                fdir.join(&smoke.script).is_file(),
                "missing smoke script for feature '{fname}'"
            );
            let dag = resolve_feature_dag(&[pack], &[expected_base]).unwrap();
            assert_eq!(dag.len(), 1);
        }
    }
}
