//! Lightweight pure-Rust `launchd` service enable/disable tuner (`nai-mkrootfs launchd-tune`).
//!
//! Edits `<root>/private/var/db/com.apple.xpc.launchd/disabled.plist` (system daemons) and
//! `disabled.<uid>.plist` (GUI user agents, default uid 501) atomically so Layer 3 Dockerfiles
//! and `feature.toml` add-ons can toggle services with ~几十 KB overhead and zero Layer 2 churn.

use anyhow::{Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Target scope for `launchd-tune`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchdScope {
    /// Update both system (`disabled.plist`) and user (`disabled.<uid>.plist`).
    Both,
    /// Update only system (`disabled.plist`).
    SystemOnly,
    /// Update only user (`disabled.<uid>.plist`).
    UserOnly,
}

#[derive(Clone, Debug)]
pub struct LaunchdTuneArgs {
    /// Root filesystem directory (`/` when running inside a Guest Dockerfile, or mounted Data root).
    pub root: PathBuf,
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub user_uid: u32,
    pub scope: LaunchdScope,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdTuneResult {
    pub system_plist: Option<PathBuf>,
    pub user_plist: Option<PathBuf>,
    pub enabled: Vec<String>,
    pub disabled: Vec<String>,
    pub system_disabled_count: usize,
    pub user_disabled_count: usize,
}

fn db_dir(root: &Path) -> PathBuf {
    root.join("private/var/db/com.apple.xpc.launchd")
}

fn load_dict(path: &Path) -> Result<Dictionary> {
    if !path.is_file() {
        return Ok(Dictionary::new());
    }
    match plist::from_file::<_, Value>(path)
        .with_context(|| format!("read launchd plist '{}'", path.display()))?
    {
        Value::Dictionary(d) => Ok(d),
        _ => Ok(Dictionary::new()),
    }
}

fn write_xml_atomic(path: &Path, dict: &Dictionary) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("plist.tmp.{}", std::process::id()));
    plist::to_file_xml(&tmp, &Value::Dictionary(dict.clone()))
        .with_context(|| format!("write launchd plist '{}'", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("rename '{}' -> '{}'", tmp.display(), path.display()))?;
    Ok(())
}

/// Apply `enable` / `disable` label mutations onto `disabled.plist` and/or `disabled.<uid>.plist`.
///
/// Semantics match macOS `launchd`:
/// - `enable`: sets `<label> => false` (or removes `true` override so launchd loads the service);
///   specifically we remove any existing `true` key and insert `false` if not already absent?
///   In macOS `disabled.plist`, removing a `true` entry (or setting `false`) enables the service.
///   Setting explicit `false` guarantees overriding a plist's `Disabled = true` default too!
/// - `disable`: sets `<label> => true`.
pub fn tune_launchd(args: &LaunchdTuneArgs) -> Result<LaunchdTuneResult> {
    let dir = db_dir(&args.root);
    fs::create_dir_all(&dir)?;

    let sys_path = dir.join("disabled.plist");
    let usr_path = dir.join(format!("disabled.{}.plist", args.user_uid));

    let touch_sys = matches!(args.scope, LaunchdScope::Both | LaunchdScope::SystemOnly);
    let touch_usr = matches!(args.scope, LaunchdScope::Both | LaunchdScope::UserOnly);

    let mut sys_dict = if touch_sys {
        load_dict(&sys_path)?
    } else {
        Dictionary::new()
    };
    let mut usr_dict = if touch_usr {
        load_dict(&usr_path)?
    } else {
        Dictionary::new()
    };

    for label in &args.enable {
        let lbl = label.trim();
        if lbl.is_empty() {
            continue;
        }
        if touch_sys {
            // Removing a `true` entry from disabled.plist enables the job; if the job has
            // `Disabled = true` in its plist, explicit `false` overrides it.
            sys_dict.insert(lbl.to_string(), Value::Boolean(false));
        }
        if touch_usr {
            usr_dict.insert(lbl.to_string(), Value::Boolean(false));
        }
    }

    for label in &args.disable {
        let lbl = label.trim();
        if lbl.is_empty() {
            continue;
        }
        if touch_sys {
            sys_dict.insert(lbl.to_string(), Value::Boolean(true));
        }
        if touch_usr {
            usr_dict.insert(lbl.to_string(), Value::Boolean(true));
        }
    }

    if touch_sys {
        write_xml_atomic(&sys_path, &sys_dict)?;
    }
    if touch_usr {
        write_xml_atomic(&usr_path, &usr_dict)?;
    }

    let count_true = |d: &Dictionary| -> usize {
        d.values()
            .filter(|v| v.as_boolean() == Some(true))
            .count()
    };

    Ok(LaunchdTuneResult {
        system_plist: touch_sys.then_some(sys_path),
        user_plist: touch_usr.then_some(usr_path),
        enabled: args.enable.clone(),
        disabled: args.disable.clone(),
        system_disabled_count: count_true(&sys_dict),
        user_disabled_count: count_true(&usr_dict),
    })
}

/// Read the current `label -> disabled` map from `disabled.plist` and `disabled.<uid>.plist`.
pub fn list_launchd_overrides(
    root: &Path,
    user_uid: u32,
) -> Result<(BTreeMap<String, bool>, BTreeMap<String, bool>)> {
    let dir = db_dir(root);
    let to_map = |p: &Path| -> Result<BTreeMap<String, bool>> {
        let d = load_dict(p)?;
        let mut m = BTreeMap::new();
        for (k, v) in d {
            if let Some(b) = v.as_boolean() {
                m.insert(k, b);
            }
        }
        Ok(m)
    };
    Ok((
        to_map(&dir.join("disabled.plist"))?,
        to_map(&dir.join(format!("disabled.{user_uid}.plist")))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchd_tune_updates_preserves_and_lists_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("private/var/db/com.apple.xpc.launchd");
        fs::create_dir_all(&db).unwrap();

        let mut initial = Dictionary::new();
        initial.insert("com.apple.keep.disabled".to_string(), Value::Boolean(true));
        initial.insert("com.apple.diskimagesiod".to_string(), Value::Boolean(true));
        plist::to_file_xml(db.join("disabled.plist"), &Value::Dictionary(initial)).unwrap();

        let res = tune_launchd(&LaunchdTuneArgs {
            root: tmp.path().to_path_buf(),
            enable: vec!["com.apple.diskimagesiod".to_string()],
            disable: vec!["com.apple.audio.coreaudiod".to_string()],
            user_uid: 501,
            scope: LaunchdScope::Both,
        })
        .unwrap();

        assert_eq!(res.system_disabled_count, 2); // keep.disabled + coreaudiod
        assert_eq!(res.user_disabled_count, 1); // coreaudiod

        let (sys, usr) = list_launchd_overrides(tmp.path(), 501).unwrap();
        assert_eq!(sys.get("com.apple.keep.disabled"), Some(&true));
        assert_eq!(sys.get("com.apple.diskimagesiod"), Some(&false));
        assert_eq!(sys.get("com.apple.audio.coreaudiod"), Some(&true));
        assert_eq!(usr.get("com.apple.audio.coreaudiod"), Some(&true));
        assert_eq!(usr.get("com.apple.diskimagesiod"), Some(&false));
    }
}
