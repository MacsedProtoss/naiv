//! Host-side `nai-tools` bundle resolution and content-addressed immutable materialization.
//!
//! Decouples `nai-agent` (and future guest runtime libraries such as `libnai-preload.dylib`) from
//! user OS images by preparing an immutable directory `<data_dir>/tools/macos-arm64/<sha256>/`
//! exposed read-only via `virtio-fs` (`tag="nai-tools"`, guest mount `/opt/nai`).

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Configured host sources for `nai-tools` (`bin/nai-agent` + optional `lib/`).
#[derive(Clone, Debug, Default)]
pub(crate) struct ToolsSource {
    /// Explicit tools directory (`--tools-dir` / `NAI_TOOLS_DIR`), expected to contain `bin/nai-agent`
    /// and optionally `lib/*.dylib` or other guest helpers.
    pub tools_dir: Option<PathBuf>,
    /// Explicit `nai-agent` binary path (`--agent-bin` / `NAI_AGENT_BIN`), falling back to sibling
    /// / `<prefix>/libexec/nai/nai-agent`.
    pub agent_bin: Option<PathBuf>,
}

/// Resolved immutable tools directory and its content digest (`sha256:<hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedTools {
    pub dir: PathBuf,
    pub digest: String,
}

/// Locate a sibling `tools/` directory next to `nai-manager` or under `<prefix>/libexec/nai/tools`.
fn default_sibling_tools_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let sibling = dir.join("tools");
    if sibling.is_dir() {
        return Some(sibling);
    }
    let libexec = dir.parent()?.join("libexec").join("nai").join("tools");
    if libexec.is_dir() {
        return Some(libexec);
    }
    None
}

/// Locate `nai-agent` next to `nai-manager` or under `<prefix>/libexec/nai/nai-agent`.
fn default_sibling_agent_bin() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let sibling = dir.join("nai-agent");
    if sibling.is_file() {
        return Some(sibling);
    }
    let libexec = dir.parent()?.join("libexec").join("nai").join("nai-agent");
    if libexec.is_file() {
        return Some(libexec);
    }
    None
}

/// Collect regular files recursively under `root` keyed by normalized relative path.
fn collect_dir_files(root: &Path, prefix: &str, out: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    let dir = if prefix.is_empty() {
        root.to_path_buf()
    } else {
        root.join(prefix)
    };
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&dir).with_context(|| format!("read dir {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let rel = if prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_dir_files(root, &rel, out)?;
        } else if meta.is_file() {
            out.insert(rel, path);
        }
    }
    Ok(())
}

/// If a Mach-O binary built inside `nix develop` dynamically links against `/nix/store/.../libiconv.2.dylib`,
/// rewrite the install name to macOS's built-in `/usr/lib/libiconv.2.dylib` and ad-hoc re-sign so it
/// executes cleanly inside guest macOS VMs without `/nix/store`.
#[cfg(target_os = "macos")]
fn relink_nix_libiconv_if_needed(path: &Path) {
    let Ok(out) = Command::new("/usr/bin/otool").arg("-L").arg(path).output() else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let nix_iconv = stdout.lines().find_map(|line| {
        let tok = line.split_whitespace().next()?;
        if tok.starts_with("/nix/store/") && tok.contains("libiconv") {
            Some(tok.to_string())
        } else {
            None
        }
    });
    if let Some(old_lib) = nix_iconv {
        let _ = Command::new("/usr/bin/install_name_tool")
            .args(["-change", &old_lib, "/usr/lib/libiconv.2.dylib"])
            .arg(path)
            .output();
        let _ = Command::new("/usr/bin/codesign")
            .args(["--sign", "-", "--force"])
            .arg(path)
            .output();
    }
}

#[cfg(not(target_os = "macos"))]
fn relink_nix_libiconv_if_needed(_path: &Path) {}

/// Materialize `nai-tools` into an immutable, content-addressed directory under
/// `<data_dir>/tools/macos-arm64/<sha256>/`.
///
/// Returns `Ok(None)` when no `nai-agent` binary is available on the host (e.g. unit/mock tests).
pub(crate) fn materialize_tools_dir(
    data_dir: &Path,
    source: &ToolsSource,
) -> Result<Option<ResolvedTools>> {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();

    // 1. Optional tools directory (`--tools-dir` or sibling `tools/`)
    if let Some(ref td) = source.tools_dir {
        if !td.is_dir() {
            anyhow::bail!(
                "configured --tools-dir '{}' is not a directory",
                td.display()
            );
        }
        collect_dir_files(td, "", &mut files)?;
    } else if let Some(td) = default_sibling_tools_dir() {
        collect_dir_files(&td, "", &mut files)?;
    }

    // 2. Explicit `--agent-bin` overrides `bin/nai-agent`; otherwise fall back to sibling `nai-agent`
    //    if not already provided by `tools_dir`.
    if let Some(ref ab) = source.agent_bin {
        if !ab.is_file() {
            anyhow::bail!("configured --agent-bin '{}' does not exist", ab.display());
        }
        files.insert("bin/nai-agent".to_string(), ab.clone());
    } else if !files.contains_key("bin/nai-agent") {
        if let Some(ab) = default_sibling_agent_bin() {
            files.insert("bin/nai-agent".to_string(), ab);
        }
    }

    if !files.contains_key("bin/nai-agent") {
        return Ok(None);
    }

    let tools_root = data_dir.join("tools").join("macos-arm64");
    fs::create_dir_all(&tools_root)
        .with_context(|| format!("create tools root {}", tools_root.display()))?;

    // Stage into a unique temporary directory, normalize binaries (nix libiconv + mode), hash the
    // normalized payload, then atomically publish to `<tools_root>/<hex>/`.
    let stage = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(&tools_root)
        .context("create nai-tools staging dir")?;

    let mut hasher = Sha256::new();
    for (rel, src_path) in &files {
        let dst = stage.path().join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        // Data-only copy (strips host quarantine/provenance xattrs).
        {
            let mut r = fs::File::open(src_path)
                .with_context(|| format!("open tools source {}", src_path.display()))?;
            let mut w = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&dst)
                .with_context(|| format!("create staged tool {}", dst.display()))?;
            std::io::copy(&mut r, &mut w)?;
        }
        let is_exec = rel.starts_with("bin/") || rel.ends_with(".dylib");
        let mode = if is_exec { 0o755 } else { 0o644 };
        fs::set_permissions(&dst, fs::Permissions::from_mode(mode))?;
        if is_exec {
            relink_nix_libiconv_if_needed(&dst);
        }

        // Hash relative path + mode + normalized file contents deterministically.
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update(mode.to_le_bytes());
        let mut f = fs::File::open(&dst)?;
        std::io::copy(&mut f, &mut hasher)?;
        hasher.update([0u8]);
    }

    let hex_digest = hex::encode(hasher.finalize());
    let final_dir = tools_root.join(&hex_digest);
    if !final_dir.exists() {
        let stage_path = stage.keep();
        if let Err(e) = fs::rename(&stage_path, &final_dir) {
            if !final_dir.exists() {
                let _ = fs::remove_dir_all(&stage_path);
                return Err(e).with_context(|| {
                    format!(
                        "publish nai-tools dir {} -> {}",
                        stage_path.display(),
                        final_dir.display()
                    )
                });
            }
            // Another concurrent VM won the race and published the identical content-addressed dir.
            let _ = fs::remove_dir_all(&stage_path);
        }
    }

    Ok(Some(ResolvedTools {
        dir: final_dir,
        digest: format!("sha256:{hex_digest}"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialize_tools_dir_is_content_addressed_and_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let src_dir = tmp.path().join("src-tools");
        fs::create_dir_all(src_dir.join("bin")).unwrap();
        fs::create_dir_all(src_dir.join("lib")).unwrap();
        fs::write(src_dir.join("bin/nai-agent"), b"agent-v1").unwrap();
        fs::write(src_dir.join("lib/libnai-preload.dylib"), b"dylib-v1").unwrap();

        let source = ToolsSource {
            tools_dir: Some(src_dir.clone()),
            agent_bin: None,
        };
        let first = materialize_tools_dir(&data_dir, &source).unwrap().unwrap();
        assert!(first.dir.join("bin/nai-agent").is_file());
        assert!(first.dir.join("lib/libnai-preload.dylib").is_file());
        assert!(first.digest.starts_with("sha256:"));

        // Second call with identical contents returns exact same immutable dir & digest.
        let second = materialize_tools_dir(&data_dir, &source).unwrap().unwrap();
        assert_eq!(first, second);

        // Updating source produces a distinct immutable directory (never mutating first.dir!).
        fs::write(src_dir.join("bin/nai-agent"), b"agent-v2").unwrap();
        let third = materialize_tools_dir(&data_dir, &source).unwrap().unwrap();
        assert_ne!(first.digest, third.digest);
        assert_ne!(first.dir, third.dir);
        assert_eq!(
            fs::read(first.dir.join("bin/nai-agent")).unwrap(),
            b"agent-v1"
        );
        assert_eq!(
            fs::read(third.dir.join("bin/nai-agent")).unwrap(),
            b"agent-v2"
        );
    }
}
