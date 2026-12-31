//! Standard PAX/USTAR `tar` stream helpers with OCI Image Spec v1.1 `.wh.` whiteout support.
//!
//! Conventions:
//! - `.wh.<name>` (regular 0-byte entry in `<dir>`) deletes `<dest>/<dir>/<name>` (file, symlink,
//!   or empty directory).
//! - Standard `Directory`, `Regular`, `Symlink` entries stream directly into APFS/ext4 without
//!   creating intermediate `/tmp` files.

use crate::ops::{join_disk_path, validate_entry_name};
use anyhow::{bail, Context, Result};
use std::path::Path;

pub enum TarPathAction {
    /// Normal target path on disk (already normalized & joined under `dest_prefix`).
    Normal(String),
    /// OCI `.wh.<name>` deletion of the resolved disk path.
    Whiteout(String),
    /// Ignored root `.` or unsupported metadata entry (e.g. `.wh..wh..opq`).
    Skip,
}

/// Safely sanitize a `tar::Entry` path (blocking `..`, NUL, absolute escapes) and decode OCI
/// `.wh.<name>` whiteout entries under `dest_prefix`.
pub fn classify_tar_entry_path(raw_path: &Path, dest_prefix: &str) -> Result<TarPathAction> {
    let raw_str = raw_path
        .to_str()
        .with_context(|| format!("non-UTF-8 path in tar stream: {}", raw_path.display()))?;
    let trimmed = raw_str.trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(TarPathAction::Skip);
    }

    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            bail!("unsafe path component in tar stream: '{raw_str}'");
        }
        validate_entry_name(seg)?;
        segs.push(seg);
    }
    if segs.is_empty() {
        return Ok(TarPathAction::Skip);
    }

    let last = *segs.last().unwrap();
    if last == ".wh..wh..opq" {
        return Ok(TarPathAction::Skip);
    }
    if let Some(target_name) = last.strip_prefix(".wh.") {
        validate_entry_name(target_name)?;
        segs.pop();
        segs.push(target_name);
        let rel = segs.join("/");
        return Ok(TarPathAction::Whiteout(join_disk_path(dest_prefix, &rel)));
    }

    let rel = segs.join("/");
    Ok(TarPathAction::Normal(join_disk_path(dest_prefix, &rel)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_regular_and_oci_whiteout_paths() {
        assert!(matches!(
            classify_tar_entry_path(Path::new("./a/b.txt"), "/").unwrap(),
            TarPathAction::Normal(p) if p == "/a/b.txt"
        ));
        assert!(matches!(
            classify_tar_entry_path(Path::new("dir/.wh.old.txt"), "/repo").unwrap(),
            TarPathAction::Whiteout(p) if p == "/repo/dir/old.txt"
        ));
        assert!(classify_tar_entry_path(Path::new("../escape"), "/").is_err());
    }
}
