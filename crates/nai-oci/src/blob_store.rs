//! On-disk storage for immutable blobs shared by image pulls and builds.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Content-addressed read-only blob store rooted at `<data_dir>/blobs/sha256/<hex>`.
#[derive(Clone, Debug)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("blobs").join("sha256"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the on-disk path for a digest `"sha256:<hex>"` or raw 64-char hex string.
    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid sha256 digest '{digest}'");
        }
        Ok(self.root.join(hex.to_ascii_lowercase()))
    }

    pub fn exists(&self, digest: &str) -> bool {
        self.blob_path(digest).map(|p| p.is_file()).unwrap_or(false)
    }

    /// Atomically move (or copy+remove across devices) `src_path` into `<blobs>/sha256/<hex>`.
    /// Returns `(canonical_digest, size_bytes, final_path)`.
    pub fn ingest_file(
        &self,
        src_path: &Path,
        known_digest: Option<&str>,
    ) -> Result<(String, u64, PathBuf)> {
        std::fs::create_dir_all(&self.root)?;
        let (digest, size_bytes) = match known_digest {
            Some(d) => {
                let sz = std::fs::metadata(src_path)
                    .with_context(|| format!("stat '{}'", src_path.display()))?
                    .len();
                (normalize_digest(d)?, sz)
            }
            None => sha256_file(src_path)?,
        };
        let dst = self.blob_path(&digest)?;
        // A truncated entry must not win deduplication over a verified replacement.
        if dst
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() == size_bytes)
        {
            if src_path != dst {
                let _ = std::fs::remove_file(src_path);
            }
            return Ok((digest, size_bytes, dst));
        }

        // Write into a unique staging temp file in the same directory so final rename is atomic.
        let tmp = self
            .root
            .join(format!(".ingest-{}.tmp", uuid::Uuid::new_v4()));
        match std::fs::rename(src_path, &tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                std::fs::copy(src_path, &tmp).with_context(|| {
                    format!("copy blob '{}' -> '{}'", src_path.display(), tmp.display())
                })?;
                let _ = std::fs::remove_file(src_path);
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("stage blob '{}' -> '{}'", src_path.display(), tmp.display())
                });
            }
        }
        // Make blob read-only (0444) to enforce immutability across concurrent builds & VMs.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        if let Ok(f) = File::open(&tmp) {
            let _ = f.sync_all();
        }
        // Atomic rename: on POSIX, if another writer raced to create the exact same content,
        // rename atomically replaces with identical bytes.
        std::fs::rename(&tmp, &dst)
            .with_context(|| format!("commit blob '{}' -> '{}'", tmp.display(), dst.display()))?;
        sync_dir_best_effort(&self.root);
        Ok((digest, size_bytes, dst))
    }

    /// Store raw bytes into the content-addressed blob store.
    pub fn ingest_bytes(&self, data: &[u8]) -> Result<(String, u64, PathBuf)> {
        std::fs::create_dir_all(&self.root)?;
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(data)));
        let dst = self.blob_path(&digest)?;
        if dst.is_file() {
            return Ok((digest, data.len() as u64, dst));
        }
        let tmp = self
            .root
            .join(format!(".ingest-{}.tmp", uuid::Uuid::new_v4()));
        {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        std::fs::rename(&tmp, &dst)?;
        sync_dir_best_effort(&self.root);
        Ok((digest, data.len() as u64, dst))
    }

    /// Copy (or APFS clonefile) an existing file into `<blobs>/sha256/<hex>` **without** deleting
    /// `src_path` (e.g., inheriting a base image's `aux.img` into the content-addressed store).
    /// Skips re-hashing and copying completely when `known_digest` is already stored.
    pub fn ingest_copy_or_existing(
        &self,
        src_path: &Path,
        known_digest: Option<&str>,
    ) -> Result<(String, u64, PathBuf)> {
        std::fs::create_dir_all(&self.root)?;
        if let Some(d) = known_digest {
            let norm = normalize_digest(d)?;
            let dst = self.blob_path(&norm)?;
            if dst.is_file() {
                let sz = std::fs::metadata(&dst)?.len();
                return Ok((norm, sz, dst));
            }
        }
        let (digest, size_bytes) = match known_digest {
            Some(d) => {
                let sz = std::fs::metadata(src_path)
                    .with_context(|| format!("stat '{}'", src_path.display()))?
                    .len();
                (normalize_digest(d)?, sz)
            }
            None => sha256_file(src_path)?,
        };
        let dst = self.blob_path(&digest)?;
        if dst.is_file() {
            let existing_sz = std::fs::metadata(&dst)
                .map(|m| m.len())
                .unwrap_or(size_bytes);
            return Ok((digest, existing_sz, dst));
        }
        let tmp = self
            .root
            .join(format!(".ingest-{}.tmp", uuid::Uuid::new_v4()));
        #[cfg(target_os = "macos")]
        let copied = nai_storage::apfs_clonefile(src_path, &tmp);
        #[cfg(not(target_os = "macos"))]
        let copied = std::fs::copy(src_path, &tmp);
        copied.with_context(|| {
            format!(
                "clone/copy blob '{}' -> '{}'",
                src_path.display(),
                tmp.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        if let Ok(f) = File::open(&tmp) {
            let _ = f.sync_all();
        }
        std::fs::rename(&tmp, &dst)
            .with_context(|| format!("commit blob '{}' -> '{}'", tmp.display(), dst.display()))?;
        sync_dir_best_effort(&self.root);
        Ok((digest, size_bytes, dst))
    }
}

pub fn normalize_digest(raw: &str) -> Result<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest '{raw}'");
    }
    Ok(format!("sha256:{}", hex.to_ascii_lowercase()))
}

pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f =
        File::open(path).with_context(|| format!("open '{}' for sha256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 512 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), total))
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}
