//! Resumable blob downloads into the content-addressed store.
//!
//! Bytes are appended to `<hex>.partial` next to the final blob. A dropped connection is retried
//! with a `Range` request from the current offset, and when retries run out the partial file is
//! kept so that the next pull continues from it. The SHA-256 of the whole blob, including any
//! bytes left by an earlier process, is always verified before it is renamed into place.

use super::*;
use oci_client::{
    client::BlobResponse,
    errors::{DigestError, OciDistributionError as OciError},
};
use std::os::unix::fs::MetadataExt;
use tokio::io::AsyncSeekExt;

/// Consecutive attempts without meaningful progress before a download gives up.
const MAX_STALLED_RETRIES: u32 = 5;
/// New bytes an attempt must add for the stalled-retry counter to start over.
const MIN_PROGRESS_BYTES: u64 = 1024 * 1024;
/// First retry delay; doubles on every further stalled attempt.
const RETRY_BASE_DELAY: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 1000 });

enum FetchError {
    /// Worth another attempt from the current offset.
    Transient(anyhow::Error),
    Fatal(anyhow::Error),
}

impl From<std::io::Error> for FetchError {
    fn from(err: std::io::Error) -> Self {
        Self::Fatal(err.into())
    }
}

/// An in-progress blob held exclusively until commit or cancellation.
struct PartialBlob {
    path: PathBuf,
    file: tokio::fs::File,
    len: u64,
    /// Set when another download owns `<hex>.partial`; the file is then deleted on drop.
    private: Option<tempfile::TempPath>,
}

impl PartialBlob {
    /// Open `<hex>.partial` under an exclusive lock (held until the file is closed), or a private
    /// temporary file when another download of the same blob holds it.
    fn open(blobs_dir: &Path, hex_hash: &str) -> Result<Self> {
        let path = blobs_dir.join(format!("{hex_hash}.partial"));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        // The previous owner may have renamed the file to its final name between our open and
        // lock. Writing through that handle would corrupt a finished blob, so compare inodes.
        let owned = file.try_lock().is_ok() && {
            let held = file.metadata()?;
            std::fs::metadata(&path)
                .is_ok_and(|on_disk| on_disk.ino() == held.ino() && on_disk.dev() == held.dev())
        };
        let (path, file, private) = if owned {
            (path, file, None)
        } else {
            let (file, temp) = tempfile::Builder::new()
                .prefix(&format!("{hex_hash}.tmp."))
                .tempfile_in(blobs_dir)
                .with_context(|| format!("create temporary blob in {}", blobs_dir.display()))?
                .into_parts();
            (temp.to_path_buf(), file, Some(temp))
        };
        Ok(Self {
            path,
            file: tokio::fs::File::from_std(file),
            len: 0,
            private,
        })
    }

    async fn load_existing(&mut self, expected_size: u64) -> Result<()> {
        self.len = self.file.seek(std::io::SeekFrom::End(0)).await?;
        if self.len > expected_size {
            self.reset().await?;
        }
        Ok(())
    }

    async fn reset(&mut self) -> std::io::Result<()> {
        self.file.set_len(0).await?;
        self.file.rewind().await?;
        self.len = 0;
        Ok(())
    }

    async fn persist(mut self, store: &BlobStore, digest: String) -> Result<PathBuf> {
        self.file.flush().await?;
        let store = store.clone();
        // Keep the lock and any private TempPath alive until the blocking commit finishes,
        // even if the caller cancels the pull while the filesystem is syncing.
        tokio::task::spawn_blocking(move || {
            let partial = self;
            let (_, _, path) = store.ingest_file(&partial.path, Some(&digest))?;
            Ok(path)
        })
        .await?
    }

    async fn discard(&self) {
        if self.private.is_none() {
            let _ = tokio::fs::remove_file(&self.path).await;
        }
    }
}

pub(super) async fn is_cached(path: &Path, expected_size: u64) -> bool {
    tokio::fs::metadata(path)
        .await
        .is_ok_and(|m| m.is_file() && m.len() == expected_size)
}

impl OciClient {
    pub(super) async fn download_blob_to_store(
        &self,
        store: &BlobStore,
        digest: &str,
        expected_size: u64,
        label: &str,
        index: usize,
        progress: Option<&ProgressSink>,
    ) -> Result<PathBuf> {
        let emit = |phase, done| {
            emit_layer(
                progress,
                index,
                label,
                Some(digest),
                phase,
                done,
                expected_size,
            );
        };
        let log = |msg: String| {
            if progress.is_none() {
                eprintln!("[pull] {label}: {msg}");
            }
        };
        let mib = |bytes: u64| bytes as f64 / 1048576.0;
        let hex_hash = digest
            .strip_prefix("sha256:")
            .ok_or_else(|| anyhow!("unsupported digest algorithm (expected sha256): {digest}"))?;
        let final_path = store.blob_path(digest)?;
        let short_hash = &hex_hash[..12];
        let cached = || {
            emit(LayerPhase::Cached, expected_size);
            log(format!(
                "cached ({:.1} MiB, sha256:{short_hash})",
                mib(expected_size)
            ));
        };
        if is_cached(&final_path, expected_size).await {
            cached();
            return Ok(final_path);
        }

        tokio::fs::create_dir_all(store.root()).await?;
        let mut partial = PartialBlob::open(store.root(), hex_hash)?;
        // Another download may have finished this blob before we took the lock.
        if is_cached(&final_path, expected_size).await {
            partial.discard().await;
            cached();
            return Ok(final_path);
        }
        partial.load_existing(expected_size).await?;
        let mut resumed_from_disk = partial.len > 0;
        if resumed_from_disk {
            log(format!(
                "resuming at {:.1}/{:.1} MiB",
                mib(partial.len),
                mib(expected_size)
            ));
        }
        emit(LayerPhase::Downloading, partial.len);

        let t0 = Instant::now();
        let mut fetched: u64 = 0;
        let mut last_log = Instant::now();
        let mut last_emit = Instant::now();
        let mut on_chunk = |chunk_len: u64, done: u64| {
            fetched += chunk_len;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit(LayerPhase::Downloading, done);
                last_emit = Instant::now();
            }
            if last_log.elapsed() >= Duration::from_secs(3) {
                let elapsed = t0.elapsed().as_secs_f64().max(0.01);
                log(format!(
                    "{:.1}/{:.1} MiB ({:.1}%, {:.1} MiB/s)",
                    mib(done),
                    mib(expected_size),
                    100.0 * done as f64 / expected_size.max(1) as f64,
                    mib(fetched) / elapsed
                ));
                last_log = Instant::now();
            }
        };

        loop {
            let verified = self
                .fetch_remaining(&mut partial, digest, expected_size, &log, &mut on_chunk)
                .await?;
            if verified {
                break;
            }
            // oci-client verifies full streams at EOF. Only a file assembled from
            // ranges (or already complete on disk) needs a local verification pass.
            partial.file.flush().await?;
            let (actual, _) = sha256_file(&partial.path).await?;
            if actual == digest {
                break;
            }
            if !resumed_from_disk {
                partial.discard().await;
                bail!("digest mismatch for {label}: expected {digest}, got {actual}");
            }
            // The bytes left on disk may be bad (e.g. after a power loss): start over once.
            log("resumed data failed verification, downloading again".to_string());
            resumed_from_disk = false;
            partial.reset().await?;
        }

        let final_path = partial.persist(store, digest.to_owned()).await?;
        emit(LayerPhase::Done, expected_size);
        log(format!(
            "downloaded ({:.1} MiB in {:.1}s, sha256:{short_hash})",
            mib(fetched),
            t0.elapsed().as_secs_f64()
        ));
        Ok(final_path)
    }

    /// Returns true if oci-client verified a complete stream, false for assembled files.
    async fn fetch_remaining(
        &self,
        partial: &mut PartialBlob,
        digest: &str,
        expected_size: u64,
        log: &(dyn Fn(String) + Sync),
        on_chunk: &mut (dyn FnMut(u64, u64) + Send),
    ) -> Result<bool> {
        let mut stalled = 0;
        // Compared against the furthest offset ever reached, so a registry that keeps restarting
        // the blob from zero cannot reset the retry budget forever.
        let mut high_water = partial.len;
        while partial.len < expected_size {
            let err = match self
                .fetch_once(partial, digest, expected_size, on_chunk)
                .await
            {
                Ok(true) => return Ok(true),
                Ok(false) => continue,
                Err(FetchError::Fatal(err)) => return Err(err),
                Err(FetchError::Transient(err)) => err,
            };
            if partial.len.saturating_sub(high_water) >= MIN_PROGRESS_BYTES {
                high_water = partial.len;
                stalled = 0;
            }
            if stalled == MAX_STALLED_RETRIES {
                let _ = partial.file.flush().await;
                return Err(err.context(format!(
                    "download of {digest} interrupted at {}/{expected_size} bytes",
                    partial.len
                )));
            }
            let delay = RETRY_BASE_DELAY * 2u32.pow(stalled);
            stalled += 1;
            log(format!(
                "retry {stalled}/{MAX_STALLED_RETRIES} in {:.0}s at offset {}: {err:#}",
                delay.as_secs_f64(),
                partial.len
            ));
            tokio::time::sleep(delay).await;
        }
        Ok(false)
    }

    /// Issue one GET from the current offset and append the response body.
    async fn fetch_once(
        &self,
        partial: &mut PartialBlob,
        digest: &str,
        expected_size: u64,
        on_chunk: &mut (dyn FnMut(u64, u64) + Send),
    ) -> Result<bool, FetchError> {
        let offset = partial.len;
        let response = if offset == 0 {
            self.inner
                .pull_blob_stream(&self.image, digest)
                .await
                .map(BlobResponse::Full)
        } else {
            self.inner
                .pull_blob_stream_partial(&self.image, digest, offset, Some(expected_size - offset))
                .await
        };
        let (mut stream, full) = match response {
            Ok(BlobResponse::Full(stream)) => {
                if offset > 0 {
                    partial.reset().await?;
                }
                (stream, true)
            }
            Ok(BlobResponse::Partial(stream)) => {
                if stream.total_size.is_some_and(|size| size != expected_size) {
                    partial.reset().await?;
                    return Err(FetchError::Transient(OciError::InvalidContentRange.into()));
                }
                (stream, false)
            }
            Err(err) => {
                match &err {
                    OciError::ServerError { code: 416, .. }
                    | OciError::RegistryError { code: 416, .. }
                    | OciError::InvalidContentRange => partial.reset().await?,
                    OciError::ServerError {
                        code: 408 | 429 | 500..=599,
                        ..
                    }
                    | OciError::RegistryError {
                        code: 408 | 429 | 500..=599,
                        ..
                    }
                    | OciError::RequestError(_)
                    | OciError::TransportError(_) => {}
                    _ => return Err(FetchError::Fatal(err.into())),
                }
                return Err(FetchError::Transient(err.into()));
            }
        };
        let remaining = expected_size - partial.len;
        let length = stream.content_length.unwrap_or(remaining);
        if length > remaining {
            partial.discard().await;
            return Err(FetchError::Fatal(anyhow!(
                "GET blob {digest}: size mismatch, expected at most {remaining} bytes"
            )));
        }
        let end = if full {
            expected_size
        } else {
            partial.len + length
        };
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(err)
                    if err.get_ref().is_some_and(|e| e.is::<DigestError>())
                        && partial.len == expected_size =>
                {
                    partial.discard().await;
                    return Err(FetchError::Fatal(anyhow!(
                        "digest mismatch for {digest}: {err}"
                    )));
                }
                Err(err) => return Err(FetchError::Transient(err.into())),
            };
            if chunk.len() as u64 > end - partial.len {
                partial.discard().await;
                return Err(FetchError::Fatal(anyhow!(
                    "GET blob {digest}: size mismatch, response exceeds offset {end}"
                )));
            }
            partial.file.write_all(&chunk).await?;
            partial.len += chunk.len() as u64;
            on_chunk(chunk.len() as u64, partial.len);
        }
        if partial.len < end || length == 0 {
            return Err(FetchError::Transient(anyhow!(
                "GET blob {digest}: connection closed at {}/{expected_size} bytes",
                partial.len
            )));
        }
        Ok(full)
    }
}

#[cfg(test)]
mod tests;
