//! Resumable blob downloads into the content-addressed store.
//!
//! Bytes are appended to `<hex>.partial` next to the final blob. A dropped connection is retried
//! with a `Range` request from the current offset, and when retries run out the partial file is
//! kept so that the next pull continues from it. The SHA-256 of the whole blob, including any
//! bytes left by an earlier process, is always verified before it is renamed into place.

use super::*;
use reqwest::header::RANGE;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

impl FetchError {
    /// Transport failures surface as `reqwest::Error`; anything else (for example a rejected
    /// token exchange) will not get better by retrying.
    fn from_request(err: anyhow::Error) -> Self {
        if err.chain().any(|c| c.is::<reqwest::Error>()) {
            Self::Transient(err)
        } else {
            Self::Fatal(err)
        }
    }
}

impl From<std::io::Error> for FetchError {
    fn from(err: std::io::Error) -> Self {
        Self::Fatal(err.into())
    }
}

/// An in-progress blob file plus the digest state of the bytes it already holds.
struct PartialBlob {
    path: PathBuf,
    file: tokio::fs::File,
    hasher: Sha256,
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
                .permissions(std::fs::Permissions::from_mode(0o644))
                .tempfile_in(blobs_dir)
                .with_context(|| format!("create temporary blob in {}", blobs_dir.display()))?
                .into_parts();
            (temp.to_path_buf(), file, Some(temp))
        };
        Ok(Self {
            path,
            file: tokio::fs::File::from_std(file),
            hasher: Sha256::new(),
            len: 0,
            private,
        })
    }

    /// Hash the bytes left by an earlier download, leaving the cursor at the end of the file.
    async fn load_existing(&mut self, expected_size: u64) -> Result<()> {
        if self.file.metadata().await?.len() > expected_size {
            return Ok(self.reset().await?);
        }
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = self.file.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            self.hasher.update(&buf[..n]);
            self.len += n as u64;
        }
    }

    async fn append(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        self.file.write_all(chunk).await?;
        self.hasher.update(chunk);
        self.len += chunk.len() as u64;
        Ok(())
    }

    async fn reset(&mut self) -> std::io::Result<()> {
        self.file.set_len(0).await?;
        self.file.rewind().await?;
        self.hasher = Sha256::new();
        self.len = 0;
        Ok(())
    }

    async fn persist(mut self, final_path: &Path) -> Result<()> {
        self.file.flush().await?;
        match self.private.take() {
            Some(temp) => temp.persist(final_path)?,
            None => tokio::fs::rename(&self.path, final_path).await?,
        }
        Ok(())
    }

    async fn discard(self) {
        let _ = tokio::fs::remove_file(&self.path).await;
    }
}

fn content_range_start(resp: &reqwest::Response) -> Option<u64> {
    let value = resp.headers().get(CONTENT_RANGE)?.to_str().ok()?;
    let (start, _) = value.strip_prefix("bytes ")?.split_once('-')?;
    start.trim().parse().ok()
}

async fn is_cached(path: &Path, expected_size: u64) -> bool {
    tokio::fs::metadata(path)
        .await
        .is_ok_and(|m| m.is_file() && m.len() == expected_size)
}

impl OciClient {
    pub(super) async fn download_blob_to_store(
        &mut self,
        blobs_dir: &Path,
        digest: &str,
        expected_size: u64,
        label: &str,
        index: usize,
        progress: Option<&ProgressSink>,
    ) -> Result<PathBuf> {
        let emit = |phase: LayerPhase, done: u64| {
            if let Some(sink) = progress {
                sink(LayerProgress {
                    index,
                    label: label.to_string(),
                    digest: Some(digest.to_string()),
                    phase,
                    bytes_done: done,
                    bytes_total: expected_size,
                });
            }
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
        let short_hash = &hex_hash[..hex_hash.len().min(12)];
        tokio::fs::create_dir_all(blobs_dir).await?;
        let final_path = blobs_dir.join(hex_hash);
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

        let mut partial = PartialBlob::open(blobs_dir, hex_hash)?;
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
            self.fetch_remaining(&mut partial, digest, expected_size, &log, &mut on_chunk)
                .await?;
            let actual = format!("sha256:{}", hex::encode(partial.hasher.clone().finalize()));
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

        partial.persist(&final_path).await?;
        emit(LayerPhase::Done, expected_size);
        log(format!(
            "downloaded ({:.1} MiB in {:.1}s, sha256:{short_hash})",
            mib(fetched),
            t0.elapsed().as_secs_f64()
        ));
        Ok(final_path)
    }

    /// Fetch until `partial` holds `expected_size` bytes, retrying transient failures.
    async fn fetch_remaining(
        &mut self,
        partial: &mut PartialBlob,
        digest: &str,
        expected_size: u64,
        log: &(dyn Fn(String) + Sync),
        on_chunk: &mut (dyn FnMut(u64, u64) + Send),
    ) -> Result<()> {
        let mut stalled = 0;
        // Compared against the furthest offset ever reached, so a registry that keeps restarting
        // the blob from zero cannot reset the retry budget forever.
        let mut high_water = partial.len;
        while partial.len < expected_size {
            let err = match self
                .fetch_once(partial, digest, expected_size, on_chunk)
                .await
            {
                Ok(()) => return Ok(()),
                Err(FetchError::Fatal(err)) => return Err(err),
                Err(FetchError::Transient(err)) => err,
            };
            if partial.len >= high_water + MIN_PROGRESS_BYTES {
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
        Ok(())
    }

    /// Issue one GET from the current offset and append the response body.
    async fn fetch_once(
        &mut self,
        partial: &mut PartialBlob,
        digest: &str,
        expected_size: u64,
        on_chunk: &mut (dyn FnMut(u64, u64) + Send),
    ) -> Result<(), FetchError> {
        let path = format!("/v2/{}/blobs/{}", self.image.repo, digest);
        let mut hdrs = HeaderMap::new();
        if partial.len > 0 {
            let range = HeaderValue::from_str(&format!("bytes={}-", partial.len))
                .expect("range header is ASCII");
            hdrs.insert(RANGE, range);
        }
        let resp = self
            .send_bytes(Method::GET, &path, hdrs, None)
            .await
            .map_err(FetchError::from_request)?;
        let status = resp.status();
        match status {
            StatusCode::PARTIAL_CONTENT if content_range_start(&resp) == Some(partial.len) => {}
            // The registry ignored the range and is sending the whole blob.
            StatusCode::OK => partial.reset().await?,
            StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE => {
                let offset = partial.len;
                partial.reset().await?;
                return Err(FetchError::Transient(anyhow!(
                    "GET blob {digest}: registry could not resume at offset {offset} ({status})"
                )));
            }
            _ => {
                let body = resp.text().await.unwrap_or_default();
                let err = anyhow!("GET blob {digest} failed ({status}): {body}");
                let transient = status.is_server_error()
                    || matches!(
                        status,
                        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                    );
                return Err(if transient {
                    FetchError::Transient(err)
                } else {
                    FetchError::Fatal(err)
                });
            }
        }

        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk
                .context("read OCI blob stream")
                .map_err(FetchError::Transient)?;
            partial.append(&chunk).await?;
            on_chunk(chunk.len() as u64, partial.len);
            // Oversized bodies are rejected by the digest check.
            if partial.len >= expected_size {
                return Ok(());
            }
        }
        if partial.len < expected_size {
            return Err(FetchError::Transient(anyhow!(
                "GET blob {digest}: connection closed at {}/{expected_size} bytes",
                partial.len
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
