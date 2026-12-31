use super::*;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

/// How the mock registry answers one blob GET.
#[derive(Clone, Copy)]
enum Reply {
    /// Honour `Range`, then drop the connection after at most this many body bytes.
    Serve(usize),
    /// Always send the whole blob with `200 OK`.
    IgnoreRange,
    /// A 206 with a caller-supplied Content-Range and otherwise correct bytes.
    RangeHeader(&'static str, usize),
    /// End the first HTTP chunk exactly at the expected blob size.
    ExtraChunk,
    Status(&'static str),
}

struct Registry {
    client: OciClient,
    /// `Range` start of every blob request, in order.
    offsets: Arc<Mutex<Vec<Option<usize>>>>,
}

/// Serve `blob`, answering request `n` with `replies[n]` (the last reply repeats).
async fn registry(blob: Vec<u8>, replies: Vec<Reply>) -> Registry {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let offsets = Arc::new(Mutex::new(Vec::new()));
    let seen = offsets.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && sock.read_exact(&mut byte).await.is_ok() {
                req.push(byte[0]);
            }
            let req = String::from_utf8_lossy(&req).to_lowercase();
            let range = req
                .split_once("range: bytes=")
                .and_then(|(_, r)| r.split_once('-'))
                .map(|(start, _)| start.parse::<usize>().unwrap());
            let n = {
                let mut seen = seen.lock().unwrap();
                seen.push(range);
                seen.len() - 1
            };
            let total = blob.len();
            let (head, body) = match replies[n.min(replies.len() - 1)] {
                Reply::Status(status) => (
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0"),
                    &blob[..0],
                ),
                Reply::IgnoreRange => (
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {total}"),
                    &blob[..],
                ),
                Reply::RangeHeader(header, end) => {
                    let start = range.unwrap_or(0);
                    (
                        format!("HTTP/1.1 206 Partial Content\r\nContent-Range: {header}\r\nContent-Length: {}", end - start),
                        &blob[start..end],
                    )
                }
                Reply::ExtraChunk => {
                    let head = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{total:x}\r\n");
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&blob).await;
                    let _ = sock.write_all(b"\r\n1\r\nx\r\n0\r\n\r\n").await;
                    continue;
                }
                Reply::Serve(limit) => {
                    let start = range.unwrap_or(0);
                    let status = match range {
                        Some(_) => format!(
                            "206 Partial Content\r\nContent-Range: bytes {start}-{}/{total}",
                            total - 1
                        ),
                        None => "200 OK".to_string(),
                    };
                    (
                        format!("HTTP/1.1 {status}\r\nContent-Length: {}", total - start),
                        &blob[start..total.min(start.saturating_add(limit))],
                    )
                }
            };
            let _ = sock
                .write_all(format!("{head}\r\nConnection: close\r\n\r\n").as_bytes())
                .await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
        }
    });
    let cfg = NaiRegistryConfig::default();
    let image =
        ImageRef::parse_with_config(&format!("oci+http://127.0.0.1:{port}/org/app:v1"), &cfg)
            .unwrap();
    Registry {
        client: OciClient::new(&image, None, &cfg).await.unwrap(),
        offsets,
    }
}

impl Registry {
    async fn pull(&self, store: &BlobStore, digest: &str, size: usize) -> Result<PathBuf> {
        self.client
            .download_blob_to_store(store, digest, size as u64, "layer", 0, None)
            .await
    }

    fn offsets(&self) -> Vec<Option<usize>> {
        self.offsets.lock().unwrap().clone()
    }
}

fn test_store() -> (tempfile::TempDir, BlobStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path());
    std::fs::create_dir_all(store.root()).unwrap();
    (dir, store)
}

fn sample_blob(len: usize) -> (Vec<u8>, String) {
    let blob: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
    let digest = sha256_bytes(&blob);
    (blob, digest)
}

fn partial_path(dir: &Path, digest: &str) -> PathBuf {
    dir.join(format!("{}.partial", &digest["sha256:".len()..]))
}

fn file_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[tokio::test]
async fn dropped_connection_resumes_from_current_offset() {
    let (blob, digest) = sample_blob(10_000);
    let (_dir, store) = test_store();
    let reg = registry(blob.clone(), vec![Reply::Serve(4_000)]).await;
    let path = reg.pull(&store, &digest, blob.len()).await.unwrap();
    assert_eq!(std::fs::read(path).unwrap(), blob);
    assert_eq!(reg.offsets(), [None, Some(4_000), Some(8_000)]);
    assert_eq!(file_names(store.root()), [&digest["sha256:".len()..]]);
}

#[tokio::test]
async fn failed_pull_keeps_bytes_for_the_next_one() {
    let (blob, digest) = sample_blob(10_000);
    let (_dir, store) = test_store();
    let down = Reply::Status("503 Service Unavailable");
    let reg = registry(blob.clone(), vec![Reply::Serve(6_000), down]).await;
    let err = reg.pull(&store, &digest, blob.len()).await.unwrap_err();
    assert!(format!("{err:#}").contains("6000/10000"), "{err:#}");
    assert_eq!(reg.offsets().len(), 1 + MAX_STALLED_RETRIES as usize);
    let kept = std::fs::read(partial_path(store.root(), &digest)).unwrap();
    assert_eq!(kept, blob[..6_000]);

    let reg = registry(blob.clone(), vec![Reply::Serve(usize::MAX)]).await;
    let path = reg.pull(&store, &digest, blob.len()).await.unwrap();
    assert_eq!(std::fs::read(path).unwrap(), blob);
    assert_eq!(reg.offsets(), [Some(6_000)]);
}

#[tokio::test]
async fn registry_without_usable_ranges_restarts_the_blob() {
    let (blob, digest) = sample_blob(10_000);
    for reply in [
        Reply::IgnoreRange,
        Reply::Status("416 Range Not Satisfiable"),
    ] {
        let (_dir, store) = test_store();
        std::fs::write(partial_path(store.root(), &digest), &blob[..3_000]).unwrap();
        let reg = registry(blob.clone(), vec![reply, Reply::Serve(usize::MAX)]).await;
        let path = reg.pull(&store, &digest, blob.len()).await.unwrap();
        assert_eq!(std::fs::read(path).unwrap(), blob);
    }
}

#[tokio::test]
async fn corrupt_partial_is_downloaded_again() {
    let (blob, digest) = sample_blob(10_000);
    // Wrong bytes, a complete-length file with wrong bytes, and one longer than the blob.
    for (len, offsets) in [
        (3_000, vec![Some(3_000), None]),
        (10_000, vec![None]),
        (12_000, vec![None]),
    ] {
        let (_dir, store) = test_store();
        std::fs::write(partial_path(store.root(), &digest), vec![0xff; len]).unwrap();
        let reg = registry(blob.clone(), vec![Reply::Serve(usize::MAX)]).await;
        let path = reg.pull(&store, &digest, blob.len()).await.unwrap();
        assert_eq!(std::fs::read(path).unwrap(), blob);
        assert_eq!(reg.offsets(), offsets);
    }
}

#[tokio::test]
async fn permanent_failures_are_not_retried() {
    let (blob, digest) = sample_blob(10_000);
    let (_dir, store) = test_store();
    let reg = registry(blob.clone(), vec![Reply::Status("404 Not Found")]).await;
    let err = reg.pull(&store, &digest, blob.len()).await.unwrap_err();
    assert!(err.to_string().contains("404"), "{err:#}");
    assert_eq!(reg.offsets().len(), 1);

    let (_, other) = sample_blob(9_999);
    let reg = registry(blob.clone(), vec![Reply::Serve(usize::MAX)]).await;
    let err = reg.pull(&store, &other, blob.len()).await.unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "{err:#}");
    assert_eq!(reg.offsets().len(), 1);
    assert!(!partial_path(store.root(), &other).exists());
}

#[tokio::test]
async fn concurrent_pulls_of_one_blob_do_not_share_a_file() {
    let (blob, digest) = sample_blob(3_000_000);
    let (_dir, store) = test_store();
    let reg = registry(blob.clone(), vec![Reply::Serve(1_700_000)]).await;
    let pulls = (0..4).map(|_| reg.pull(&store, &digest, blob.len()));
    for res in futures_util::future::join_all(pulls).await {
        assert_eq!(std::fs::read(res.unwrap()).unwrap(), blob);
    }
    assert_eq!(file_names(store.root()), [&digest["sha256:".len()..]]);
}

#[tokio::test]
async fn locked_partial_falls_back_to_a_private_file() {
    let (_dir, store) = test_store();
    let owner = PartialBlob::open(store.root(), "abc").unwrap();
    assert!(owner.private.is_none());
    let other = PartialBlob::open(store.root(), "abc").unwrap();
    assert!(other.private.is_some());
    assert_ne!(owner.path, other.path);
    drop(other);
    assert_eq!(file_names(store.root()), ["abc.partial"]);
}

#[tokio::test]
async fn oversized_response_never_publishes_a_blob() {
    let (blob, digest) = sample_blob(256);
    for (reply, size) in [(Reply::IgnoreRange, 128), (Reply::ExtraChunk, 256)] {
        let (_dir, store) = test_store();
        let reg = registry(blob.clone(), vec![reply]).await;
        let err = reg.pull(&store, &digest, size).await.unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err:#}");
        assert_eq!(reg.offsets(), [None]);
        assert!(file_names(store.root()).is_empty());
    }
}

#[tokio::test]
async fn capped_ranges_continue_from_the_returned_end() {
    let (blob, digest) = sample_blob(256);
    let (_dir, store) = test_store();
    std::fs::write(partial_path(store.root(), &digest), &blob[..128]).unwrap();
    let reg = registry(
        blob.clone(),
        vec![
            Reply::RangeHeader("bytes 128-191/256", 192),
            Reply::Serve(usize::MAX),
        ],
    )
    .await;
    let path = reg.pull(&store, &digest, blob.len()).await.unwrap();
    assert_eq!(reg.offsets(), [Some(128), Some(192)]);
    assert_eq!(std::fs::read(path).unwrap(), blob);
}

#[tokio::test]
async fn invalid_content_range_restarts_without_appending() {
    let (blob, digest) = sample_blob(256);
    for header in [
        "bytes 1-255/256",
        "bytes 128-255/257",
        "bytes 128-256/256",
        "bytes 128-191/256", // Content-Length still describes 128 bytes
        "bytes 128-garbage",
    ] {
        let (_dir, store) = test_store();
        std::fs::write(partial_path(store.root(), &digest), &blob[..128]).unwrap();
        let reg = registry(
            blob.clone(),
            vec![Reply::RangeHeader(header, blob.len()), Reply::IgnoreRange],
        )
        .await;
        let path = reg.pull(&store, &digest, blob.len()).await.unwrap();
        assert_eq!(reg.offsets(), [Some(128), None], "{header}");
        assert_eq!(std::fs::read(path).unwrap(), blob);
    }
}

#[tokio::test]
async fn complete_partial_repairs_truncated_cache_without_a_request() {
    let (blob, digest) = sample_blob(256);
    let (_dir, store) = test_store();
    let path = store.blob_path(&digest).unwrap();
    std::fs::write(&path, &blob[..128]).unwrap();
    std::fs::write(partial_path(store.root(), &digest), &blob).unwrap();
    let reg = registry(blob.clone(), vec![Reply::Status("404 Not Found")]).await;
    let stored = reg.pull(&store, &digest, blob.len()).await.unwrap();
    assert_eq!(stored, path);
    assert_eq!(std::fs::read(&path).unwrap(), blob);
    assert!(path.metadata().unwrap().permissions().readonly());
    assert!(reg.offsets().is_empty());
    assert_eq!(file_names(store.root()).len(), 1);
}

#[tokio::test]
async fn invalid_digest_is_rejected_before_opening_a_partial() {
    let (_dir, store) = test_store();
    let reg = registry(vec![], vec![Reply::Status("404 Not Found")]).await;
    for digest in [
        "sha256:bad",
        "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "sha256:01234567890é",
    ] {
        assert!(reg.pull(&store, digest, 1).await.is_err());
    }
    assert!(reg.offsets().is_empty());
    assert!(file_names(store.root()).is_empty());
}
