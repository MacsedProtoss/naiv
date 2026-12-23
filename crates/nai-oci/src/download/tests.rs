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
    let image = ImageRef::parse_with_config(
        &format!("oci+http://127.0.0.1:{port}/org/app:v1"),
        &NaiRegistryConfig::default(),
    )
    .unwrap();
    Registry {
        client: OciClient::new(image, None, "pull").unwrap(),
        offsets,
    }
}

impl Registry {
    async fn pull(&self, dir: &Path, digest: &str, size: usize) -> Result<PathBuf> {
        self.client
            .fork()
            .download_blob_to_store(dir, digest, size as u64, "layer", 0, None)
            .await
    }

    fn offsets(&self) -> Vec<Option<usize>> {
        self.offsets.lock().unwrap().clone()
    }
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
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(blob.clone(), vec![Reply::Serve(4_000)]).await;
    let path = reg.pull(dir.path(), &digest, blob.len()).await.unwrap();
    assert_eq!(std::fs::read(path).unwrap(), blob);
    assert_eq!(reg.offsets(), [None, Some(4_000), Some(8_000)]);
    assert_eq!(file_names(dir.path()), [&digest["sha256:".len()..]]);
}

#[tokio::test]
async fn failed_pull_keeps_bytes_for_the_next_one() {
    let (blob, digest) = sample_blob(10_000);
    let dir = tempfile::tempdir().unwrap();
    let down = Reply::Status("503 Service Unavailable");
    let reg = registry(blob.clone(), vec![Reply::Serve(6_000), down]).await;
    let err = reg.pull(dir.path(), &digest, blob.len()).await.unwrap_err();
    assert!(format!("{err:#}").contains("6000/10000"), "{err:#}");
    assert_eq!(reg.offsets().len(), 1 + MAX_STALLED_RETRIES as usize);
    let kept = std::fs::read(partial_path(dir.path(), &digest)).unwrap();
    assert_eq!(kept, blob[..6_000]);

    let reg = registry(blob.clone(), vec![Reply::Serve(usize::MAX)]).await;
    let path = reg.pull(dir.path(), &digest, blob.len()).await.unwrap();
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
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(partial_path(dir.path(), &digest), &blob[..3_000]).unwrap();
        let reg = registry(blob.clone(), vec![reply, Reply::Serve(usize::MAX)]).await;
        let path = reg.pull(dir.path(), &digest, blob.len()).await.unwrap();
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
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(partial_path(dir.path(), &digest), vec![0xff; len]).unwrap();
        let reg = registry(blob.clone(), vec![Reply::Serve(usize::MAX)]).await;
        let path = reg.pull(dir.path(), &digest, blob.len()).await.unwrap();
        assert_eq!(std::fs::read(path).unwrap(), blob);
        assert_eq!(reg.offsets(), offsets);
    }
}

#[tokio::test]
async fn permanent_failures_are_not_retried() {
    let (blob, digest) = sample_blob(10_000);
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(blob.clone(), vec![Reply::Status("404 Not Found")]).await;
    let err = reg.pull(dir.path(), &digest, blob.len()).await.unwrap_err();
    assert!(err.to_string().contains("404"), "{err:#}");
    assert_eq!(reg.offsets().len(), 1);

    let (_, other) = sample_blob(9_999);
    let reg = registry(blob.clone(), vec![Reply::Serve(usize::MAX)]).await;
    let err = reg.pull(dir.path(), &other, blob.len()).await.unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "{err:#}");
    assert_eq!(reg.offsets().len(), 1);
    assert!(!partial_path(dir.path(), &other).exists());
}

#[tokio::test]
async fn concurrent_pulls_of_one_blob_do_not_share_a_file() {
    let (blob, digest) = sample_blob(3_000_000);
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(blob.clone(), vec![Reply::Serve(1_700_000)]).await;
    let pulls = (0..4).map(|_| reg.pull(dir.path(), &digest, blob.len()));
    for res in futures_util::future::join_all(pulls).await {
        assert_eq!(std::fs::read(res.unwrap()).unwrap(), blob);
    }
    assert_eq!(file_names(dir.path()), [&digest["sha256:".len()..]]);
}

#[tokio::test]
async fn locked_partial_falls_back_to_a_private_file() {
    let dir = tempfile::tempdir().unwrap();
    let owner = PartialBlob::open(dir.path(), "abc").unwrap();
    assert!(owner.private.is_none());
    let other = PartialBlob::open(dir.path(), "abc").unwrap();
    assert!(other.private.is_some());
    assert_ne!(owner.path, other.path);
    drop(other);
    assert_eq!(file_names(dir.path()), ["abc.partial"]);
}
