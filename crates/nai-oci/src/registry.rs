//! Bind one resolved NAI image to an OCI client. All concurrent layers share its
//! connection pool, credentials and token cache.
use super::*;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    errors::OciDistributionError as OciError,
    secrets::RegistryAuth as Credentials,
    transport::{self, Body, EffectiveUrl, NoRedirect},
    Client as RegistryClient, Reference,
};
use tokio_util::io::ReaderStream;

impl ImageRef {
    fn oci_reference(&self) -> Reference {
        let new = if self.reference.starts_with("sha256:") {
            Reference::with_digest
        } else {
            Reference::with_tag
        };
        new(self.host.clone(), self.repo.clone(), self.reference.clone())
    }
}

pub(super) struct OciClient {
    pub(super) inner: RegistryClient,
    pub(super) image: Reference,
    auth: Credentials,
}

impl OciClient {
    pub(super) async fn new(img: &ImageRef, auth: Option<RegistryAuth>) -> Result<Self> {
        let config = ClientConfig {
            protocol: if img.scheme == "http" {
                ClientProtocol::Http
            } else {
                ClientProtocol::Https
            },
            ..Default::default()
        };
        let image = img.oci_reference();
        let auth = match auth {
            Some(a) => Credentials::Basic(a.username, a.password),
            None => Credentials::Anonymous,
        };
        let inner = registry_client(config, image.resolve_registry())?;
        // Blob-only pulls and pushes may run before any manifest request.
        inner
            .store_auth_if_needed(image.resolve_registry(), &auth)
            .await;
        Ok(Self { inner, image, auth })
    }

    pub(super) async fn get_manifest_optional(
        &self,
    ) -> Result<Option<(OciManifest, Vec<u8>, String)>> {
        let types = [OCI_MANIFEST_MEDIA_TYPE, DOCKER_MANIFEST_MEDIA_TYPE];
        let (bytes, digest) = match self
            .inner
            .pull_manifest_raw(&self.image, &self.auth, &types)
            .await
        {
            Ok(result) => result,
            Err(
                OciError::RegistryError { code: 404, .. } | OciError::ServerError { code: 404, .. },
            ) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let manifest = serde_json::from_slice(&bytes).context("parse OCI manifest JSON")?;
        Ok(Some((manifest, bytes.to_vec(), digest)))
    }

    pub(super) async fn put_manifest(&self, tag: &str, bytes: &[u8]) -> Result<String> {
        let target = Reference::with_tag(
            self.image.registry().into(),
            self.image.repository().into(),
            tag.into(),
        );
        let result = self
            .inner
            .push_manifest_raw(
                &target,
                bytes.to_vec(),
                http::HeaderValue::from_static(OCI_MANIFEST_MEDIA_TYPE),
            )
            .await?;
        Ok(result.digest)
    }

    pub(super) async fn get_blob_bytes(&self, digest: &str) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        self.inner.pull_blob(&self.image, digest, &mut data).await?;
        Ok(data)
    }

    pub(super) async fn blob_exists(&self, digest: &str) -> Result<bool> {
        Ok(self.inner.blob_exists(&self.image, digest).await?)
    }

    pub(super) async fn mount_blob(&self, digest: &str, source: &ImageRef) -> bool {
        // Some registries return 201 without a Location. The mount is already complete.
        matches!(
            self.inner
                .mount_blob(&self.image, &source.oci_reference(), digest)
                .await,
            Ok(()) | Err(OciError::RegistryNoLocationError)
        )
    }

    // A registry may omit Location even after committing the blob. A missing
    // Location can also occur mid-upload, so only accept it after a successful HEAD.
    async fn confirm_upload(
        &self,
        digest: &str,
        result: oci_client::errors::Result<String>,
    ) -> Result<()> {
        match result {
            Ok(_) => Ok(()),
            Err(OciError::RegistryNoLocationError) if self.blob_exists(digest).await? => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    pub(super) async fn upload_small_blob(
        &self,
        data: Vec<u8>,
        label: &str,
    ) -> Result<(String, u64)> {
        let digest = sha256_bytes(&data);
        let size = data.len() as u64;
        if !self.blob_exists(&digest).await? {
            let result = self.inner.push_blob(&self.image, data, &digest).await;
            self.confirm_upload(&digest, result)
                .await
                .with_context(|| format!("upload {label}"))?;
        }
        Ok((digest, size))
    }

    pub(super) async fn upload_file(
        &self,
        path: &Path,
        label: &str,
        index: usize,
        progress: Option<&ProgressSink>,
    ) -> Result<(String, u64)> {
        let emit =
            |phase, done, total| emit_layer(progress, index, label, None, phase, done, total);
        // A cheap HEAD after hashing avoids uploading a multi-GiB layer already in the registry.
        emit(
            LayerPhase::Hashing,
            0,
            tokio::fs::metadata(path).await?.len(),
        );
        let (digest, total) = sha256_file(path).await?;
        emit(LayerPhase::Hashing, total, total);
        if self.blob_exists(&digest).await? {
            emit(LayerPhase::Cached, total, total);
            return Ok((digest, total));
        }

        emit(LayerPhase::Uploading, 0, total);
        let file = tokio::fs::File::open(path).await?;
        let sink = progress.cloned();
        let name = label.to_owned();
        let mut done = 0;
        let mut last = Instant::now();
        let stream = ReaderStream::with_capacity(file, 1024 * 1024).map(move |chunk| {
            let chunk = chunk?;
            done += chunk.len() as u64;
            if last.elapsed() >= PROGRESS_INTERVAL {
                emit_layer(
                    sink.as_ref(),
                    index,
                    &name,
                    None,
                    LayerPhase::Uploading,
                    done,
                    total,
                );
                last = Instant::now();
            }
            Ok(chunk)
        });
        let result = self
            .inner
            .push_blob_stream(&self.image, stream, &digest, Some(total))
            .await;
        self.confirm_upload(&digest, result)
            .await
            .with_context(|| format!("upload {label}"))?;
        emit(LayerPhase::Done, total, total);
        if progress.is_none() {
            eprintln!(
                "[push] {label}: uploaded {:.1} MiB",
                total as f64 / 1048576.0
            );
        }
        Ok((digest, total))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("registry returned an inconsistent Content-Range")]
pub(super) struct InvalidRange;

// SizedStream exposes the length but drops Content-Range. Check it here, before
// any bytes reach a partial file. We request the whole remaining interval, so
// the requested last byte also tells us the expected total length.
fn checked_range_length(request: &str, response: &str) -> Option<u64> {
    let (offset, last) = request.strip_prefix("bytes=")?.split_once('-')?;
    let offset = offset.parse::<u64>().ok()?;
    let size = last.parse::<u64>().ok()?.checked_add(1)?;
    let (span, total) = response.strip_prefix("bytes ")?.split_once('/')?;
    let (start, last) = span.split_once('-')?;
    let end = last.parse::<u64>().ok()?.checked_add(1)?;
    if start.parse::<u64>().ok()? != offset || (total != "*" && total.parse::<u64>().ok()? != size)
    {
        return None;
    }
    (offset < end && end <= size).then(|| end - offset)
}

fn registry_client(config: ClientConfig, registry: &str) -> Result<RegistryClient> {
    // Only replay buffered upload chunks. Blob downloads have their own offset-aware retries.
    let host = registry.parse::<http::uri::Authority>()?;
    let retry = reqwest::retry::for_host(host.host().to_owned())
        .no_budget()
        .max_retries_per_request(3)
        .classify_fn(|attempt| {
            if attempt.method() == http::Method::PATCH
                && (attempt.error().is_some()
                    || attempt
                        .status()
                        .is_some_and(|s| s.is_server_error() || matches!(s.as_u16(), 408 | 429)))
            {
                attempt.retryable()
            } else {
                attempt.success()
            }
        });
    let builder = || {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(120))
            .tcp_keepalive(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(30))
    };
    let http = builder().retry(retry).build()?;
    let direct = builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let service = tower::service_fn(move |request: transport::Request| {
        let client = if request.extensions().get::<NoRedirect>().is_some() {
            &direct
        } else {
            &http
        }
        .clone();
        async move {
            let range = request.headers().get(RANGE).cloned();
            let mut response = client.execute(request.try_into()?).await?;
            let uri = response.url().as_str().parse()?;
            if response.status() == StatusCode::PARTIAL_CONTENT {
                let requested = range
                    .as_ref()
                    .and_then(|v| v.to_str().ok())
                    .ok_or(InvalidRange)?;
                let actual = response
                    .headers()
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(InvalidRange)?;
                let length = checked_range_length(requested, actual).ok_or(InvalidRange)?;
                // Keep the bound even when the registry uses chunked transfer encoding.
                if response.content_length().is_some_and(|size| size != length) {
                    return Err(InvalidRange.into());
                }
                response.headers_mut().insert(CONTENT_LENGTH, length.into());
            }
            let mut response = http::Response::from(response).map(Body::wrap);
            response.extensions_mut().insert(EffectiveUrl(uri));
            Ok::<_, transport::BoxError>(response)
        }
    });
    Ok(RegistryClient::new_with_transport(config, service))
}
