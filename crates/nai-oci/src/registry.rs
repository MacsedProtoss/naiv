//! Bind one resolved NAI image to an OCI client. All concurrent layers share its
//! connection pool, credentials and token cache.
use super::*;
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    errors::OciDistributionError as OciError,
    secrets::RegistryAuth as Credentials,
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

pub(super) fn client_config(scheme: &str, registry: &str, cfg: &NaiRegistryConfig) -> ClientConfig {
    let mut config = ClientConfig {
        protocol: if scheme == "http" {
            ClientProtocol::Http
        } else {
            ClientProtocol::Https
        },
        connect_timeout: Some(Duration::from_secs(20)),
        read_timeout: Some(Duration::from_secs(120)),
        max_push_chunk_retries: 3,
        ..Default::default()
    };
    if let Some(origins) = cfg.trusted_token_origins.get(registry) {
        config
            .trusted_token_origins
            .insert(registry.to_owned(), origins.clone());
    }
    config
}

impl OciClient {
    pub(super) async fn new(
        img: &ImageRef,
        auth: Option<RegistryAuth>,
        cfg: &NaiRegistryConfig,
    ) -> Result<Self> {
        let image = img.oci_reference();
        let auth = match auth {
            Some(a) => Credentials::Basic(a.username, a.password),
            None => Credentials::Anonymous,
        };
        let inner =
            RegistryClient::try_from(client_config(&img.scheme, image.resolve_registry(), cfg))?;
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
                reqwest::header::HeaderValue::from_static(OCI_MANIFEST_MEDIA_TYPE),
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
        match self.inner.blob_exists(&self.image, digest).await {
            // The caller may have permission to push without permission to probe.
            Err(
                OciError::RegistryError {
                    code: 403 | 405, ..
                }
                | OciError::ServerError {
                    code: 403 | 405, ..
                },
            ) => Ok(false),
            result => Ok(result?),
        }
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
        expected: Option<(&str, u64)>,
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
        if let Some((expected_digest, expected_size)) = expected {
            if digest != expected_digest || total != expected_size {
                bail!("external layer mismatch for {label}: expected {expected_digest} ({expected_size} bytes), got {digest} ({total} bytes)");
            }
        }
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

#[cfg(test)]
mod trusted_origin_tests {
    use super::*;

    #[test]
    fn trust_is_scoped_to_registry_and_data_dir() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let raw = r#"{"trusted_token_origins":{"r.example":["https://auth.example"],"other.example":["https://other.example"]}}"#;
        std::fs::write(a.path().join("config.json"), raw).unwrap();
        let cfg = load_nai_config(a.path()).unwrap();
        save_nai_config(a.path(), &cfg).unwrap();
        let cfg = load_nai_config(a.path()).unwrap();
        let other = load_nai_config(b.path()).unwrap();
        let realm = "https://auth.example/token";
        let client = client_config("https", "r.example", &cfg);
        assert_eq!(client.trusted_token_origins.len(), 1);
        assert!(client.token_realm("r.example", realm).is_ok());
        for (host, config) in [
            ("other.example", &cfg),
            ("r.example:5000", &cfg),
            ("r.example", &other),
        ] {
            assert!(client_config("https", host, config)
                .token_realm(host, realm)
                .is_err());
        }
    }
}
