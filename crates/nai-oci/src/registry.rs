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

/// Parse `NAI_TRUSTED_TOKEN_ORIGINS` (`registry=https://origin1,https://origin2;reg2=...`)
/// and merge with `trusted_token_origins` from `<data_dir>/config.json`.
pub(super) fn resolve_trusted_token_origins(
    cfg: &NaiRegistryConfig,
    env_override: Option<&str>,
) -> std::collections::HashMap<String, Vec<reqwest::Url>> {
    let mut map: std::collections::HashMap<String, Vec<reqwest::Url>> =
        std::collections::HashMap::new();
    let mut push_origin = |registry: &str, raw_url: &str| {
        let reg = registry.trim();
        let raw = raw_url.trim();
        if reg.is_empty() || raw.is_empty() {
            return;
        }
        if let Ok(url) = reqwest::Url::parse(raw) {
            let entry = map.entry(reg.to_string()).or_default();
            if !entry.contains(&url) {
                entry.push(url);
            }
        }
    };

    for (reg, origins) in &cfg.trusted_token_origins {
        for raw in origins {
            push_origin(reg, raw);
        }
    }
    if let Some(raw_env) = env_override {
        for pair in raw_env.split(';') {
            let Some((reg, origins)) = pair.split_once('=') else {
                continue;
            };
            for raw in origins.split(',') {
                push_origin(reg, raw);
            }
        }
    }
    map
}

fn load_trusted_token_origins() -> std::collections::HashMap<String, Vec<reqwest::Url>> {
    let data_dir = std::env::var("NAI_DATA_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| std::path::PathBuf::from(h).join(".nai"))
        });
    let cfg = data_dir
        .as_deref()
        .map(load_nai_config)
        .unwrap_or_default();
    let env_val = std::env::var("NAI_TRUSTED_TOKEN_ORIGINS").ok();
    resolve_trusted_token_origins(&cfg, env_val.as_deref())
}

pub(super) fn client_config(scheme: &str) -> ClientConfig {
    ClientConfig {
        protocol: if scheme == "http" {
            ClientProtocol::Http
        } else {
            ClientProtocol::Https
        },
        trusted_token_origins: load_trusted_token_origins(),
        connect_timeout: Some(Duration::from_secs(20)),
        read_timeout: Some(Duration::from_secs(120)),
        max_push_chunk_retries: 3,
        ..Default::default()
    }
}

impl OciClient {
    pub(super) async fn new(img: &ImageRef, auth: Option<RegistryAuth>) -> Result<Self> {
        let image = img.oci_reference();
        let auth = match auth {
            Some(a) => Credentials::Basic(a.username, a.password),
            None => Credentials::Anonymous,
        };
        let inner = RegistryClient::try_from(client_config(&img.scheme))?;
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
    fn merges_config_and_env_trusted_token_origins_without_duplicates() {
        let mut cfg = NaiRegistryConfig::default();
        cfg.trusted_token_origins.insert(
            "registry.example.com".into(),
            vec![
                "https://auth.example.com".into(),
                "not-a-valid-url".into(),
            ],
        );
        let env = "registry.example.com=https://auth.example.com,https://sso.example.com:8443;other.example=https://tok.other.example";
        let resolved = resolve_trusted_token_origins(&cfg, Some(env));
        assert_eq!(
            resolved["registry.example.com"],
            vec![
                reqwest::Url::parse("https://auth.example.com").unwrap(),
                reqwest::Url::parse("https://sso.example.com:8443").unwrap(),
            ]
        );
        assert_eq!(
            resolved["other.example"],
            vec![reqwest::Url::parse("https://tok.other.example").unwrap()]
        );
    }

    #[test]
    fn config_round_trips_trusted_token_origins() {
        let raw = r#"{"trusted_token_origins":{"registry.example":["https://auth.example"]}}"#;
        let parsed: NaiRegistryConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(
            parsed.trusted_token_origins.get("registry.example"),
            Some(&vec!["https://auth.example".to_string()])
        );
    }
}
