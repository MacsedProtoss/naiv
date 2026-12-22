//! Generic lazy remote OverlayBD layer loaders for:
//! - S3 / OSS (`s3://bucket/key`, `oss://bucket/key`) backed by upstream `overlaybd::backend::oss::OssBackend`
//! - HTTP / HTTPS Range (`http://...`, `https://...`) backed by `reqwest` `Range: bytes=...`
//!
//! Both backends feed into upstream `CachedFs` (`FileCacheBackend`) + `zfile_open_ro_vfile`,
//! providing the exact same block-level incremental pull and local disk cache as `lazy_oci`.

use ::overlaybd::{
    backend::{
        cache::{CachedFile, CachedFs, CachedFsSource, FileCacheBackend, FileCacheBackendOptions},
        oss::OssBackend,
        switch::{new_switch_file, SwitchFile},
    },
    config::{DownloadConfig, OssConfig},
    download_gate::QosDomain,
    virtual_file::VirtualFile,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use reqwest::{Client, StatusCode};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_HTTP_RETRIES: u32 = 3;

/// Returns `true` for S3/OSS object URIs (`s3://...`, `oss://...`).
pub fn is_s3_uri(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("s3://") || t.starts_with("oss://")
}

/// Returns `true` for plain HTTP/HTTPS Range URIs (`http://...`, `https://...`).
pub fn is_http_uri(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("http://") || t.starts_with("https://")
}

/// Returns `true` for any remote lazy OverlayBD layer URI (`oci://`, `oci+http://`,
/// `s3://`, `oss://`, `http://`, `https://`).
pub fn is_remote_layer_uri(s: &str) -> bool {
    crate::lazy_oci::is_oci_uri(s) || is_s3_uri(s) || is_http_uri(s)
}

/// Deterministic 128-bit FNV-1a hex digest for stable per-URI cache directory isolation.
fn stable_cache_key(prefix: &str, uri: &str) -> String {
    const FNV_OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
    const FNV_PRIME: u128 = 0x0000000001000000000000000000013b;
    let mut h = FNV_OFFSET;
    for b in uri.as_bytes() {
        h ^= *b as u128;
        h = h.wrapping_mul(FNV_PRIME);
    }
    format!("{prefix}_{h:032x}")
}

/// Configuration for lazy S3/OSS OverlayBD layer loading.
#[derive(Clone, Debug)]
pub struct LazyS3Config {
    pub cache_dir: PathBuf,
    pub oss: OssConfig,
}

impl LazyS3Config {
    /// Build an `OssConfig` populated from standard generic environment variables:
    /// - `NAI_S3_ACCESS_KEY_ID` / `AWS_ACCESS_KEY_ID`
    /// - `NAI_S3_SECRET_ACCESS_KEY` / `AWS_SECRET_ACCESS_KEY`
    /// - `NAI_S3_SESSION_TOKEN` / `AWS_SESSION_TOKEN`
    /// - `NAI_S3_REGION` / `AWS_REGION` / `AWS_DEFAULT_REGION`
    /// - `NAI_S3_ENDPOINT` / `AWS_ENDPOINT_URL`
    /// - `NAI_S3_ADDRESSING_STYLE` (`"virtual"` or `"path"`)
    /// - `NAI_S3_CREDENTIAL_PROCESS`
    pub fn from_env(cache_dir: impl Into<PathBuf>) -> Self {
        let env_first = |keys: &[&str]| -> String {
            for k in keys {
                if let Ok(v) = std::env::var(k) {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
            String::new()
        };

        let oss = OssConfig {
            enable: true,
            access_key_id: env_first(&["NAI_S3_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"]),
            secret_access_key: env_first(&["NAI_S3_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"]),
            security_token: env_first(&["NAI_S3_SESSION_TOKEN", "AWS_SESSION_TOKEN"]),
            credential_process: env_first(&["NAI_S3_CREDENTIAL_PROCESS"]),
            default_region: env_first(&["NAI_S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"]),
            default_endpoint: env_first(&["NAI_S3_ENDPOINT", "AWS_ENDPOINT_URL"]),
            default_addressing_style: env_first(&["NAI_S3_ADDRESSING_STYLE"]),
            timeout_secs: DEFAULT_HTTP_TIMEOUT_SECS,
            retry_count: DEFAULT_HTTP_RETRIES,
        };
        Self {
            cache_dir: cache_dir.into(),
            oss,
        }
    }
}

/// Configuration for lazy HTTP/HTTPS Range OverlayBD layer loading.
#[derive(Clone, Debug)]
pub struct LazyHttpConfig {
    pub cache_dir: PathBuf,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
    pub retry_count: u32,
}

impl LazyHttpConfig {
    /// Build an HTTP Range config populated from optional generic environment variables:
    /// - `NAI_HTTP_BEARER_TOKEN`: adds `Authorization: Bearer <token>`
    /// - `NAI_HTTP_HEADER`: `;`-separated `Header-Name: Value` pairs (e.g. `X-CDN-Token: abc`)
    pub fn from_env(cache_dir: impl Into<PathBuf>) -> Self {
        let mut headers = Vec::new();
        if let Ok(tok) = std::env::var("NAI_HTTP_BEARER_TOKEN") {
            let t = tok.trim();
            if !t.is_empty() {
                headers.push(("Authorization".to_string(), format!("Bearer {t}")));
            }
        }
        if let Ok(raw) = std::env::var("NAI_HTTP_HEADER") {
            for item in raw.split(';') {
                if let Some((k, v)) = item.split_once(':') {
                    let k = k.trim();
                    let v = v.trim();
                    if !k.is_empty() && !v.is_empty() {
                        headers.push((k.to_string(), v.to_string()));
                    }
                }
            }
        }
        Self {
            cache_dir: cache_dir.into(),
            headers,
            timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
            retry_count: DEFAULT_HTTP_RETRIES,
        }
    }
}

/// Thin read-only wrapper that makes `sync()` a no-op for remote `VirtualFile`
/// implementations (such as upstream `OssFile`) so `CachedFile::sync()` succeeds.
struct ReadOnlyRemoteShim(Arc<dyn VirtualFile>);

#[async_trait]
impl VirtualFile for ReadOnlyRemoteShim {
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        self.0.read_at(offset, len).await
    }

    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        self.0.read_at_into(offset, dst).await
    }

    async fn write_at(&self, _offset: u64, _data: &[u8]) -> Result<usize> {
        bail!("remote layer VirtualFile is read-only")
    }

    async fn size(&self) -> Result<u64> {
        self.0.size().await
    }

    async fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn remote_qos_domain(&self) -> Option<::overlaybd::download_gate::QosDomain> {
        self.0.remote_qos_domain()
    }
}

/// Adapter that exposes any `Arc<dyn VirtualFile>` as an upstream `CachedFsSource`.
struct VirtualFileCacheSource {
    file: Arc<dyn VirtualFile>,
}

#[async_trait]
impl CachedFsSource for VirtualFileCacheSource {
    async fn open(&self, _name: &str, _flags: u32, _mode: u32) -> Result<Arc<dyn VirtualFile>> {
        Ok(Arc::new(ReadOnlyRemoteShim(Arc::clone(&self.file))))
    }
}

/// Resolve the OverlayBD `FileCacheBackendOptions::block_size` (refill unit) from
/// `NAI_LAZY_BLOCK_SIZE` (supports bytes or `k`/`m` suffix, e.g. `256k`, `1m`, `2m`).
/// Must be a power of two >= 4096; defaults to upstream `FileCacheBackendOptions::default().block_size` (256 KiB).
pub(crate) fn lazy_cache_block_size() -> u64 {
    let default_bs = FileCacheBackendOptions::default().block_size;
    let Ok(raw) = std::env::var("NAI_LAZY_BLOCK_SIZE") else {
        return default_bs;
    };
    let s = raw.trim().to_ascii_lowercase();
    let parsed = if let Some(n) = s.strip_suffix("mib").or_else(|| s.strip_suffix('m')) {
        n.trim().parse::<u64>().ok().map(|v| v * 1024 * 1024)
    } else if let Some(n) = s.strip_suffix("kib").or_else(|| s.strip_suffix('k')) {
        n.trim().parse::<u64>().ok().map(|v| v * 1024)
    } else {
        s.parse::<u64>().ok()
    };
    match parsed {
        Some(v) if v >= 4096 && v.is_power_of_two() => v,
        _ => {
            tracing::warn!(
                raw = %raw,
                default_bs,
                "ignoring invalid NAI_LAZY_BLOCK_SIZE (must be power of two >= 4096)"
            );
            default_bs
        }
    }
}

/// Optional background full-layer download config driven by `NAI_LAZY_BK_DOWNLOAD=1`
/// (and optional `NAI_LAZY_BK_DOWNLOAD_MAX_MBPS`). Reuses upstream `FileCacheBackend::submit_bk_download`.
pub(crate) fn lazy_bk_download_config() -> Option<DownloadConfig> {
    let enabled = std::env::var("NAI_LAZY_BK_DOWNLOAD")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    if !enabled {
        return None;
    }
    let mut cfg = DownloadConfig {
        enable: true,
        delay: 0,
        delay_extra: 0,
        ..Default::default()
    };
    if let Ok(raw) = std::env::var("NAI_LAZY_BK_DOWNLOAD_MAX_MBPS") {
        if let Ok(mbps) = raw.trim().parse::<i32>() {
            cfg.max_mbps = mbps.max(0);
        }
    }
    Some(cfg)
}

/// Result of opening a remote layer through `FileCacheBackend` + `SwitchFile`.
/// Preserves the concrete `SwitchFile` handle so `nai-storaged` can hot-swap it onto a
/// materialized local file (`set_switch_file`) once all blocks are cached.
pub(crate) struct OpenedRemoteLayer {
    pub vf: Arc<dyn VirtualFile>,
    pub switch_file: Arc<SwitchFile>,
    pub cached_file: Arc<CachedFile>,
    pub cache_key: String,
    pub digest: Option<String>,
    pub source_size: u64,
}

/// Extract `host[:port]` from an `http(s)://` URL to classify its `QosDomain`.
pub(crate) fn qos_domain_for_http_url(url: &str) -> QosDomain {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    // Strip optional userinfo (`user:pass@host:port`).
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority)
        .to_ascii_lowercase();
    if host_port.is_empty() {
        QosDomain::Default
    } else {
        QosDomain::RegistryDirect(host_port)
    }
}

/// Open a `CachedFsSource` against an existing shared `FileCacheBackend` pool, optionally submit
/// background full-layer prefetch (`NAI_LAZY_BK_DOWNLOAD=1`, gated on `device_key` until
/// `NotifyVmReady` fires), and wrap in upstream `SwitchFile` (which transparently opens `zfile`
/// layers and supports live `set_switch_file` hot-swap).
pub(crate) async fn open_cached_switch_layer_in_pool(
    source: Arc<dyn CachedFsSource>,
    cache_pool: &FileCacheBackend,
    cache_key: &str,
    digest: Option<String>,
    device_key: Option<&str>,
) -> Result<OpenedRemoteLayer> {
    let cached_fs = CachedFs::new(Some(source), cache_pool.clone());
    let cached_file = cached_fs.open(cache_key, 0).await?;
    let source_size = cached_file.size().await?;
    let vf: Arc<dyn VirtualFile> = Arc::clone(&cached_file) as Arc<dyn VirtualFile>;
    let switch_file = new_switch_file(vf, false, Some(cache_key)).await?;
    cached_file.sync().await?;
    if let Some(dl_cfg) = lazy_bk_download_config() {
        let dev_key = device_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Err(err) = cache_pool.submit_bk_download(Arc::clone(&cached_file), dl_cfg, dev_key) {
            tracing::warn!(cache_key, error = %err, "failed to submit background layer download");
        }
    }
    let layer_vf: Arc<dyn VirtualFile> = Arc::clone(&switch_file) as Arc<dyn VirtualFile>;
    Ok(OpenedRemoteLayer {
        vf: layer_vf,
        switch_file,
        cached_file,
        cache_key: cache_key.to_string(),
        digest,
        source_size,
    })
}

/// Wrap any remote `VirtualFile` inside a node-shared `FileCacheBackend` pool.
pub(crate) async fn wrap_cached_remote_layer_in_pool(
    remote_vf: Arc<dyn VirtualFile>,
    cache_pool: &FileCacheBackend,
    cache_key: &str,
    digest: Option<String>,
    device_key: Option<&str>,
) -> Result<OpenedRemoteLayer> {
    let source: Arc<dyn CachedFsSource> = Arc::new(VirtualFileCacheSource { file: remote_vf });
    open_cached_switch_layer_in_pool(source, cache_pool, cache_key, digest, device_key).await
}

/// Open one or more `s3://` / `oss://` OverlayBD layers lazily inside an optional shared
/// `FileCacheBackend` pool.
pub(crate) async fn open_lazy_s3_layers_with_pool(
    urls: &[String],
    cfg: &LazyS3Config,
    shared_pool: Option<&FileCacheBackend>,
    device_key: Option<&str>,
) -> Result<Vec<OpenedRemoteLayer>> {
    ensure!(
        !urls.is_empty(),
        "open_lazy_s3_layers requires at least one URI"
    );
    let backend = OssBackend::new(&cfg.oss).context("initialize OverlayBD OssBackend")?;
    let mut opened_layers = Vec::with_capacity(urls.len());

    for url in urls {
        ensure!(is_s3_uri(url), "expected s3:// or oss:// URI, got `{url}`");
        let size_hint = backend
            .object_size(url)
            .await
            .with_context(|| format!("stat S3/OSS layer `{url}`"))?
            .ok_or_else(|| anyhow!("S3/OSS object not found: `{url}`"))?;
        let remote_vf = backend
            .open_with_size_hint(url, Some(size_hint))
            .with_context(|| format!("open S3/OSS layer `{url}`"))?;
        let key = stable_cache_key("s3", url);
        let opened = match shared_pool {
            Some(pool) => {
                wrap_cached_remote_layer_in_pool(remote_vf, pool, &key, None, device_key).await?
            }
            None => {
                let block_size = lazy_cache_block_size();
                let pool = FileCacheBackend::with_options(FileCacheBackendOptions {
                    cache_dir: cfg.cache_dir.join(&key),
                    block_size,
                    ..Default::default()
                })
                .await?;
                wrap_cached_remote_layer_in_pool(remote_vf, &pool, &key, None, device_key).await?
            }
        };
        tracing::info!(
            url = %url,
            size_bytes = size_hint,
            cache_key = %key,
            shared_pool = shared_pool.is_some(),
            "opened lazy S3/OSS OverlayBD layer"
        );
        opened_layers.push(opened);
    }

    Ok(opened_layers)
}

/// Open one or more `s3://` / `oss://` OverlayBD layers lazily via upstream `OssBackend`
/// and `CachedFs` (`FileCacheBackend`).
pub async fn open_lazy_s3_layers(
    urls: &[String],
    cfg: &LazyS3Config,
) -> Result<(Vec<Arc<dyn VirtualFile>>, Vec<Arc<CachedFile>>)> {
    let layers = open_lazy_s3_layers_with_pool(urls, cfg, None, None).await?;
    let vfs = layers.iter().map(|l| Arc::clone(&l.vf)).collect();
    let cached = layers.iter().map(|l| Arc::clone(&l.cached_file)).collect();
    Ok((vfs, cached))
}

/// Parse total entity length from an HTTP `Content-Range: bytes start-end/total` header.
fn parse_content_range_total(val: &str) -> Option<u64> {
    let (_, total) = val.trim().rsplit_once('/')?;
    if total == "*" {
        return None;
    }
    total.trim().parse::<u64>().ok()
}

/// Read-only `VirtualFile` backed by standard HTTP/HTTPS `Range: bytes=start-end` requests.
/// Compatible with CDNs, object-storage pre-signed URLs, and any HTTP Range file server.
pub struct HttpRangeFile {
    client: Client,
    url: String,
    headers: HeaderMap,
    retry_count: u32,
    size_cell: OnceCell<u64>,
}

impl HttpRangeFile {
    pub fn new(url: impl Into<String>, cfg: &LazyHttpConfig) -> Result<Self> {
        let url = url.into();
        ensure!(
            is_http_uri(&url),
            "expected http:// or https:// URI, got `{url}`"
        );

        let mut headers = HeaderMap::new();
        for (k, v) in &cfg.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid HTTP header name `{k}`"))?;
            let value = HeaderValue::from_str(v)
                .with_context(|| format!("invalid HTTP header value for `{k}`"))?;
            headers.insert(name, value);
        }

        let client = Client::builder()
            .timeout(cfg.timeout)
            .pool_max_idle_per_host(16)
            .build()
            .context("build HTTP Range client")?;

        Ok(Self {
            client,
            url,
            headers,
            retry_count: cfg.retry_count.max(1),
            size_cell: OnceCell::new(),
        })
    }

    async fn probe_size(&self) -> Result<u64> {
        // 1. Try HEAD first (cheap, avoids body transfer).
        if let Ok(resp) = self
            .client
            .head(&self.url)
            .headers(self.headers.clone())
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Some(len) = resp
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                {
                    if len > 0 {
                        return Ok(len);
                    }
                }
            }
        }

        // 2. Fallback: GET Range: bytes=0-0 and read total from Content-Range.
        let resp = self
            .client
            .get(&self.url)
            .headers(self.headers.clone())
            .header(RANGE, "bytes=0-0")
            .send()
            .await
            .with_context(|| format!("probe HTTP Range size for `{}`", self.url))?;

        let status = resp.status();
        if status == StatusCode::PARTIAL_CONTENT {
            if let Some(total) = resp
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total)
            {
                return Ok(total);
            }
        }
        if status.is_success() {
            if let Some(len) = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                return Ok(len);
            }
        }
        bail!(
            "failed to determine Content-Length for `{}` (HTTP {status})",
            self.url
        );
    }

    async fn fetch_range_once(&self, offset: u64, end_inclusive: u64) -> Result<Bytes> {
        let range_hdr = format!("bytes={offset}-{end_inclusive}");
        let resp = self
            .client
            .get(&self.url)
            .headers(self.headers.clone())
            .header(RANGE, &range_hdr)
            .send()
            .await
            .with_context(|| format!("HTTP Range GET {range_hdr} on `{}`", self.url))?;

        let status = resp.status();
        if status == StatusCode::PARTIAL_CONTENT {
            return resp
                .bytes()
                .await
                .with_context(|| format!("read HTTP 206 body for `{}`", self.url));
        }
        if status == StatusCode::OK {
            let full = resp
                .bytes()
                .await
                .with_context(|| format!("read HTTP 200 body for `{}`", self.url))?;
            let start = (offset as usize).min(full.len());
            let end = ((end_inclusive + 1) as usize).min(full.len());
            return Ok(full.slice(start..end));
        }
        bail!(
            "HTTP Range GET {range_hdr} on `{}` returned HTTP {status}",
            self.url
        );
    }
}

#[async_trait]
impl VirtualFile for HttpRangeFile {
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let total = self.size().await?;
        if offset >= total {
            return Ok(Bytes::new());
        }
        let clamped_len = (len as u64).min(total - offset);
        let end_inclusive = offset + clamped_len - 1;

        let mut last_err = None;
        for attempt in 0..self.retry_count {
            match self.fetch_range_once(offset, end_inclusive).await {
                Ok(bytes) => return Ok(bytes),
                Err(e) => {
                    last_err = Some(e);
                    if attempt + 1 < self.retry_count {
                        tokio::time::sleep(Duration::from_millis(200 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("HTTP Range read failed for `{}`", self.url)))
    }

    async fn write_at(&self, _offset: u64, _data: &[u8]) -> Result<usize> {
        bail!("HttpRangeFile is read-only")
    }

    async fn size(&self) -> Result<u64> {
        self.size_cell
            .get_or_try_init(|| self.probe_size())
            .await
            .copied()
    }

    async fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn remote_qos_domain(&self) -> Option<QosDomain> {
        Some(qos_domain_for_http_url(&self.url))
    }
}

/// Open one or more `http://` / `https://` OverlayBD layers lazily inside an optional shared
/// `FileCacheBackend` pool.
pub(crate) async fn open_lazy_http_layers_with_pool(
    urls: &[String],
    cfg: &LazyHttpConfig,
    shared_pool: Option<&FileCacheBackend>,
    device_key: Option<&str>,
) -> Result<Vec<OpenedRemoteLayer>> {
    ensure!(
        !urls.is_empty(),
        "open_lazy_http_layers requires at least one URL"
    );
    let mut opened_layers = Vec::with_capacity(urls.len());

    for url in urls {
        let http_file = Arc::new(HttpRangeFile::new(url.clone(), cfg)?);
        let size_bytes = http_file
            .size()
            .await
            .with_context(|| format!("probe HTTP layer `{url}`"))?;
        let key = stable_cache_key("http", url);
        let opened = match shared_pool {
            Some(pool) => {
                wrap_cached_remote_layer_in_pool(http_file, pool, &key, None, device_key).await?
            }
            None => {
                let block_size = lazy_cache_block_size();
                let pool = FileCacheBackend::with_options(FileCacheBackendOptions {
                    cache_dir: cfg.cache_dir.join(&key),
                    block_size,
                    ..Default::default()
                })
                .await?;
                wrap_cached_remote_layer_in_pool(http_file, &pool, &key, None, device_key).await?
            }
        };
        tracing::info!(
            url = %url,
            size_bytes,
            cache_key = %key,
            shared_pool = shared_pool.is_some(),
            "opened lazy HTTP Range OverlayBD layer"
        );
        opened_layers.push(opened);
    }

    Ok(opened_layers)
}

/// Open one or more `http://` / `https://` OverlayBD layers lazily via HTTP `Range`
/// and upstream `CachedFs` (`FileCacheBackend`).
pub async fn open_lazy_http_layers(
    urls: &[String],
    cfg: &LazyHttpConfig,
) -> Result<(Vec<Arc<dyn VirtualFile>>, Vec<Arc<CachedFile>>)> {
    let layers = open_lazy_http_layers_with_pool(urls, cfg, None, None).await?;
    let vfs = layers.iter().map(|l| Arc::clone(&l.vf)).collect();
    let cached = layers.iter().map(|l| Arc::clone(&l.cached_file)).collect();
    Ok((vfs, cached))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockBackend, OverlayBdBackend};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    #[test]
    fn remote_uri_classification() {
        assert!(is_s3_uri("s3://my-bucket/macos/preboot.zstd.obd"));
        assert!(is_s3_uri("oss://my-bucket/macos/core.zstd.obd?endpoint=https://tos-s3.example.com&region=ap-southeast-1"));
        assert!(is_http_uri(
            "https://cdn.example.com/macos/preboot.zstd.obd"
        ));
        assert!(is_http_uri("http://127.0.0.1:8080/layer.obd"));
        assert!(is_remote_layer_uri("oci://registry.example.com/ns/img:tag"));
        assert!(is_remote_layer_uri("s3://bucket/key"));
        assert!(is_remote_layer_uri("https://cdn.example.com/layer.obd"));
        assert!(!is_remote_layer_uri("/tmp/local-layer.obd"));
        assert!(!is_remote_layer_uri("relative/layer.obd"));
    }

    #[test]
    fn content_range_total_parsing() {
        assert_eq!(parse_content_range_total("bytes 0-0/123456"), Some(123456));
        assert_eq!(parse_content_range_total("bytes 0-4095/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);
    }

    #[test]
    fn lazy_http_range_multilayer_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 2 * 1024 * 1024u64;

        // Build two zstd-compressed OverlayBD layers:
        // - base writes 0x11 at offset 0 and 0x22 at offset 64 KiB
        // - top overrides offset 0 with 0x99 (leaving offset 64 KiB at 0x22)
        let base_path = tmp.path().join("base.zstd.obd");
        let u1 = tmp.path().join("u1");
        let d1 = OverlayBdBackend::create_and_open(&u1, &[], vsize, 512, "zstd", None).unwrap();
        d1.write_at(0, &vec![0x11; 32 * 1024]).unwrap();
        d1.write_at(64 * 1024, &vec![0x22; 32 * 1024]).unwrap();
        d1.flush().unwrap();
        d1.export_snapshot_layer(&base_path).unwrap();
        drop(d1);

        let top_path = tmp.path().join("top.zstd.obd");
        let u2 = tmp.path().join("u2");
        let d2 = OverlayBdBackend::create_and_open(
            &u2,
            std::slice::from_ref(&base_path),
            vsize,
            512,
            "zstd",
            None,
        )
        .unwrap();
        d2.write_at(0, &vec![0x99; 32 * 1024]).unwrap();
        d2.flush().unwrap();
        d2.export_snapshot_layer(&top_path).unwrap();
        drop(d2);

        let base_bytes = Arc::new(std::fs::read(&base_path).unwrap());
        let top_bytes = Arc::new(std::fs::read(&top_path).unwrap());
        let range_hits = Arc::new(AtomicUsize::new(0));

        // Spin up a loopback HTTP Range server verifying custom header + 206 Partial Content.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (bb, tb, rh) = (
            Arc::clone(&base_bytes),
            Arc::clone(&top_bytes),
            Arc::clone(&range_hits),
        );
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (b_data, t_data, hits) = (Arc::clone(&bb), Arc::clone(&tb), Arc::clone(&rh));
                thread::spawn(move || {
                    let mut s = stream;
                    let mut buf = [0u8; 4096];
                    let Ok(n) = s.read(&mut buf) else { return };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut first = req.lines().next().unwrap_or("").split_whitespace();
                    let method = first.next().unwrap_or("");
                    let path = first.next().unwrap_or("");
                    let data = match path {
                        "/base.zstd.obd" => &b_data,
                        "/top.zstd.obd" => &t_data,
                        _ => {
                            let _ =
                                s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                            return;
                        }
                    };
                    if method == "HEAD" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                        return;
                    }
                    let range_line = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .unwrap_or("");
                    if let Some(spec) = range_line.split("bytes=").nth(1) {
                        let parts: Vec<&str> = spec.trim().split('-').collect();
                        let start: usize = parts[0].parse().unwrap_or(0);
                        let end: usize = parts
                            .get(1)
                            .and_then(|x| x.parse().ok())
                            .unwrap_or(data.len().saturating_sub(1))
                            .min(data.len().saturating_sub(1));
                        hits.fetch_add(1, Ordering::Relaxed);
                        let slice = &data[start..=end];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len(),
                            slice.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(slice);
                    }
                });
            }
        });

        let urls = vec![
            format!("http://127.0.0.1:{port}/base.zstd.obd"),
            format!("http://127.0.0.1:{port}/top.zstd.obd"),
        ];
        let cache_dir = tmp.path().join("http-cache");
        let upper_dir = tmp.path().join("upper");

        let disk =
            OverlayBdBackend::open_remote(&urls, &cache_dir, Some(&upper_dir), false, 512, None)
                .expect("open multi-layer lazy HTTP OverlayBD stack");

        let mut buf0 = vec![0u8; 4096];
        disk.read_at(0, &mut buf0).unwrap();
        assert!(
            buf0.iter().all(|&b| b == 0x99),
            "top HTTP layer must shadow base"
        );

        let mut buf1 = vec![0u8; 4096];
        disk.read_at(64 * 1024, &mut buf1).unwrap();
        assert!(
            buf1.iter().all(|&b| b == 0x22),
            "base HTTP layer must serve non-overridden blocks"
        );

        assert!(
            range_hits.load(Ordering::Relaxed) > 0,
            "expected HTTP 206 Range requests"
        );

        // Now hot-swap both remote layers to their local sealed `.obd` files via SwitchFile
        // and verify subsequent reads hit local disk with zero additional HTTP requests.
        assert_eq!(disk.remote_layer_count(), 2);
        disk.switch_layer_to_local(0, &base_path).unwrap();
        disk.switch_layer_to_local(1, &top_path).unwrap();
        let hits_before = range_hits.load(Ordering::Relaxed);
        let mut post_buf = vec![0u8; 4096];
        disk.read_at(0, &mut post_buf).unwrap();
        assert!(
            post_buf.iter().all(|&b| b == 0x99),
            "top local layer after SwitchFile hot-swap"
        );
        disk.read_at(64 * 1024, &mut post_buf).unwrap();
        assert!(
            post_buf.iter().all(|&b| b == 0x22),
            "base local layer after SwitchFile hot-swap"
        );
        assert_eq!(
            range_hits.load(Ordering::Relaxed),
            hits_before,
            "reads after SwitchFile hot-swap must not issue HTTP requests"
        );
    }

    /// Env-driven live verification test for real HTTP Range and S3/OSS endpoints:
    /// Set `NAI_TEST_REMOTE_URI` (e.g. `http://...` or `s3://...`) and `NAI_TEST_LOCAL_LAYER`
    /// (path to identical local `.obd` file), then run:
    /// `cargo test -p nai-storage live_remote_layer_matches_local -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_remote_layer_matches_local() {
        let remote_uris: Vec<String> = std::env::var("NAI_TEST_REMOTE_URI")
            .expect("set NAI_TEST_REMOTE_URI to http://... or s3://... (comma-separated for multi-layer)")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let local_paths: Vec<PathBuf> = std::env::var("NAI_TEST_LOCAL_LAYER")
            .expect("set NAI_TEST_LOCAL_LAYER to local .obd path(s) (comma-separated)")
            .split(',')
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .collect();

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        let t0 = std::time::Instant::now();
        let remote = OverlayBdBackend::open_remote(&remote_uris, &cache_dir, None, true, 512, None)
            .expect("open remote OverlayBD layer");
        let open_ms = t0.elapsed().as_millis();

        let local = OverlayBdBackend::open_read_only(&local_paths, 512, None)
            .expect("open local OverlayBD layer");
        assert_eq!(
            remote.capacity_bytes(),
            local.capacity_bytes(),
            "virtual disk capacity mismatch"
        );

        let probes = [0u64, 4096, 1024 * 1024, 16 * 1024 * 1024, 64 * 1024 * 1024];
        let mut rbuf = vec![0u8; 64 * 1024];
        let mut lbuf = vec![0u8; 64 * 1024];
        let t_read = std::time::Instant::now();
        for &off in &probes {
            if off + rbuf.len() as u64 > local.capacity_bytes() {
                continue;
            }
            remote.read_at(off, &mut rbuf).unwrap();
            local.read_at(off, &mut lbuf).unwrap();
            assert_eq!(rbuf, lbuf, "data mismatch at offset {off}");
        }
        let read_ms = t_read.elapsed().as_millis();

        // Sum actual allocated disk bytes inside cache_dir (sparse-file aware).
        fn dir_allocated_bytes(p: &Path) -> u64 {
            use std::os::unix::fs::MetadataExt;
            std::fs::read_dir(p)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| {
                            let md = e.metadata().ok();
                            if md.as_ref().is_some_and(|m| m.is_dir()) {
                                dir_allocated_bytes(&e.path())
                            } else {
                                md.map(|m| m.blocks() * 512).unwrap_or(0)
                            }
                        })
                        .sum()
                })
                .unwrap_or(0)
        }
        let local_file_bytes: u64 = local_paths
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        let cached_bytes = dir_allocated_bytes(&cache_dir);
        println!(
            "LIVE VERIFY OK: layers={} first_uri={} open={open_ms}ms read={read_ms}ms \
             vsize={}MiB total_file={}MiB fetched_on_disk={}KiB ({:.3}%)",
            remote_uris.len(),
            remote_uris[0],
            remote.capacity_bytes() / (1024 * 1024),
            local_file_bytes / (1024 * 1024),
            cached_bytes / 1024,
            (cached_bytes as f64) * 100.0 / (local_file_bytes.max(1) as f64)
        );
    }
}
