//! Lazy OCI OverlayBD layer loader backed by upstream AgentENV `RegistryFsV2` and `CachedFs`.

use ::overlaybd::{
    backend::{
        cache::{CachedFile, CachedFsSource},
        registryfs_v2::{RegistryFsV2, RegistryFsV2Options},
    },
    config::CredentialConfig,
    virtual_file::VirtualFile,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::{Client, StatusCode, Url};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const OCI_MANIFEST_ACCEPT: &str =
    "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
use nai_protocol::{NAI_LAYER_MEDIA_TYPE, NAI_LZ4_LAYER_MEDIA_TYPE, NAI_RAW_LAYER_MEDIA_TYPE};
const NAI_AUX_DISK_MEDIA_TYPE: &str = "application/vnd.nai.aux-disk.v1+raw";
const NAI_KERNEL_MEDIA_TYPE: &str = "application/vnd.nai.kernel.kc.v1+raw";

/// Configuration for opening a remote `oci://` (or `oci+http://`) OverlayBD layer lazily.
#[derive(Clone, Debug)]
pub struct LazyOciConfig {
    /// `oci://<registry>/<repo>[:tag|@digest]` or `oci+http://<registry>/<repo>[:tag|@digest]`.
    pub reference: String,
    /// Root directory for upstream `FileCacheBackend` (`CachedFs`), isolated by blob digest.
    pub cache_dir: PathBuf,
    /// Optional explicit lazy read block size override in bytes (avoids process-global env mutation).
    pub block_size_override: Option<u64>,
}

impl LazyOciConfig {
    pub fn new(reference: impl Into<String>, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            reference: reference.into(),
            cache_dir: cache_dir.into(),
            block_size_override: None,
        }
    }

    pub fn with_block_size(mut self, block_size: u64) -> Self {
        self.block_size_override = Some(block_size);
        self
    }
}

pub fn is_oci_uri(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("oci://") || t.starts_with("oci+http://")
}

pub(crate) struct ResolvedBlob {
    blob_url: String,
    digest: String,
    blob_size: u64,
}

/// Parse `WWW-Authenticate: Bearer key="val",...` while respecting commas inside quotes.
fn parse_bearer_challenge(header: &str) -> Option<(String, Vec<(String, String)>)> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;

    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                tokens.push(&rest[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    tokens.push(&rest[start..]);

    let mut realm = None;
    let mut params = Vec::new();
    for part in tokens {
        let Some((k, raw_v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = raw_v
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw_v.trim())
            .replace("\\\"", "\"");
        match key {
            "realm" => realm = Some(val),
            "service" | "scope" if !val.is_empty() => params.push((key.to_string(), val)),
            _ => {}
        }
    }
    realm.map(|r| (r, params))
}

fn docker_config_path() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("DOCKER_CONFIG") {
        let p = PathBuf::from(dir.trim()).join("config.json");
        if p.is_file() {
            return Some(p);
        }
    }
    let home = std::env::var_os("HOME")?;
    let p = PathBuf::from(home).join(".docker/config.json");
    p.is_file().then_some(p)
}

const CREDENTIAL_HELPER_TIMEOUT: Duration = Duration::from_secs(10);

fn normalize_registry_host(key: &str) -> &str {
    key.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(key)
}

fn lookup_auth_object(
    map: &serde_json::Map<String, serde_json::Value>,
    registry: &str,
) -> Option<(String, String)> {
    let target = normalize_registry_host(registry);
    for (k, entry) in map {
        if !normalize_registry_host(k).eq_ignore_ascii_case(target) {
            continue;
        }
        if let (Some(u), Some(p)) = (
            entry.get("username").and_then(|v| v.as_str()),
            entry.get("password").and_then(|v| v.as_str()),
        ) {
            if !u.is_empty() && !p.is_empty() {
                return Some((u.to_string(), p.to_string()));
            }
        }
        if let Some(b64) = entry.get("auth").and_then(|v| v.as_str()) {
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) {
                if let Ok(s) = String::from_utf8(raw) {
                    if let Some((u, p)) = s.split_once(':') {
                        if !u.is_empty() && !p.is_empty() {
                            return Some((u.to_string(), p.to_string()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn nai_config_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(dir) = std::env::var("NAI_DATA_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed).join("config.json");
            if p.is_file() {
                paths.push(p);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".nai/config.json");
        if p.is_file() && !paths.contains(&p) {
            paths.push(p);
        }
    }
    paths
}

fn load_nai_config_auth_from_paths(paths: &[PathBuf], registry: &str) -> Option<(String, String)> {
    for nai_cfg in paths {
        if let Ok(text) = std::fs::read_to_string(nai_cfg) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(auths) = val.get("auths").and_then(|v| v.as_object()) {
                    if let Some(creds) = lookup_auth_object(auths, registry) {
                        return Some(creds);
                    }
                }
                if let Some(regs) = val.get("registries").and_then(|v| v.as_object()) {
                    if let Some(creds) = lookup_auth_object(regs, registry) {
                        return Some(creds);
                    }
                }
            }
        }
    }
    None
}

fn parse_credential_json(bytes: &[u8]) -> Option<(String, String)> {
    let v = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let user = v
        .get("username")
        .or_else(|| v.get("Username"))
        .and_then(|x| x.as_str())?;
    let pass = v
        .get("password")
        .or_else(|| v.get("Secret"))
        .and_then(|x| x.as_str())?;
    if !user.is_empty() && !pass.is_empty() {
        Some((user.to_string(), pass.to_string()))
    } else {
        None
    }
}

async fn run_docker_credential_helper(
    helper_suffix: &str,
    query_key: &str,
    timeout: Duration,
) -> Option<(String, String)> {
    if helper_suffix.is_empty() {
        return None;
    }
    let helper = format!("docker-credential-{helper_suffix}");
    let mut child = tokio::process::Command::new(&helper)
        .arg("get")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(query_key.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_credential_json(&out.stdout)
}

/// Run an external credential command configured via `NAI_REGISTRY_CREDENTIAL_PROCESS`.
///
/// Contract:
/// - `NAI_REGISTRY_HOST` env var is set to `registry`.
/// - `registry` is also written to stdin with no trailing newline (matching `docker-credential-* get`);
///   shell commands should prefer `$NAI_REGISTRY_HOST` or `cat`.
/// - Stdout must be JSON `{"username":"...","password":"..."}` or `{"Username":"...","Secret":"..."}`.
async fn run_credential_process(
    cmd: &str,
    registry: &str,
    timeout: Duration,
) -> Option<(String, String)> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut child = tokio::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(trimmed)
        .env("NAI_REGISTRY_HOST", registry)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(registry.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_credential_json(&out.stdout)
}

async fn load_nai_or_docker_basic_auth(registry: &str) -> Option<(String, String)> {
    // 1. Environment override
    if let (Ok(u), Ok(p)) = (
        std::env::var("NAI_REGISTRY_USER"),
        std::env::var("NAI_REGISTRY_PASS"),
    ) {
        if !u.is_empty() && !p.is_empty() {
            return Some((u, p));
        }
    }
    // 2. $NAI_DATA_DIR/config.json and ~/.nai/config.json (`auths` written by nai-cli/nai-oci, or legacy `registries`)
    let nai_paths = nai_config_paths();
    if let Some(creds) = load_nai_config_auth_from_paths(&nai_paths, registry) {
        return Some(creds);
    }
    // 3. $DOCKER_CONFIG/config.json or ~/.docker/config.json (inline auths, per-host credHelpers, or credsStore)
    if let Some(dpath) = docker_config_path() {
        if let Ok(text) = std::fs::read_to_string(dpath) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(auths) = val.get("auths").and_then(|v| v.as_object()) {
                    if let Some(creds) = lookup_auth_object(auths, registry) {
                        return Some(creds);
                    }
                }
                if let Some(helpers) = val.get("credHelpers").and_then(|v| v.as_object()) {
                    let target = normalize_registry_host(registry);
                    for (k, v) in helpers {
                        if normalize_registry_host(k).eq_ignore_ascii_case(target) {
                            if let Some(suffix) = v.as_str() {
                                if let Some(creds) = run_docker_credential_helper(
                                    suffix,
                                    k,
                                    CREDENTIAL_HELPER_TIMEOUT,
                                )
                                .await
                                {
                                    return Some(creds);
                                }
                                if k != registry {
                                    if let Some(creds) = run_docker_credential_helper(
                                        suffix,
                                        registry,
                                        CREDENTIAL_HELPER_TIMEOUT,
                                    )
                                    .await
                                    {
                                        return Some(creds);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(store) = val.get("credsStore").and_then(|v| v.as_str()) {
                    if let Some(creds) =
                        run_docker_credential_helper(store, registry, CREDENTIAL_HELPER_TIMEOUT)
                            .await
                    {
                        return Some(creds);
                    }
                }
            }
        }
    }
    // 4. Generic external credential process (outputs JSON {"username":"...","password":"..."} or {"Username":"...","Secret":"..."})
    if let Ok(cmd) = std::env::var("NAI_REGISTRY_CREDENTIAL_PROCESS") {
        if let Some(creds) = run_credential_process(&cmd, registry, CREDENTIAL_HELPER_TIMEOUT).await
        {
            return Some(creds);
        }
    }
    None
}

fn sanitize_registry_filename(registry: &str) -> String {
    registry
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn write_registry_cred_file(
    cache_dir: &std::path::Path,
    registry: &str,
    auth: &(String, String),
) -> Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    std::fs::create_dir_all(cache_dir)?;
    let safe_reg = sanitize_registry_filename(registry);
    let cred_path = cache_dir.join(format!(".registry-cred-{safe_reg}.json"));
    let tmp_path = cache_dir.join(format!(
        ".registry-cred-{safe_reg}.{}.{}.tmp",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", auth.0, auth.1));
    let payload = serde_json::json!({
        "auths": {
            registry: {
                "auth": b64,
                "username": auth.0,
                "password": auth.1
            }
        }
    });
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)?;
    f.write_all(&serde_json::to_vec(&payload)?)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp_path, &cred_path)?;
    Ok(cred_path)
}

async fn exchange_bearer_token(
    client: &Client,
    www_auth: &str,
    basic_auth: Option<&(String, String)>,
) -> Result<String> {
    let (realm, params) = parse_bearer_challenge(www_auth)
        .ok_or_else(|| anyhow!("invalid WWW-Authenticate Bearer header: {www_auth}"))?;
    let url = Url::parse(&realm).with_context(|| format!("invalid Bearer realm URL: {realm}"))?;
    let mut req = client.get(url).query(&params);
    if let Some((u, p)) = basic_auth {
        req = req.basic_auth(u, Some(p));
    }
    let resp = req.send().await.context("Bearer token request failed")?;
    if !resp.status().is_success() {
        bail!("Bearer token endpoint returned {}", resp.status());
    }
    let body: serde_json::Value = resp.json().await.context("parse Bearer token JSON")?;
    body.get("token")
        .or_else(|| body.get("access_token"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Bearer token JSON missing `token`"))
}

pub(crate) struct ResolvedOciManifest {
    pub(crate) blobs: Vec<ResolvedBlob>,
    pub(crate) hints: crate::StorageHints,
    pub(crate) auth_header: Option<String>,
    pub(crate) basic_auth: Option<(String, String)>,
}

struct DirectOciBlobSpec {
    registry: String,
    blob_url: String,
    digest: String,
    blob_size: u64,
}

/// Parse a pre-resolved direct OCI blob URI:
/// `oci[+http]://<registry>/<repo>/blobs/<sha256:64hex>?size=<bytes>`
/// allowing `nai-storaged` to open `RegistryFsV2` with zero OCI manifest HTTP requests.
fn parse_direct_oci_blob_uri(reference_uri: &str) -> Option<DirectOciBlobSpec> {
    let raw = reference_uri.trim();
    let (force_http, stripped) = if let Some(r) = raw.strip_prefix("oci+http://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("oci://") {
        (false, r)
    } else {
        return None;
    };
    let (path_part, query) = stripped.split_once('?')?;
    let (prefix, digest) = path_part.rsplit_once("/blobs/")?;
    if !digest.starts_with("sha256:") || digest.len() != 71 {
        return None;
    }
    let (registry, repo) = prefix.split_once('/')?;
    if registry.is_empty() || repo.is_empty() {
        return None;
    }
    let mut blob_size: Option<u64> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "size" {
                blob_size = v.parse::<u64>().ok().filter(|&s| s > 0);
            }
        }
    }
    let blob_size = blob_size?;
    let host_only = registry.split(':').next().unwrap_or(registry);
    let scheme = if force_http || matches!(host_only, "127.0.0.1" | "localhost" | "::1") {
        "http"
    } else {
        "https"
    };
    let blob_url = format!("{scheme}://{registry}/v2/{repo}/blobs/{digest}");
    Some(DirectOciBlobSpec {
        registry: registry.to_string(),
        blob_url,
        digest: digest.to_string(),
        blob_size,
    })
}

pub(crate) fn is_direct_oci_blob_uri(s: &str) -> bool {
    parse_direct_oci_blob_uri(s).is_some()
}

pub(crate) async fn resolve_oci_manifest(reference_uri: &str) -> Result<ResolvedOciManifest> {
    if let Some(direct) = parse_direct_oci_blob_uri(reference_uri) {
        let auth = load_nai_or_docker_basic_auth(&direct.registry).await;
        return Ok(ResolvedOciManifest {
            blobs: vec![ResolvedBlob {
                blob_url: direct.blob_url,
                digest: direct.digest,
                blob_size: direct.blob_size,
            }],
            hints: crate::StorageHints::default(),
            auth_header: None,
            basic_auth: auth,
        });
    }
    let raw = reference_uri.trim();
    let (force_http, stripped) = if let Some(r) = raw.strip_prefix("oci+http://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("oci://") {
        (false, r)
    } else {
        bail!("unsupported OCI URI `{raw}` (expected oci:// or oci+http://)");
    };

    let (registry, repo_and_ref) = stripped
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid OCI reference `{raw}`: missing repository"))?;
    let (repo, reference) = if let Some((r, d)) = repo_and_ref.split_once('@') {
        (r, d)
    } else if let Some((r, t)) = repo_and_ref.rsplit_once(':') {
        (r, t)
    } else {
        (repo_and_ref, "latest")
    };

    let host_only = registry.split(':').next().unwrap_or(registry);
    let scheme = if force_http || matches!(host_only, "127.0.0.1" | "localhost" | "::1") {
        "http"
    } else {
        "https"
    };
    let auth = load_nai_or_docker_basic_auth(registry).await;
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("build manifest HTTP client")?;
    let manifest_url = Url::parse(&format!(
        "{scheme}://{registry}/v2/{repo}/manifests/{reference}"
    ))
    .with_context(|| format!("invalid manifest URL for `{raw}`"))?;

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static(OCI_MANIFEST_ACCEPT));
    let mut auth_header: Option<String> = None;
    let mut resp = client
        .get(manifest_url.clone())
        .headers(headers.clone())
        .send()
        .await?;

    if resp.status() == StatusCode::UNAUTHORIZED {
        if let Some(www) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
        {
            let token = exchange_bearer_token(&client, www, auth.as_ref()).await?;
            let bearer = format!("Bearer {token}");
            headers.insert(AUTHORIZATION, HeaderValue::from_str(&bearer)?);
            auth_header = Some(bearer);
            resp = client
                .get(manifest_url.clone())
                .headers(headers)
                .send()
                .await?;
        }
    }
    if !resp.status().is_success() {
        bail!("GET {manifest_url} returned {}", resp.status());
    }

    let manifest: serde_json::Value = resp.json().await.context("parse OCI manifest")?;
    let blob_base_url = manifest_url.join(&format!("/v2/{repo}/blobs"))?.to_string();
    let hints = crate::parse_storage_hints_from_oci_manifest(&manifest, Some(&blob_base_url));

    let all_layers = manifest
        .get("layers")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| anyhow!("OCI manifest has no layers"))?;

    // Exclude auxiliary raw disks (`aux.img`), detached kernel layers (`kernelcache.im4p`), and
    // Startup Manifest JSON metadata blobs.
    let non_aux: Vec<&serde_json::Value> = all_layers
        .iter()
        .filter(|l| {
            let mt = l.get("mediaType").and_then(|v| v.as_str());
            let role = l
                .get("annotations")
                .and_then(|a| a.get("io.nai.layer.role"))
                .and_then(|v| v.as_str());
            mt != Some(NAI_AUX_DISK_MEDIA_TYPE)
                && mt != Some(NAI_KERNEL_MEDIA_TYPE)
                && mt != Some(crate::NAI_STARTUP_MANIFEST_MEDIA_TYPE)
                && !matches!(role, Some("aux-disk" | "kernel" | "startup-manifest"))
        })
        .collect();
    let typed_obd: Vec<&serde_json::Value> = non_aux
        .iter()
        .copied()
        .filter(|l| {
            matches!(
                l.get("mediaType").and_then(|v| v.as_str()),
                Some(
                    NAI_LAYER_MEDIA_TYPE
                        | NAI_LZ4_LAYER_MEDIA_TYPE
                        | NAI_RAW_LAYER_MEDIA_TYPE
                        | "application/vnd.nai.overlaybd.layer.v1"
                )
            ) || l
                .pointer("/annotations/io.nai.layer.role")
                .and_then(|v| v.as_str())
                == Some("overlaybd")
        })
        .collect();
    let candidates = if !typed_obd.is_empty() {
        typed_obd
    } else {
        non_aux
    };
    ensure!(
        !candidates.is_empty(),
        "OCI manifest `{raw}` contains no OverlayBD layers"
    );

    let mut blobs = Vec::with_capacity(candidates.len());
    for layer in candidates {
        let digest = layer
            .get("digest")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("OCI layer missing digest"))?
            .to_string();
        let blob_size = layer
            .get("size")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow!("OCI layer missing size"))?;
        let blob_url = manifest_url
            .join(&format!("/v2/{repo}/blobs/{digest}"))?
            .to_string();
        blobs.push(ResolvedBlob {
            blob_url,
            digest,
            blob_size,
        });
    }

    Ok(ResolvedOciManifest {
        blobs,
        hints,
        auth_header,
        basic_auth: auth,
    })
}

struct ReadOnlyRemoteFile(Arc<dyn VirtualFile>);

#[async_trait]
impl VirtualFile for ReadOnlyRemoteFile {
    async fn read_at(&self, offset: u64, len: usize) -> Result<bytes::Bytes> {
        self.0.read_at(offset, len).await
    }

    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        self.0.read_at_into(offset, dst).await
    }

    async fn write_at(&self, _offset: u64, _data: &[u8]) -> Result<usize> {
        bail!("remote OCI blob is read-only")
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

struct RegistryBlobSource {
    registry_fs: Arc<RegistryFsV2>,
    blob_url: String,
    blob_size: u64,
}

#[async_trait]
impl CachedFsSource for RegistryBlobSource {
    async fn open(&self, _pathname: &str, _flags: u32, _mode: u32) -> Result<Arc<dyn VirtualFile>> {
        let inner = self
            .registry_fs
            .open_with_size_hint(&self.blob_url, Some(self.blob_size));
        Ok(Arc::new(ReadOnlyRemoteFile(inner)))
    }
}

pub(crate) async fn open_lazy_oci_layers_with_pool_and_hints(
    cfg: LazyOciConfig,
    shared_pool: Option<&::overlaybd::backend::cache::FileCacheBackend>,
    device_key: Option<&str>,
) -> Result<(
    Vec<crate::lazy_remote::OpenedRemoteLayer>,
    crate::StorageHints,
    Option<String>,
)> {
    let resolved_manifest = resolve_oci_manifest(&cfg.reference).await?;
    open_lazy_oci_layers_from_resolved(resolved_manifest, cfg, shared_pool, device_key).await
}

pub(crate) async fn open_lazy_oci_layers_from_resolved(
    resolved_manifest: ResolvedOciManifest,
    cfg: LazyOciConfig,
    shared_pool: Option<&::overlaybd::backend::cache::FileCacheBackend>,
    device_key: Option<&str>,
) -> Result<(
    Vec<crate::lazy_remote::OpenedRemoteLayer>,
    crate::StorageHints,
    Option<String>,
)> {
    let hints = resolved_manifest.hints;
    let auth_header = resolved_manifest.auth_header;
    let resolved_blobs = resolved_manifest.blobs;
    let resolved_basic_auth = resolved_manifest.basic_auth;
    let stripped = cfg
        .reference
        .trim()
        .strip_prefix("oci+http://")
        .or_else(|| cfg.reference.trim().strip_prefix("oci://"))
        .unwrap_or(cfg.reference.trim());
    let registry = stripped.split('/').next().unwrap_or("");
    let credential = if let Some(auth) = resolved_basic_auth {
        let cred_path = write_registry_cred_file(&cfg.cache_dir, registry, &auth)?;
        CredentialConfig {
            mode: "file".to_string(),
            path: cred_path.to_string_lossy().into_owned(),
            ..Default::default()
        }
    } else if let Some(path) = docker_config_path() {
        CredentialConfig {
            mode: "file".to_string(),
            path: path.to_string_lossy().into_owned(),
            ..Default::default()
        }
    } else {
        CredentialConfig::default()
    };
    let registry_fs = Arc::new(RegistryFsV2::with_options(RegistryFsV2Options {
        credential,
        ..Default::default()
    })?);

    let mut opened_layers = Vec::with_capacity(resolved_blobs.len());
    for resolved in resolved_blobs {
        let source: Arc<dyn CachedFsSource> = Arc::new(RegistryBlobSource {
            registry_fs: Arc::clone(&registry_fs),
            blob_url: resolved.blob_url,
            blob_size: resolved.blob_size,
        });
        // Keying CachedFs by the resolved `sha256:...` digest isolates mutable tags automatically.
        let opened = match shared_pool {
            Some(pool) => {
                crate::lazy_remote::open_cached_switch_layer_in_pool(
                    source,
                    pool,
                    &resolved.digest,
                    Some(resolved.digest.clone()),
                    device_key,
                )
                .await?
            }
            None => {
                let block_size = cfg.block_size_override.unwrap_or_else(|| {
                    crate::resolve_effective_block_size(
                        hints.block_size,
                        crate::lazy_remote::lazy_cache_block_size(),
                    )
                });
                let layer_cache_dir = cfg.cache_dir.join(format!(
                    "{}-bs{}",
                    resolved.digest.replace(':', "_"),
                    block_size
                ));
                let pool = ::overlaybd::backend::cache::FileCacheBackend::with_options(
                    ::overlaybd::backend::cache::FileCacheBackendOptions {
                        cache_dir: layer_cache_dir,
                        block_size,
                        ..Default::default()
                    },
                )
                .await?;
                crate::lazy_remote::open_cached_switch_layer_in_pool(
                    source,
                    &pool,
                    &resolved.digest,
                    Some(resolved.digest.clone()),
                    device_key,
                )
                .await?
            }
        };
        opened_layers.push(opened);
    }
    Ok((opened_layers, hints, auth_header))
}

pub(crate) async fn open_lazy_oci_layers_with_pool(
    cfg: LazyOciConfig,
    shared_pool: Option<&::overlaybd::backend::cache::FileCacheBackend>,
    device_key: Option<&str>,
) -> Result<Vec<crate::lazy_remote::OpenedRemoteLayer>> {
    let (layers, _, _) =
        open_lazy_oci_layers_with_pool_and_hints(cfg, shared_pool, device_key).await?;
    Ok(layers)
}

pub(crate) async fn open_lazy_oci_layers(
    cfg: LazyOciConfig,
) -> Result<(Vec<Arc<dyn VirtualFile>>, Vec<Arc<CachedFile>>)> {
    let layers = open_lazy_oci_layers_with_pool(cfg, None, None).await?;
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::thread;

    #[test]
    fn lazy_oci_registryfs_cachedfs_digest_isolation_and_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 2 * 1024 * 1024u64;

        let make_obd = |name: &str, fill: u8| -> Vec<u8> {
            let p = tmp.path().join(name);
            let u = tmp.path().join(format!("u-{name}"));
            let d = OverlayBdBackend::create_and_open(&u, &[], vsize, 512, "zstd", None).unwrap();
            d.write_at(0, &vec![fill; 32 * 1024]).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&p).unwrap();
            std::fs::read(&p).unwrap()
        };
        let blob1 = make_obd("b1.obd", 0x5A);
        let blob2 = make_obd("b2.obd", 0xA5);

        let active_digest = Arc::new(Mutex::new("sha256:1111111111111111".to_string()));
        let active_blob = Arc::new(Mutex::new(blob1.clone()));
        let extra_layers = Arc::new(Mutex::new(String::new()));
        let redirects = Arc::new(AtomicUsize::new(0));
        let range_reqs = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ad_c, ab_c, ex_c, rd_c, rq_c) = (
            Arc::clone(&active_digest),
            Arc::clone(&active_blob),
            Arc::clone(&extra_layers),
            Arc::clone(&redirects),
            Arc::clone(&range_reqs),
        );

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (ad, ab, ex, rd, rq) = (
                    Arc::clone(&ad_c),
                    Arc::clone(&ab_c),
                    Arc::clone(&ex_c),
                    Arc::clone(&rd_c),
                    Arc::clone(&rq_c),
                );
                thread::spawn(move || {
                    let mut s = stream;
                    let mut b = [0u8; 2048];
                    let Ok(n) = s.read(&mut b) else { return };
                    let req = String::from_utf8_lossy(&b[..n]);
                    let mut first = req.lines().next().unwrap_or("").split_whitespace();
                    let method = first.next().unwrap_or("");
                    let path = first.next().unwrap_or("");
                    let authed = req
                        .to_ascii_lowercase()
                        .contains("authorization: bearer tok1");

                    if path.starts_with("/tok") {
                        let body = r#"{"token":"tok1","expires_in":300}"#;
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                    } else if path.starts_with("/v2/org/img/manifests/") {
                        if !authed {
                            // Includes comma inside quoted scope to test parse_bearer_challenge!
                            let _ = write!(
                                s,
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://127.0.0.1:{port}/tok\",service=\"reg\",scope=\"repository:org/img:pull,push\"\r\nContent-Length: 0\r\n\r\n"
                            );
                            return;
                        }
                        let dig = ad.lock().unwrap().clone();
                        let sz = ab.lock().unwrap().len();
                        let extra = ex.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"layers":[{{"mediaType":"{}","digest":"{}","size":{}}}{}]}}"#,
                            NAI_LAYER_MEDIA_TYPE, dig, sz, extra
                        );
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                    } else if path.starts_with("/v2/org/img/blobs/") {
                        if !authed {
                            let _ = write!(
                                s,
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://127.0.0.1:{port}/tok\",service=\"reg\",scope=\"repository:org/img:pull\"\r\nContent-Length: 0\r\n\r\n"
                            );
                            return;
                        }
                        rd.fetch_add(1, Ordering::Relaxed);
                        let _ = write!(
                            s,
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/blob\r\nContent-Length: 0\r\n\r\n"
                        );
                    } else if path == "/blob" {
                        let blob = ab.lock().unwrap().clone();
                        if method == "HEAD" {
                            let _ = write!(
                                s,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
                                blob.len()
                            );
                            return;
                        }
                        rq.fetch_add(1, Ordering::Relaxed);
                        let rng = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                            .unwrap();
                        let (_, se) = rng.split_once("bytes=").unwrap();
                        let (st, en) = se.trim().split_once('-').unwrap();
                        let st: usize = st.parse().unwrap();
                        let en: usize = en.parse::<usize>().unwrap().min(blob.len() - 1);
                        let slice = &blob[st..=en];
                        let _ = write!(
                            s,
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n",
                            st,
                            st + slice.len() - 1,
                            blob.len(),
                            slice.len()
                        );
                        let _ = s.write_all(slice);
                    }
                });
            }
        });

        let cache_dir = tmp.path().join("cache");
        let cfg = LazyOciConfig::new(
            format!("oci+http://127.0.0.1:{port}/org/img:latest"),
            &cache_dir,
        );

        // 1. Cold open + auxiliary disk ignored + delta export + restack guard.
        *extra_layers.lock().unwrap() = format!(
            r#",{{"mediaType":"{}","digest":"sha256:aux","size":4096}}"#,
            NAI_AUX_DISK_MEDIA_TYPE
        );
        let upper1 = tmp.path().join("upper1");
        {
            let disk =
                OverlayBdBackend::open_oci(cfg.clone(), Some(&upper1), false, 512, None).unwrap();
            let mut out = vec![0u8; 32 * 1024];
            disk.read_at(0, &mut out).unwrap();
            assert!(out.iter().all(|&x| x == 0x5A));

            disk.write_at(4096, &[0xCC; 4096]).unwrap();
            disk.flush().unwrap();
            let delta = tmp.path().join("delta.obd");
            disk.export_snapshot_layer(&delta).unwrap();
            assert!(delta.metadata().unwrap().len() > 0);
            let restack_layer = tmp.path().join("restack.obd");
            let sealed = disk.seal_and_restack(&restack_layer, Some("zstd")).unwrap();
            assert!(matches!(sealed, crate::SealResult::Sealed { .. }));
            assert!(restack_layer.exists());
            assert_eq!(disk.lower_layers().len(), 2);
            // Verify reads after restack preserve base (0x5A), sealed step (0xCC), and new writes (0xDD).
            disk.write_at(8192, &[0xDD; 4096]).unwrap();
            let mut verify = vec![0u8; 16 * 1024];
            disk.read_at(0, &mut verify).unwrap();
            assert!(verify[..4096].iter().all(|&x| x == 0x5A));
            assert!(verify[4096..8192].iter().all(|&x| x == 0xCC));
            assert!(verify[8192..12288].iter().all(|&x| x == 0xDD));
            assert!(verify[12288..16384].iter().all(|&x| x == 0x5A));
        }
        let after_cold = range_reqs.load(Ordering::Relaxed);
        assert!(after_cold >= 1);

        // 2. Warm reopen of same digest -> 0 new Range requests.
        {
            let disk = OverlayBdBackend::open_oci(cfg.clone(), None, true, 512, None).unwrap();
            let mut out = vec![0u8; 32 * 1024];
            disk.read_at(0, &mut out).unwrap();
            assert!(out.iter().all(|&x| x == 0x5A));
            assert_eq!(range_reqs.load(Ordering::Relaxed), after_cold);
        }

        // 3. Retag `:latest` to a DIFFERENT digest -> isolated cache entry serves new data!
        *active_digest.lock().unwrap() = "sha256:2222222222222222".to_string();
        *active_blob.lock().unwrap() = blob2;
        {
            let disk = OverlayBdBackend::open_oci(cfg.clone(), None, true, 512, None).unwrap();
            let mut out = vec![0u8; 32 * 1024];
            disk.read_at(0, &mut out).unwrap();
            assert!(out.iter().all(|&x| x == 0xA5));
        }

        // 4. Multi-layer OverlayBD manifest stacks layers bottom-to-top lazily (failing if a layer is invalid).
        *extra_layers.lock().unwrap() = format!(
            r#",{{"mediaType":"{}","digest":"sha256:delta2","size":1024}}"#,
            NAI_LZ4_LAYER_MEDIA_TYPE
        );
        assert!(OverlayBdBackend::open_oci(cfg, None, true, 512, None).is_err());
    }

    #[test]
    fn lookup_auth_object_supports_auths_and_registries_formats() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t");
        let val: serde_json::Value = serde_json::json!({
            "auths": {
                "https://registry.example.com/v2/": { "auth": b64 },
                "plain.example.com": { "username": "bob", "password": "pw" }
            }
        });
        let auths = val.get("auths").unwrap().as_object().unwrap();
        assert_eq!(
            lookup_auth_object(auths, "registry.example.com"),
            Some(("alice".to_string(), "s3cr3t".to_string()))
        );
        assert_eq!(
            lookup_auth_object(auths, "plain.example.com"),
            Some(("bob".to_string(), "pw".to_string()))
        );
        assert_eq!(lookup_auth_object(auths, "other.example.com"), None);
    }

    #[test]
    fn nai_config_precedence_and_auths_vs_registries() {
        let tmp = tempfile::tempdir().unwrap();
        let data_cfg = tmp.path().join("data-config.json");
        let home_cfg = tmp.path().join("home-config.json");
        std::fs::write(
            &data_cfg,
            serde_json::json!({
                "auths": { "Reg.Example.IO": { "username": "data-user", "password": "p1" } }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            &home_cfg,
            serde_json::json!({
                "auths": { "reg.example.io": { "username": "home-user", "password": "p2" } },
                "registries": { "legacy.example.io": { "username": "leg", "password": "p3" } }
            })
            .to_string(),
        )
        .unwrap();

        // $NAI_DATA_DIR/config.json takes precedence over ~/.nai/config.json (case-insensitive host).
        assert_eq!(
            load_nai_config_auth_from_paths(
                &[data_cfg.clone(), home_cfg.clone()],
                "reg.example.io"
            ),
            Some(("data-user".to_string(), "p1".to_string()))
        );
        // Falls back to legacy `registries` in ~/.nai/config.json.
        assert_eq!(
            load_nai_config_auth_from_paths(&[data_cfg, home_cfg], "legacy.example.io"),
            Some(("leg".to_string(), "p3".to_string()))
        );
    }

    #[tokio::test]
    async fn credential_process_parses_json_and_enforces_timeout() {
        let creds = run_credential_process(
            r#"printf '{"username":"%s","password":"tok"}' "$NAI_REGISTRY_HOST""#,
            "reg.example.io",
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            creds,
            Some(("reg.example.io".to_string(), "tok".to_string()))
        );

        let docker_creds = run_credential_process(
            r#"printf '{"Username":"u1","Secret":"p1"}'"#,
            "reg.example.io",
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(docker_creds, Some(("u1".to_string(), "p1".to_string())));

        assert_eq!(
            run_credential_process("exit 1", "reg.example.io", Duration::from_secs(5)).await,
            None
        );

        // Hung helper must time out and return None instead of stalling the runtime.
        assert_eq!(
            run_credential_process("sleep 5", "reg.example.io", Duration::from_millis(100)).await,
            None
        );
    }

    #[test]
    fn parse_direct_oci_blob_uri_parses_https_and_http_variants() {
        let dig = format!("sha256:{}", "b".repeat(64));
        let https_uri =
            format!("oci://registry.example.com/demo/nai-macos/blobs/{dig}?size=123456");
        let parsed = parse_direct_oci_blob_uri(&https_uri).expect("should parse https direct blob");
        assert_eq!(parsed.registry, "registry.example.com");
        assert_eq!(
            parsed.blob_url,
            format!("https://registry.example.com/v2/demo/nai-macos/blobs/{dig}")
        );
        assert_eq!(parsed.digest, dig);
        assert_eq!(parsed.blob_size, 123456);

        let http_uri = format!("oci+http://127.0.0.1:5000/org/app/blobs/{dig}?size=4096");
        let parsed_http =
            parse_direct_oci_blob_uri(&http_uri).expect("should parse http direct blob");
        assert_eq!(
            parsed_http.blob_url,
            format!("http://127.0.0.1:5000/v2/org/app/blobs/{dig}")
        );

        assert!(
            parse_direct_oci_blob_uri("oci://registry.example.com/demo/nai-macos:26.5").is_none()
        );
        assert!(parse_direct_oci_blob_uri(&format!(
            "oci://registry.example.com/demo/nai-macos/blobs/{dig}?size=0"
        ))
        .is_none());
    }
}
