//! Standard OCI Distribution v2 client for pushing and pulling layered OverlayBD images
//! (compatible with Docker Registry v2, Harbor, and GHCR).

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use futures_util::StreamExt;
use nai_protocol::{
    DiskBackendKind, ImageKind, ImageLineage, ImageRecord, ImageRuntimeConfig, LayerRef,
    MachineType, RootfsFsKind,
};
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    LOCATION, WWW_AUTHENTICATE,
};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const DOCKER_MANIFEST_MEDIA_TYPE: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const NAI_CONFIG_MEDIA_TYPE: &str = "application/vnd.nai.image.config.v1+json";
pub use nai_protocol::{NAI_LAYER_MEDIA_TYPE, NAI_LZ4_LAYER_MEDIA_TYPE, NAI_RAW_LAYER_MEDIA_TYPE};
mod encoding;
pub use encoding::{image_compression, LayerEncoding};
pub const NAI_AUX_DISK_MEDIA_TYPE: &str = "application/vnd.nai.aux-disk.v1+raw";
pub const NAI_KERNEL_MEDIA_TYPE: &str = "application/vnd.nai.kernel.kc.v1+raw";
pub const NAI_STARTUP_MANIFEST_MEDIA_TYPE: &str = "application/vnd.nai.startup-manifest.v1+json";
pub const NAI_ANNOTATION_STORAGE_BLOCK_SIZE: &str = "org.naios.storage.block-size";
pub const NAI_ANNOTATION_STORAGE_PREFETCH: &str = "org.naios.storage.prefetch";
pub const NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST: &str =
    "org.naios.storage.startup-manifest.digest";
pub const NAI_ANNOTATION_OS_VERSION: &str = "org.naios.os.version";
pub const NAI_ANNOTATION_OS_BUILD: &str = "org.naios.os.build";
pub const NAI_ANNOTATION_DYLD_UUID: &str = "org.naios.dyld.uuid";
pub const NAI_ANNOTATION_VARIANT: &str = "org.naios.variant";
pub const NAI_ANNOTATION_KERNEL_TYPE: &str = "org.naios.kernel.type";
pub const NAI_ANNOTATION_KERNEL_DIGEST: &str = "org.naios.kernel.digest";

const UPLOAD_CHUNK_BYTES: usize = 16 * 1024 * 1024; // 16 MiB (resilient over office Wi-Fi/VPN)

/// Maximum number of layers downloaded in parallel during a pull.
const PULL_CONCURRENCY: usize = 4;
/// Maximum number of layers uploaded/copied in parallel during a push.
const PUSH_CONCURRENCY: usize = 3;
/// Minimum interval between per-layer progress updates emitted to the sink.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Lifecycle state of a single OCI layer transfer (mirrors Docker's per-layer bars).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LayerPhase {
    Waiting,
    Hashing,
    Downloading,
    Uploading,
    Cached,
    Lazy,
    Done,
    Failed,
}

impl LayerPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Hashing => "hashing",
            Self::Downloading => "downloading",
            Self::Uploading => "uploading",
            Self::Cached => "cached",
            Self::Lazy => "lazy",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

/// Progress snapshot for one layer, delivered to a [`ProgressSink`].
#[derive(Clone, Debug)]
pub struct LayerProgress {
    /// Position in the manifest layer order (0-based).
    pub index: usize,
    /// Layer display label (e.g. `aux.img`, `layer-0.obd`).
    pub label: String,
    pub digest: Option<String>,
    pub phase: LayerPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Callback invoked for per-layer transfer progress. Must be cheap and non-blocking;
/// callers should throttle at the sink level if needed.
pub type ProgressSink = std::sync::Arc<dyn Fn(LayerProgress) + Send + Sync>;

/// Emit one [`LayerProgress`] event when a sink is attached.
pub fn emit_layer(
    sink: Option<&ProgressSink>,
    index: usize,
    label: &str,
    digest: Option<&str>,
    phase: LayerPhase,
    bytes_done: u64,
    bytes_total: u64,
) {
    if let Some(sink) = sink {
        sink(LayerProgress {
            index,
            label: label.to_string(),
            digest: digest.map(str::to_string),
            phase,
            bytes_done,
            bytes_total,
        });
    }
}

pub const DEFAULT_PUBLIC_REGISTRY: &str = "ghcr.io";
pub const DEFAULT_PUBLIC_NAMESPACE: &str = "nai-vm";

/// Saved remote cluster connection profile stored in `<data_dir>/config.json` (mode `0600`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterContext {
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc: Option<String>,
}

/// Persistent OCI registry & remote cluster configuration loaded from `<data_dir>/config.json`
/// (takes precedence over Docker's `$DOCKER_CONFIG/config.json` and `daemon.json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NaiRegistryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_namespace: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "registry-mirrors"
    )]
    pub registry_mirrors: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub auths: BTreeMap<String, AuthEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_cluster: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clusters: BTreeMap<String, ClusterContext>,
    /// Preserve unknown top-level keys across config updates for forward compatibility.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuthEntry {
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl AuthEntry {
    fn to_registry_auth(&self) -> Option<RegistryAuth> {
        if let (Some(u), Some(p)) = (&self.username, &self.password) {
            if !u.is_empty() && !p.is_empty() {
                return Some(RegistryAuth {
                    username: u.clone(),
                    password: p.clone(),
                });
            }
        }
        if let Some(b64) = &self.auth {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) {
                if let Ok(s) = String::from_utf8(decoded) {
                    if let Some((u, p)) = s.split_once(':') {
                        return Some(RegistryAuth {
                            username: u.to_string(),
                            password: p.to_string(),
                        });
                    }
                }
            }
        }
        None
    }
}

/// Load `<data_dir>/config.json` if present (missing file returns defaults).
pub fn load_nai_config(data_dir: &Path) -> NaiRegistryConfig {
    let path = data_dir.join("config.json");
    let Ok(text) = std::fs::read_to_string(path) else {
        return NaiRegistryConfig::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Atomically persist `<data_dir>/config.json` with `0600` permissions on Unix.
pub fn save_nai_config(data_dir: &Path, cfg: &NaiRegistryConfig) -> Result<()> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("create data dir {}", data_dir.display()))?;
    let path = data_dir.join("config.json");
    let tmp = data_dir.join(format!("config.json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(cfg)?;
    std::fs::write(&tmp, &bytes).with_context(|| format!("write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, &path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginResult {
    pub registry: String,
    pub username: String,
    pub verified: bool,
    pub config_path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogoutResult {
    pub registry: String,
    pub removed: bool,
    pub config_path: PathBuf,
}

/// Verify credentials against `<scheme>://<host>/v2/` (supports Anonymous 200, Basic, and Bearer).
pub async fn verify_registry_auth(scheme: &str, host: &str, auth: &RegistryAuth) -> Result<()> {
    let http = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .build()
        .context("build reqwest client")?;
    let ping_url = format!("{scheme}://{host}/v2/");

    let resp = http
        .get(&ping_url)
        .send()
        .await
        .with_context(|| format!("connect to registry {ping_url}"))?;

    if resp.status().is_success() {
        return Ok(());
    }

    if resp.status() != StatusCode::UNAUTHORIZED {
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("registry {host} rejected login probe ({st}): {body}");
    }

    let www = resp
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if let Some(ref hdr) = www {
        if let Some(params) = parse_bearer_challenge(hdr) {
            let realm = params
                .get("realm")
                .ok_or_else(|| anyhow!("missing realm in WWW-Authenticate"))?;
            let mut query = Vec::new();
            if let Some(svc) = params.get("service") {
                query.push(("service", svc.clone()));
            }
            if let Some(scope) = params.get("scope") {
                query.push(("scope", scope.clone()));
            }
            let tok_resp = http
                .get(realm)
                .query(&query)
                .header(AUTHORIZATION, auth.basic_header())
                .send()
                .await
                .with_context(|| format!("request OCI bearer token from {realm}"))?;
            if !tok_resp.status().is_success() {
                let st = tok_resp.status();
                let body = tok_resp.text().await.unwrap_or_default();
                bail!("authentication failed for {host} ({st}): {body}");
            }
            let val: Value = tok_resp
                .json()
                .await
                .context("parse OCI token JSON response")?;
            let tok = val
                .get("token")
                .or_else(|| val.get("access_token"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("OCI token response missing 'token' field"))?;
            let retry = http
                .get(&ping_url)
                .header(AUTHORIZATION, format!("Bearer {tok}"))
                .send()
                .await
                .with_context(|| format!("verify bearer token at {ping_url}"))?;
            if !retry.status().is_success() {
                let st = retry.status();
                let body = retry.text().await.unwrap_or_default();
                bail!("registry {host} rejected bearer token ({st}): {body}");
            }
            return Ok(());
        }
    }

    // Fallback: HTTP Basic auth directly on /v2/
    let retry = http
        .get(&ping_url)
        .header(AUTHORIZATION, auth.basic_header())
        .send()
        .await
        .with_context(|| format!("verify basic credentials at {ping_url}"))?;
    if !retry.status().is_success() {
        let st = retry.status();
        let body = retry.text().await.unwrap_or_default();
        bail!("authentication failed for {host} ({st}): {body}");
    }
    Ok(())
}

/// Authenticate (unless `verify == false`) and persist credentials into `<data_dir>/config.json`.
pub async fn login(
    data_dir: &Path,
    registry: Option<&str>,
    username: &str,
    password: &str,
    verify: bool,
) -> Result<LoginResult> {
    if username.trim().is_empty() {
        bail!("username must not be empty");
    }
    if password.is_empty() {
        bail!("password must not be empty");
    }
    let mut cfg = load_nai_config(data_dir);
    let raw_reg = registry
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| resolve_default_registry(&cfg).0);
    let (scheme, host) = split_scheme_host(&raw_reg);
    let host = host.split('/').next().unwrap_or(&host).to_string();
    if host.is_empty() {
        bail!("invalid registry '{raw_reg}'");
    }

    let auth = RegistryAuth {
        username: username.to_string(),
        password: password.to_string(),
    };
    if verify {
        verify_registry_auth(&scheme, &host, &auth).await?;
    }

    let encoded = base64::engine::general_purpose::STANDARD
        .encode(format!("{}:{}", auth.username, auth.password));
    cfg.auths.insert(
        host.clone(),
        AuthEntry {
            auth: Some(encoded),
            username: None,
            password: None,
        },
    );
    save_nai_config(data_dir, &cfg)?;
    Ok(LoginResult {
        registry: host,
        username: auth.username,
        verified: verify,
        config_path: data_dir.join("config.json"),
    })
}

/// Remove saved credentials for a registry from `<data_dir>/config.json`.
pub fn logout(data_dir: &Path, registry: Option<&str>) -> Result<LogoutResult> {
    let mut cfg = load_nai_config(data_dir);
    let raw_reg = registry
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| resolve_default_registry(&cfg).0);
    let (_, host) = split_scheme_host(&raw_reg);
    let host = host.split('/').next().unwrap_or(&host).to_string();
    if host.is_empty() {
        bail!("invalid registry '{raw_reg}'");
    }

    let mut removed = false;
    for key in [
        host.clone(),
        format!("https://{host}"),
        format!("https://{host}/v1/"),
        format!("http://{host}"),
    ] {
        if cfg.auths.remove(&key).is_some() {
            removed = true;
        }
    }
    if removed {
        save_nai_config(data_dir, &cfg)?;
    }
    Ok(LogoutResult {
        registry: host,
        removed,
        config_path: data_dir.join("config.json"),
    })
}

fn load_docker_daemon_mirrors() -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".docker/daemon.json"));
    }
    candidates.push(PathBuf::from("/etc/docker/daemon.json"));
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(val) = serde_json::from_str::<Value>(&text) {
                if let Some(arr) = val.get("registry-mirrors").and_then(|v| v.as_array()) {
                    let mirrors: Vec<String> = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !mirrors.is_empty() {
                        return mirrors;
                    }
                }
            }
        }
    }
    Vec::new()
}

/// Resolve the effective default registry host and namespace for short image names.
/// Priority: `NAI_REGISTRY` / `NAI_REGISTRY_NAMESPACE` env > `<data_dir>/config.json` >
/// Docker `daemon.json` `registry-mirrors` > built-in public default (`ghcr.io` / `nai-vm`).
pub fn resolve_default_registry(nai_cfg: &NaiRegistryConfig) -> (String, String) {
    let registry = std::env::var("NAI_REGISTRY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            nai_cfg
                .default_registry
                .clone()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| nai_cfg.registry_mirrors.first().cloned())
        .or_else(|| load_docker_daemon_mirrors().into_iter().next())
        .unwrap_or_else(|| DEFAULT_PUBLIC_REGISTRY.to_string());

    let namespace = std::env::var("NAI_REGISTRY_NAMESPACE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            nai_cfg
                .default_namespace
                .clone()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_PUBLIC_NAMESPACE.to_string());

    (registry, namespace)
}

fn looks_like_registry_host(segment: &str) -> bool {
    segment.contains('.') || segment.contains(':') || segment == "localhost"
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRef {
    pub scheme: String,
    pub host: String,
    pub repo: String,
    pub reference: String,
}

impl ImageRef {
    /// Parse an OCI reference with Docker-style short-name expansion using `nai_cfg` > Docker defaults:
    /// - `registry.example.com/nai/naios:26.5-gui` (explicit host)
    /// - `nai/naios:26.5-gui` (expands with `<default_registry>/nai/naios:26.5-gui`)
    /// - `naios:26.5-gui` (expands with `<default_registry>/<default_namespace>/naios:26.5-gui`)
    pub fn parse_with_config(raw: &str, nai_cfg: &NaiRegistryConfig) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty OCI image reference");
        }
        let (explicit_scheme, rest) = if let Some(s) = trimmed.strip_prefix("https://") {
            (Some("https"), s)
        } else if let Some(s) = trimmed.strip_prefix("http://") {
            (Some("http"), s)
        } else if let Some(s) = trimmed.strip_prefix("oci://") {
            (Some("https"), s)
        } else if let Some(s) = trimmed.strip_prefix("oci+http://") {
            (Some("http"), s)
        } else {
            (None, trimmed)
        };

        let (scheme, host, path_and_ref) = if let Some(scheme_str) = explicit_scheme {
            let (h, p) = rest.split_once('/').ok_or_else(|| {
                anyhow!("OCI reference with scheme must include repository path: '{raw}'")
            })?;
            (scheme_str.to_string(), h.to_string(), p.to_string())
        } else if let Some((first, tail)) = rest.split_once('/') {
            if looks_like_registry_host(first) {
                ("https".to_string(), first.to_string(), tail.to_string())
            } else {
                let (default_reg, _) = resolve_default_registry(nai_cfg);
                let (s, h) = split_scheme_host(&default_reg);
                (s, h, rest.to_string())
            }
        } else {
            let (default_reg, default_ns) = resolve_default_registry(nai_cfg);
            let (s, h) = split_scheme_host(&default_reg);
            (s, h, format!("{default_ns}/{rest}"))
        };

        if host.is_empty() || path_and_ref.is_empty() {
            bail!("invalid OCI reference: '{raw}'");
        }
        let (repo, reference) = if let Some((r, d)) = path_and_ref.split_once('@') {
            (r.to_string(), d.to_string())
        } else if let Some((r, t)) = path_and_ref.rsplit_once(':') {
            (r.to_string(), t.to_string())
        } else {
            (path_and_ref, "latest".to_string())
        };
        if repo.is_empty() || reference.is_empty() {
            bail!("invalid OCI reference repo/tag: '{raw}'");
        }
        Ok(Self {
            scheme,
            host,
            repo,
            reference,
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn parse(raw: &str) -> Result<Self> {
        Self::parse_with_config(raw, &NaiRegistryConfig::default())
    }

    pub fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.host)
    }

    pub fn display_with_tag(&self, tag: &str) -> String {
        format!("{}/{}:{}", self.host, self.repo, tag)
    }

    pub fn default_local_name(&self) -> String {
        let tail = self.repo.rsplit('/').next().unwrap_or(&self.repo);
        let suffix = self
            .reference
            .strip_prefix("sha256:")
            .map(|h| &h[..h.len().min(12)])
            .unwrap_or(&self.reference);
        let raw = format!("{tail}-{suffix}");
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct RegistryAuth {
    pub username: String,
    pub password: String,
}

impl RegistryAuth {
    fn basic_header(&self) -> String {
        let raw = format!("{}:{}", self.username, self.password);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
        )
    }
}

fn split_scheme_host(reg: &str) -> (String, String) {
    let trimmed = reg.trim().trim_end_matches('/');
    if let Some(h) = trimmed.strip_prefix("http://") {
        ("http".to_string(), h.to_string())
    } else if let Some(h) = trimmed.strip_prefix("https://") {
        ("https".to_string(), h.to_string())
    } else {
        ("https".to_string(), trimmed.to_string())
    }
}

/// Resolve credentials in priority order (`nai` config strictly ahead of Docker config):
/// 1. Explicit CLI flags / `NAI_REGISTRY_USER` + `NAI_REGISTRY_PASS`
/// 2. `<data_dir>/config.json` (`auths` entry for the registry host)
/// 3. `$DOCKER_CONFIG/config.json` or `~/.docker/config.json` (`auths`)
pub fn resolve_auth(
    host: &str,
    nai_cfg: &NaiRegistryConfig,
    username: Option<String>,
    password: Option<String>,
) -> Option<RegistryAuth> {
    if let (Some(u), Some(p)) = (username, password) {
        if !u.is_empty() && !p.is_empty() {
            return Some(RegistryAuth {
                username: u,
                password: p,
            });
        }
    }
    if let (Ok(u), Ok(p)) = (
        std::env::var("NAI_REGISTRY_USER"),
        std::env::var("NAI_REGISTRY_PASS"),
    ) {
        if !u.is_empty() && !p.is_empty() {
            return Some(RegistryAuth {
                username: u,
                password: p,
            });
        }
    }
    if let Some(auth) = lookup_auth_map(&nai_cfg.auths, host) {
        return Some(auth);
    }
    if let Some(auth) = load_docker_config_auth(host) {
        return Some(auth);
    }
    None
}

fn lookup_auth_map(auths: &BTreeMap<String, AuthEntry>, host: &str) -> Option<RegistryAuth> {
    for key in [
        host.to_string(),
        format!("https://{host}"),
        format!("https://{host}/v1/"),
        format!("http://{host}"),
    ] {
        if let Some(entry) = auths.get(&key) {
            if let Some(auth) = entry.to_registry_auth() {
                return Some(auth);
            }
        }
    }
    None
}

fn load_docker_config_auth(host: &str) -> Option<RegistryAuth> {
    let mut paths = Vec::new();
    if let Some(dir) = std::env::var_os("DOCKER_CONFIG") {
        paths.push(PathBuf::from(dir).join("config.json"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(PathBuf::from(home).join(".docker/config.json"));
    }
    for path in paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(auths) = val.get("auths").and_then(|v| v.as_object()) else {
            continue;
        };
        for key in [
            host.to_string(),
            format!("https://{host}"),
            format!("https://{host}/v1/"),
            format!("http://{host}"),
        ] {
            if let Some(entry) = auths.get(&key) {
                if let Some(b64) = entry.get("auth").and_then(|v| v.as_str()) {
                    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) {
                        if let Ok(s) = String::from_utf8(decoded) {
                            if let Some((u, p)) = s.split_once(':') {
                                return Some(RegistryAuth {
                                    username: u.to_string(),
                                    password: p.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Parse `Bearer realm="...",service="...",scope="..."` from a `WWW-Authenticate` header.
pub fn parse_bearer_challenge(header: &str) -> Option<BTreeMap<String, String>> {
    let rest = header.trim().strip_prefix("Bearer ")?;
    let mut params = BTreeMap::new();
    let mut chars = rest.chars().peekable();
    while chars.peek().is_some() {
        while matches!(chars.peek(), Some(' ' | ',')) {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' {
                chars.next();
                break;
            }
            key.push(c);
            chars.next();
        }
        if key.is_empty() {
            break;
        }
        let mut val = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                val.push(c);
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                val.push(c);
                chars.next();
            }
        }
        params.insert(key.trim().to_ascii_lowercase(), val);
    }
    if params.contains_key("realm") {
        Some(params)
    } else {
        None
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

pub struct OciClient {
    http: Client,
    image: ImageRef,
    auth: Option<RegistryAuth>,
    bearer: Option<String>,
    scope_actions: String,
}

impl OciClient {
    pub fn new(image: ImageRef, auth: Option<RegistryAuth>, scope_actions: &str) -> Result<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(120))
            .tcp_keepalive(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .context("build reqwest client")?;
        Ok(Self {
            http,
            image,
            auth,
            bearer: None,
            scope_actions: scope_actions.to_string(),
        })
    }

    fn url(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{}{}", self.image.base_url(), path)
        }
    }

    /// Independent client handle sharing the same HTTP pool, credentials, and bearer token.
    /// Used to run several layer transfers concurrently (each with its own `&mut self`).
    fn fork(&self) -> Self {
        Self {
            http: self.http.clone(),
            image: self.image.clone(),
            auth: self.auth.clone(),
            bearer: self.bearer.clone(),
            scope_actions: self.scope_actions.clone(),
        }
    }

    async fn exchange_bearer_token(&mut self, www_auth: &str) -> Result<()> {
        let params = parse_bearer_challenge(www_auth)
            .ok_or_else(|| anyhow!("unsupported WWW-Authenticate challenge: {www_auth}"))?;
        let realm = params
            .get("realm")
            .ok_or_else(|| anyhow!("missing realm in WWW-Authenticate"))?;
        let mut query = Vec::new();
        if let Some(svc) = params.get("service") {
            query.push(("service", svc.clone()));
        }
        let scope = params
            .get("scope")
            .cloned()
            .unwrap_or_else(|| format!("repository:{}:{}", self.image.repo, self.scope_actions));
        query.push(("scope", scope));

        let mut req = self.http.get(realm).query(&query);
        if let Some(ref auth) = self.auth {
            req = req.header(AUTHORIZATION, auth.basic_header());
        }
        let resp = req.send().await.context("request OCI bearer token")?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("OCI token exchange failed ({st}): {body}");
        }
        let val: Value = resp.json().await.context("parse OCI token JSON")?;
        let tok = val
            .get("token")
            .or_else(|| val.get("access_token"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("OCI token response missing 'token' field"))?;
        self.bearer = Some(tok.to_string());
        Ok(())
    }

    async fn send_bytes(
        &mut self,
        method: Method,
        path: &str,
        extra_headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response> {
        let full_url = self.url(path);
        for attempt in 0..2 {
            let mut req = self
                .http
                .request(method.clone(), &full_url)
                .headers(extra_headers.clone());
            if let Some(ref tok) = self.bearer {
                req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            if let Some(ref b) = body {
                req = req.body(b.clone());
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("{method} {full_url}"))?;
            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                let www = resp
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                if let Some(www) = www {
                    self.exchange_bearer_token(&www).await?;
                    continue;
                }
            }
            return Ok(resp);
        }
        bail!("OCI request failed after token refresh: {method} {full_url}")
    }

    async fn blob_exists(&mut self, digest: &str) -> Result<bool> {
        let path = format!("/v2/{}/blobs/{}", self.image.repo, digest);
        let resp = self
            .send_bytes(Method::HEAD, &path, HeaderMap::new(), None)
            .await?;
        Ok(resp.status() == StatusCode::OK)
    }

    async fn upload_small_blob(&mut self, data: &[u8], label: &str) -> Result<(String, u64)> {
        let digest = sha256_bytes(data);
        if self.blob_exists(&digest).await? {
            return Ok((digest, data.len() as u64));
        }
        let init_path = format!("/v2/{}/blobs/uploads/", self.image.repo);
        let resp = self
            .send_bytes(Method::POST, &init_path, HeaderMap::new(), None)
            .await?;
        if !matches!(resp.status(), StatusCode::CREATED | StatusCode::ACCEPTED) {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("init upload failed for {label} ({st}): {body}");
        }
        let loc = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| anyhow!("registry did not return Location header for {label}"))?
            .to_string();
        let sep = if loc.contains('?') { '&' } else { '?' };
        let put_url = format!("{loc}{sep}digest={digest}");
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let resp = self
            .send_bytes(Method::PUT, &put_url, hdrs, Some(data.to_vec()))
            .await?;
        if !matches!(resp.status(), StatusCode::OK | StatusCode::CREATED) {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("PUT blob failed for {label} ({st}): {body}");
        }
        Ok((digest, data.len() as u64))
    }

    async fn upload_file_chunked(
        &mut self,
        path: &Path,
        label: &str,
        index: usize,
        progress: Option<&ProgressSink>,
    ) -> Result<(String, u64)> {
        let emit = |phase: LayerPhase, done: u64, total: u64| {
            if let Some(sink) = progress {
                sink(LayerProgress {
                    index,
                    label: label.to_string(),
                    digest: None,
                    phase,
                    bytes_done: done,
                    bytes_total: total,
                });
            }
        };
        let t0 = Instant::now();
        let file_size = tokio::fs::metadata(path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        emit(LayerPhase::Hashing, 0, file_size);
        if progress.is_none() {
            eprintln!("[push] hashing {} ({}) ...", label, path.display());
        }
        let (digest, total) = sha256_file(path).await?;
        emit(LayerPhase::Hashing, total, total);
        if self.blob_exists(&digest).await? {
            emit(LayerPhase::Cached, total, total);
            if progress.is_none() {
                eprintln!(
                    "[push] {label}: already exists in registry ({:.1} MiB, {}, skipped)",
                    total as f64 / 1048576.0,
                    &digest[..digest.len().min(19)]
                );
            }
            return Ok((digest, total));
        }

        emit(LayerPhase::Uploading, 0, total);
        let init_path = format!("/v2/{}/blobs/uploads/", self.image.repo);
        let resp = self
            .send_bytes(Method::POST, &init_path, HeaderMap::new(), None)
            .await?;
        if !matches!(resp.status(), StatusCode::CREATED | StatusCode::ACCEPTED) {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("init chunked upload failed for {label} ({st}): {body}");
        }
        let mut loc = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| anyhow!("missing Location header for {label}"))?
            .to_string();

        let mut file = tokio::fs::File::open(path)
            .await
            .with_context(|| format!("open {}", path.display()))?;
        let mut offset: u64 = 0;
        let mut buf = vec![0u8; UPLOAD_CHUNK_BYTES];
        while offset < total {
            let mut filled = 0usize;
            while filled < buf.len() && (offset + filled as u64) < total {
                let n = file.read(&mut buf[filled..]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let chunk = buf[..filled].to_vec();
            let end = offset + filled as u64 - 1;
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            hdrs.insert(
                CONTENT_RANGE,
                HeaderValue::from_str(&format!("{offset}-{end}"))?,
            );
            hdrs.insert(CONTENT_LENGTH, HeaderValue::from_str(&filled.to_string())?);

            let mut resp_ok = None;
            for retry in 0..4 {
                match self
                    .send_bytes(Method::PATCH, &loc, hdrs.clone(), Some(chunk.clone()))
                    .await
                {
                    Ok(resp)
                        if matches!(
                            resp.status(),
                            StatusCode::CREATED | StatusCode::ACCEPTED | StatusCode::NO_CONTENT
                        ) =>
                    {
                        resp_ok = Some(resp);
                        break;
                    }
                    Ok(resp) => {
                        let st = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        if retry == 3 {
                            bail!(
                                "PATCH chunk failed for {label} at offset {offset} ({st}): {body}"
                            );
                        }
                        eprintln!(
                            "[push] {label}: retry {}/3 after HTTP {st} at offset {offset}",
                            retry + 1
                        );
                    }
                    Err(err) => {
                        if retry == 3 {
                            return Err(err).with_context(|| {
                                format!(
                                    "PATCH chunk transport error for {label} at offset {offset}"
                                )
                            });
                        }
                        eprintln!(
                            "[push] {label}: retry {}/3 after transport error at offset {offset}: {err}",
                            retry + 1
                        );
                    }
                }
                tokio::time::sleep(Duration::from_secs(2 * (retry as u64 + 1))).await;
            }
            let resp = resp_ok.unwrap();
            if let Some(next_loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                loc = next_loc.to_string();
            }
            offset += filled as u64;
            emit(LayerPhase::Uploading, offset, total);
            if progress.is_none() {
                let elapsed = t0.elapsed().as_secs_f64().max(0.01);
                eprintln!(
                    "[push] {label}: {:.1}/{:.1} MiB ({:.1}%, {:.1} MiB/s)",
                    offset as f64 / 1048576.0,
                    total as f64 / 1048576.0,
                    100.0 * offset as f64 / total.max(1) as f64,
                    (offset as f64 / 1048576.0) / elapsed
                );
            }
        }

        let sep = if loc.contains('?') { '&' } else { '?' };
        let put_url = format!("{loc}{sep}digest={digest}");
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        hdrs.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        let resp = self
            .send_bytes(Method::PUT, &put_url, hdrs, Some(Vec::new()))
            .await?;
        if !matches!(resp.status(), StatusCode::OK | StatusCode::CREATED) {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("final PUT failed for {label} ({st}): {body}");
        }
        emit(LayerPhase::Done, total, total);
        if progress.is_none() {
            eprintln!(
                "[push] {label}: uploaded ({:.1} MiB in {:.1}s, {})",
                total as f64 / 1048576.0,
                t0.elapsed().as_secs_f64(),
                &digest[..digest.len().min(19)]
            );
        }
        Ok((digest, total))
    }

    /// Attempt an OCI Distribution cross-repository blob mount (`201 Created` = zero-copy mounted).
    async fn mount_blob(&mut self, digest: &str, from_repo: &str) -> Result<bool> {
        let path = format!(
            "/v2/{}/blobs/uploads/?mount={}&from={}",
            self.image.repo, digest, from_repo
        );
        let resp = self
            .send_bytes(Method::POST, &path, HeaderMap::new(), None)
            .await?;
        Ok(resp.status() == StatusCode::CREATED)
    }

    async fn put_manifest(&mut self, tag: &str, manifest_bytes: &[u8]) -> Result<String> {
        let path = format!("/v2/{}/manifests/{}", self.image.repo, tag);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(OCI_MANIFEST_MEDIA_TYPE),
        );
        let resp = self
            .send_bytes(Method::PUT, &path, hdrs, Some(manifest_bytes.to_vec()))
            .await?;
        if !matches!(resp.status(), StatusCode::OK | StatusCode::CREATED) {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("PUT manifest {tag} failed ({st}): {body}");
        }
        let digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| sha256_bytes(manifest_bytes));
        Ok(digest)
    }

    async fn get_manifest_optional(&mut self) -> Result<Option<(OciManifest, Vec<u8>, String)>> {
        let path = format!("/v2/{}/manifests/{}", self.image.repo, self.image.reference);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            ACCEPT,
            HeaderValue::from_str(&format!(
                "{OCI_MANIFEST_MEDIA_TYPE}, {DOCKER_MANIFEST_MEDIA_TYPE}"
            ))?,
        );
        let resp = self.send_bytes(Method::GET, &path, hdrs, None).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "GET manifest {} failed ({st}): {body}",
                self.image.reference
            );
        }
        let hdr_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let bytes = resp.bytes().await?.to_vec();
        let digest = hdr_digest.unwrap_or_else(|| sha256_bytes(&bytes));
        let manifest: OciManifest =
            serde_json::from_slice(&bytes).context("parse OCI manifest JSON")?;
        Ok(Some((manifest, bytes, digest)))
    }

    async fn get_manifest(&mut self) -> Result<(OciManifest, Vec<u8>, String)> {
        self.get_manifest_optional().await?.ok_or_else(|| {
            anyhow!(
                "GET manifest {} failed (404 Not Found)",
                self.image.reference
            )
        })
    }

    async fn get_blob_bytes(&mut self, digest: &str) -> Result<Vec<u8>> {
        let path = format!("/v2/{}/blobs/{}", self.image.repo, digest);
        let resp = self
            .send_bytes(Method::GET, &path, HeaderMap::new(), None)
            .await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("GET blob {digest} failed ({st}): {body}");
        }
        Ok(resp.bytes().await?.to_vec())
    }

    async fn download_blob_to_store(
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
        let hex_hash = digest
            .strip_prefix("sha256:")
            .ok_or_else(|| anyhow!("unsupported digest algorithm (expected sha256): {digest}"))?;
        tokio::fs::create_dir_all(blobs_dir).await?;
        let final_path = blobs_dir.join(hex_hash);
        if let Ok(meta) = tokio::fs::metadata(&final_path).await {
            if meta.is_file() && meta.len() == expected_size {
                emit(LayerPhase::Cached, expected_size);
                if progress.is_none() {
                    eprintln!(
                        "[pull] {label}: cached ({:.1} MiB, sha256:{})",
                        expected_size as f64 / 1048576.0,
                        &hex_hash[..hex_hash.len().min(12)]
                    );
                }
                return Ok(final_path);
            }
        }

        emit(LayerPhase::Downloading, 0);
        let t0 = Instant::now();
        let path = format!("/v2/{}/blobs/{}", self.image.repo, digest);
        let resp = self
            .send_bytes(Method::GET, &path, HeaderMap::new(), None)
            .await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("GET blob {digest} failed ({st}): {body}");
        }

        let tmp_path = blobs_dir.join(format!("{hex_hash}.tmp.{}", std::process::id()));
        let mut out = tokio::fs::File::create(&tmp_path)
            .await
            .with_context(|| format!("create {}", tmp_path.display()))?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_log = Instant::now();
        let mut last_emit = Instant::now();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("read OCI blob stream")?;
            hasher.update(&chunk);
            out.write_all(&chunk).await?;
            downloaded += chunk.len() as u64;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit(LayerPhase::Downloading, downloaded);
                last_emit = Instant::now();
            }
            if last_log.elapsed() >= Duration::from_secs(3) && progress.is_none() {
                let elapsed = t0.elapsed().as_secs_f64().max(0.01);
                eprintln!(
                    "[pull] {label}: {:.1}/{:.1} MiB ({:.1}%, {:.1} MiB/s)",
                    downloaded as f64 / 1048576.0,
                    expected_size as f64 / 1048576.0,
                    100.0 * downloaded as f64 / expected_size.max(1) as f64,
                    (downloaded as f64 / 1048576.0) / elapsed
                );
                last_log = Instant::now();
            }
        }
        out.flush().await?;
        drop(out);

        let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual != digest {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            bail!("digest mismatch for {label}: expected {digest}, got {actual}");
        }
        tokio::fs::rename(&tmp_path, &final_path).await?;
        emit(LayerPhase::Done, expected_size);
        if progress.is_none() {
            eprintln!(
                "[pull] {label}: downloaded ({:.1} MiB in {:.1}s, sha256:{})",
                downloaded as f64 / 1048576.0,
                t0.elapsed().as_secs_f64(),
                &hex_hash[..hex_hash.len().min(12)]
            );
        }
        Ok(final_path)
    }
}

pub struct PushArgs {
    pub reference: String,
    pub layers: Vec<PathBuf>,
    /// Rich hybrid layer stack (`Local` + `External`). When non-empty, supersedes `layers`
    /// and skips re-uploading remote base layers via `HEAD` / cross-repo blob mount.
    pub layer_refs: Vec<LayerRef>,
    pub aux_disk: Option<PathBuf>,
    /// Optional detached kernelcache (`kernelcache.im4p` or raw Mach-O) uploaded as an independent
    /// non-disk OCI layer (`application/vnd.nai.kernel.kc.v1+raw`, `io.nai.layer.role = "kernel"`).
    pub kernel_path: Option<PathBuf>,
    /// Read-only OS & kernel lineage metadata (`org.naios.*` manifest annotations).
    pub lineage: ImageLineage,
    pub ecid: Option<u64>,
    pub boot_args: Option<String>,
    pub extra_tags: Vec<String>,
    pub devices: nai_protocol::Devices,
    pub runtime_config: Option<ImageRuntimeConfig>,
    pub recommend: Option<nai_protocol::ImageRecommendConfig>,
    pub image_kind: ImageKind,
    pub rootfs_fs: RootfsFsKind,
    pub machine_type: MachineType,
    /// Optional per-image recommended lazy cache block size in bytes (`org.naios.storage.block-size`).
    pub block_size_hint: Option<u64>,
    /// Optional prefetch policy hint (`org.naios.storage.prefetch`: `on-demand`, `startup-manifest`, `background`).
    pub prefetch_hint: Option<String>,
    /// Optional path to a recorded `StartupManifestV1` JSON file uploaded alongside the layers
    /// (`org.naios.storage.startup-manifest.digest`).
    pub startup_manifest_path: Option<PathBuf>,
    /// Additional custom OCI manifest annotations.
    pub extra_annotations: BTreeMap<String, String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Fetch an OCI manifest by reference. Returns `Ok(None)` when the tag/digest does not exist (404).
pub async fn fetch_manifest(
    data_dir: &Path,
    reference: &str,
    username: Option<String>,
    password: Option<String>,
) -> Result<Option<(OciManifest, Vec<u8>, String)>> {
    let nai_cfg = load_nai_config(data_dir);
    let img = ImageRef::parse_with_config(reference, &nai_cfg)?;
    let auth = resolve_auth(&img.host, &nai_cfg, username, password);
    let mut client = OciClient::new(img, auth, "pull")?;
    client.get_manifest_optional().await
}

/// Download a single OCI layer blob into `<data_dir>/blobs/sha256/<hex>` (reusing cached copies).
pub async fn download_layer_blob(
    data_dir: &Path,
    reference: &str,
    digest: &str,
    expected_size: u64,
    label: &str,
    username: Option<String>,
    password: Option<String>,
) -> Result<PathBuf> {
    let nai_cfg = load_nai_config(data_dir);
    let img = ImageRef::parse_with_config(reference, &nai_cfg)?;
    let auth = resolve_auth(&img.host, &nai_cfg, username, password);
    let mut client = OciClient::new(img, auth, "pull")?;
    let blobs_dir = data_dir.join("blobs/sha256");
    client
        .download_blob_to_store(&blobs_dir, digest, expected_size, label, 0, None)
        .await
}

pub fn parse_ecid(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex_part, 16).with_context(|| format!("invalid hex ecid '{raw}'"))
    } else {
        s.parse::<u64>()
            .with_context(|| format!("invalid decimal ecid '{raw}'"))
    }
}

fn strip_oci_scheme(raw: &str) -> &str {
    raw.strip_prefix("oci://")
        .or_else(|| raw.strip_prefix("oci+http://"))
        .unwrap_or(raw)
}

pub async fn push_oci_image(data_dir: &Path, args: PushArgs) -> Result<Value> {
    push_oci_image_with_progress(data_dir, args, None).await
}

pub async fn push_oci_image_with_progress(
    data_dir: &Path,
    args: PushArgs,
    progress: Option<ProgressSink>,
) -> Result<Value> {
    args.image_kind
        .validate_boot(
            args.machine_type,
            args.kernel_path.is_some(),
            args.aux_disk.is_some(),
            args.ecid,
            args.boot_args.as_deref(),
            &args.devices,
        )
        .map_err(anyhow::Error::msg)?;
    let effective_refs: Vec<LayerRef> = if !args.layer_refs.is_empty() {
        args.layer_refs.clone()
    } else {
        args.layers
            .iter()
            .map(|p| LayerRef::Local {
                path: p.clone(),
                digest: None,
                size_bytes: None,
            })
            .collect()
    };
    if effective_refs.is_empty() {
        bail!("at least one --layer <path> is required");
    }
    let nai_cfg = load_nai_config(data_dir);
    let img = ImageRef::parse_with_config(&args.reference, &nai_cfg)?;
    let auth = resolve_auth(
        &img.host,
        &nai_cfg,
        args.username.clone(),
        args.password.clone(),
    );
    let mut client = OciClient::new(img.clone(), auth, "pull,push")?;

    let blobs_dir = data_dir.join("blobs/sha256");
    let mut layer_descs =
        Vec::with_capacity(effective_refs.len() + usize::from(args.aux_disk.is_some()));
    let mut layer_names = Vec::with_capacity(effective_refs.len());
    let mut rewritten = BTreeMap::new();

    // Show one bar per layer up-front so the CLI can render a Docker-style per-layer view.
    if let Some(ref sink) = progress {
        let total_slots = effective_refs.len()
            + usize::from(args.aux_disk.is_some())
            + usize::from(args.kernel_path.is_some());
        for idx in 0..total_slots {
            sink(LayerProgress {
                index: idx,
                label: format!("layer-{idx}"),
                digest: None,
                phase: LayerPhase::Waiting,
                bytes_done: 0,
                bytes_total: 0,
            });
        }
    }

    // Upload/copy layers concurrently (bounded) so per-layer bars advance in parallel like
    // `docker push`; descriptors are reassembled in manifest order afterwards.
    let jobs: Vec<(usize, LayerRef)> = effective_refs.iter().cloned().enumerate().collect();
    let uploads = futures_util::stream::iter(jobs.into_iter().map(|(idx, layer_ref)| {
        let mut layer_client = client.fork();
        let data_dir = data_dir.to_path_buf();
        let nai_cfg = nai_cfg.clone();
        let img = img.clone();
        let blobs_dir = blobs_dir.clone();
        let username = args.username.clone();
        let password = args.password.clone();
        let progress = progress.clone();
        let wants_startup_remap = args.startup_manifest_path.is_some();
        async move {
            let (desc, name, rewrite) = match layer_ref {
                LayerRef::Local {
                    path,
                    digest: original,
                    ..
                } => {
                    let staged = encoding::prepare_upload(&path, &data_dir).await?;
                    let upload_path = staged.as_ref().map_or(path.as_path(), |f| f.path());
                    let codec = LayerEncoding::detect(upload_path)?;
                    let label = format!("layer-{idx}.{}.obd", codec.name());
                    let (digest, size) = layer_client
                        .upload_file_chunked(upload_path, &label, idx, progress.as_ref())
                        .await?;
                    let short = digest
                        .trim_start_matches("sha256:")
                        .chars()
                        .take(12)
                        .collect::<String>();
                    let fname = format!("{idx:02}-{short}.{}.obd", codec.name());
                    let rewrite = if staged.is_some() && wants_startup_remap {
                        let old = match original {
                            Some(d) => d,
                            None => sha256_file(&path).await?.0,
                        };
                        Some((old, digest.clone()))
                    } else {
                        None
                    };
                    let mut ann = BTreeMap::new();
                    ann.insert("org.opencontainers.image.title".to_string(), fname.clone());
                    ann.insert("io.nai.layer.role".to_string(), "overlaybd".to_string());
                    (
                        OciDescriptor {
                            media_type: codec.media_type().to_string(),
                            digest,
                            size,
                            annotations: Some(ann),
                        },
                        fname,
                        rewrite,
                    )
                }
                LayerRef::External {
                    oci_ref,
                    digest,
                    size_bytes,
                    media_type,
                    title,
                } => {
                    let label = title.clone().unwrap_or_else(|| {
                        let codec = LayerEncoding::from_media(
                            media_type.as_deref().unwrap_or(NAI_LAYER_MEDIA_TYPE),
                        );
                        format!("layer-{idx}.{}.obd", codec.name())
                    });
                    let mtype = media_type
                        .clone()
                        .unwrap_or_else(|| NAI_LAYER_MEDIA_TYPE.to_string());
                    let (final_digest, final_size) = if layer_client.blob_exists(&digest).await? {
                        emit_layer(
                            progress.as_ref(),
                            idx,
                            &label,
                            Some(&digest),
                            LayerPhase::Cached,
                            size_bytes,
                            size_bytes,
                        );
                        if progress.is_none() {
                            eprintln!(
                                "[push] {label}: already exists in target repo ({:.1} MiB, {}, skipped)",
                                size_bytes as f64 / 1048576.0,
                                &digest[..digest.len().min(19)]
                            );
                        }
                        (digest.clone(), size_bytes)
                    } else {
                        let src_raw = strip_oci_scheme(&oci_ref);
                        let src_img = ImageRef::parse_with_config(src_raw, &nai_cfg)?;
                        let mounted = if src_img.host == img.host && src_img.repo != img.repo {
                            match layer_client.mount_blob(&digest, &src_img.repo).await {
                                Ok(true) => {
                                    if progress.is_none() {
                                        eprintln!(
                                            "[push] {label}: cross-repo mounted from {} ({:.1} MiB, {}, zero-copy)",
                                            src_img.repo,
                                            size_bytes as f64 / 1048576.0,
                                            &digest[..digest.len().min(19)]
                                        );
                                    }
                                    true
                                }
                                Ok(false) | Err(_) => false,
                            }
                        } else {
                            false
                        };
                        if mounted {
                            emit_layer(
                                progress.as_ref(),
                                idx,
                                &label,
                                Some(&digest),
                                LayerPhase::Cached,
                                size_bytes,
                                size_bytes,
                            );
                            (digest.clone(), size_bytes)
                        } else {
                            if progress.is_none() {
                                eprintln!(
                                    "[push] {label}: copying external layer from {} -> {}",
                                    src_img.host, img.host
                                );
                            }
                            let src_auth = resolve_auth(
                                &src_img.host,
                                &nai_cfg,
                                username.clone(),
                                password.clone(),
                            );
                            let mut src_client = OciClient::new(src_img, src_auth, "pull")?;
                            let local_blob = src_client
                                .download_blob_to_store(
                                    &blobs_dir,
                                    &digest,
                                    size_bytes,
                                    &label,
                                    idx,
                                    progress.as_ref(),
                                )
                                .await?;
                            layer_client
                                .upload_file_chunked(&local_blob, &label, idx, progress.as_ref())
                                .await?
                        }
                    };
                    let mut ann = BTreeMap::new();
                    ann.insert("org.opencontainers.image.title".to_string(), label.clone());
                    ann.insert("io.nai.layer.role".to_string(), "overlaybd".to_string());
                    (
                        OciDescriptor {
                            media_type: mtype,
                            digest: final_digest,
                            size: final_size,
                            annotations: Some(ann),
                        },
                        label,
                        None,
                    )
                }
            };
            Ok::<_, anyhow::Error>((idx, desc, name, rewrite))
        }
    }))
    .buffer_unordered(PUSH_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;

    let mut collected = Vec::with_capacity(effective_refs.len());
    for res in uploads {
        collected.push(res?);
    }
    collected.sort_by_key(|(idx, ..)| *idx);
    for (_, desc, name, rewrite) in collected {
        layer_descs.push(desc);
        layer_names.push(name);
        if let Some((old, new)) = rewrite {
            rewritten.insert(old, new);
        }
    }

    if let Some(ref aux_path) = args.aux_disk {
        let aux_idx = effective_refs.len();
        let (digest, size) = client
            .upload_file_chunked(aux_path, "aux.img", aux_idx, progress.as_ref())
            .await?;
        let mut ann = BTreeMap::new();
        ann.insert(
            "org.opencontainers.image.title".to_string(),
            "aux.img".to_string(),
        );
        ann.insert("io.nai.layer.role".to_string(), "aux-disk".to_string());
        layer_descs.push(OciDescriptor {
            media_type: NAI_AUX_DISK_MEDIA_TYPE.to_string(),
            digest,
            size,
            annotations: Some(ann),
        });
    }

    let mut uploaded_kernel_digest: Option<String> = None;
    if let Some(ref kernel_path) = args.kernel_path {
        let kernel_idx = effective_refs.len() + usize::from(args.aux_disk.is_some());
        let (digest, size) = client
            .upload_file_chunked(
                kernel_path,
                "kernelcache.im4p",
                kernel_idx,
                progress.as_ref(),
            )
            .await?;
        let mut ann = BTreeMap::new();
        ann.insert(
            "org.opencontainers.image.title".to_string(),
            "kernelcache.im4p".to_string(),
        );
        ann.insert("io.nai.layer.role".to_string(), "kernel".to_string());
        layer_descs.push(OciDescriptor {
            media_type: NAI_KERNEL_MEDIA_TYPE.to_string(),
            digest: digest.clone(),
            size,
            annotations: Some(ann),
        });
        uploaded_kernel_digest = Some(digest);
    }

    let compression = image_compression(
        layer_descs[..effective_refs.len()]
            .iter()
            .map(|d| d.media_type.as_str()),
    );
    let mut cfg = json!({
        "schemaVersion": 1,
        "os": match args.image_kind {
            ImageKind::System => args.machine_type.os(),
            ImageKind::DataDisk => "data-disk",

        },
        "architecture": "arm64",
        "diskBackend": "overlaybd",
        "compression": compression,
        "imageKind": args.image_kind,
        "rootfsFs": args.rootfs_fs,
        "layers": layer_names,
        "hasAuxDisk": args.aux_disk.is_some(),
    });
    if !args.devices.is_empty() {
        cfg["devices"] = serde_json::to_value(&args.devices)?;
    }
    if args.image_kind != ImageKind::DataDisk {
        cfg["boot"] = serde_json::to_value(nai_protocol::ImageBoot {
            machine: args.machine_type,
            kernel: uploaded_kernel_digest.clone(),
            args: args.boot_args.clone(),
            ecid: args.ecid,
        })?;
    }
    if let Some(ref rc) = args.runtime_config {
        if !rc.is_empty() {
            cfg["runtimeConfig"] = serde_json::to_value(rc)?;
        }
    }
    if let Some(ref rec) = args.recommend {
        if !rec.is_empty() {
            cfg["recommend"] = serde_json::to_value(rec)?;
        }
    }
    let cfg_bytes = serde_json::to_vec_pretty(&cfg)?;
    let (cfg_digest, cfg_size) = client.upload_small_blob(&cfg_bytes, "config").await?;

    let mut manifest_annotations: BTreeMap<String, String> = BTreeMap::new();
    if let Some(bs) = args.block_size_hint {
        manifest_annotations.insert(
            NAI_ANNOTATION_STORAGE_BLOCK_SIZE.to_string(),
            bs.to_string(),
        );
    }
    if let Some(ref sm_path) = args.startup_manifest_path {
        let sm_bytes = tokio::fs::read(sm_path)
            .await
            .with_context(|| format!("read startup manifest `{}`", sm_path.display()))?;
        let sm_bytes = encoding::remap_startup_digests(sm_bytes, &rewritten)?;
        let sm_digest = sha256_bytes(&sm_bytes);
        let sm_size = sm_bytes.len() as u64;
        if client.blob_exists(&sm_digest).await? {
            if progress.is_none() {
                eprintln!(
                    "[push] startup-manifest.json: already exists in registry ({:.1} KiB, {}, skipped)",
                    sm_size as f64 / 1024.0,
                    &sm_digest[..sm_digest.len().min(19)]
                );
            }
        } else {
            let (_d, _s) = client
                .upload_small_blob(&sm_bytes, "startup-manifest.json")
                .await?;
        }
        let mut ann = BTreeMap::new();
        ann.insert(
            "org.opencontainers.image.title".to_string(),
            "startup-manifest.json".to_string(),
        );
        ann.insert(
            "io.nai.layer.role".to_string(),
            "startup-manifest".to_string(),
        );
        layer_descs.push(OciDescriptor {
            media_type: NAI_STARTUP_MANIFEST_MEDIA_TYPE.to_string(),
            digest: sm_digest.clone(),
            size: sm_size,
            annotations: Some(ann),
        });
        manifest_annotations.insert(
            NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST.to_string(),
            sm_digest,
        );
        if args.prefetch_hint.is_none() {
            manifest_annotations.insert(
                NAI_ANNOTATION_STORAGE_PREFETCH.to_string(),
                "startup-manifest".to_string(),
            );
        }
    }
    if let Some(ref pref) = args.prefetch_hint {
        manifest_annotations.insert(NAI_ANNOTATION_STORAGE_PREFETCH.to_string(), pref.clone());
    }
    if let Some(ref v) = args.lineage.os_version {
        manifest_annotations.insert(NAI_ANNOTATION_OS_VERSION.to_string(), v.clone());
    }
    if let Some(ref v) = args.lineage.os_build {
        manifest_annotations.insert(NAI_ANNOTATION_OS_BUILD.to_string(), v.clone());
    }
    if let Some(ref v) = args.lineage.dyld_uuid {
        manifest_annotations.insert(NAI_ANNOTATION_DYLD_UUID.to_string(), v.clone());
    }
    if let Some(ref v) = args.lineage.variant {
        manifest_annotations.insert(NAI_ANNOTATION_VARIANT.to_string(), v.clone());
    }
    if let Some(ref v) = args.lineage.kernel_type {
        manifest_annotations.insert(NAI_ANNOTATION_KERNEL_TYPE.to_string(), v.clone());
    } else if uploaded_kernel_digest.is_some() {
        manifest_annotations.insert(
            NAI_ANNOTATION_KERNEL_TYPE.to_string(),
            "naios-xnu".to_string(),
        );
    }
    if let Some(ref d) = uploaded_kernel_digest.or_else(|| args.lineage.kernel_digest.clone()) {
        manifest_annotations.insert(NAI_ANNOTATION_KERNEL_DIGEST.to_string(), d.clone());
    }
    for (k, v) in args.extra_annotations {
        manifest_annotations.entry(k).or_insert(v);
    }

    let manifest = OciManifest {
        schema_version: 2,
        media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
        config: OciDescriptor {
            media_type: NAI_CONFIG_MEDIA_TYPE.to_string(),
            digest: cfg_digest,
            size: cfg_size,
            annotations: None,
        },
        layers: layer_descs,
        annotations: (!manifest_annotations.is_empty()).then_some(manifest_annotations),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    let mut tags = vec![img.reference.clone()];
    for t in args.extra_tags {
        if !tags.contains(&t) {
            tags.push(t);
        }
    }
    let mut published = Vec::new();
    let mut first_digest = String::new();
    for tag in &tags {
        let digest = client.put_manifest(tag, &manifest_bytes).await?;
        if first_digest.is_empty() {
            first_digest = digest.clone();
        }
        let full = img.display_with_tag(tag);
        if progress.is_none() {
            eprintln!("[push] published {full} ({digest})");
        }
        published.push(json!({ "reference": full, "digest": digest }));
    }

    Ok(json!({
        "manifest_digest": first_digest,
        "published": published,
        "layers": manifest.layers,
    }))
}

pub struct PullArgs {
    pub reference: String,
    pub local_name: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub lazy: bool,
}

pub async fn pull_oci_image(data_dir: &Path, args: PullArgs) -> Result<ImageRecord> {
    pull_oci_image_with_progress(data_dir, args, None).await
}

pub async fn pull_oci_image_with_progress(
    data_dir: &Path,
    args: PullArgs,
    progress: Option<ProgressSink>,
) -> Result<ImageRecord> {
    let nai_cfg = load_nai_config(data_dir);
    let img = ImageRef::parse_with_config(&args.reference, &nai_cfg)?;
    let auth = resolve_auth(&img.host, &nai_cfg, args.username, args.password);
    let mut client = OciClient::new(img.clone(), auth, "pull")?;

    let (manifest, manifest_bytes, manifest_digest) = client.get_manifest().await?;
    if manifest.layers.is_empty() {
        bail!("OCI manifest has no layers");
    }

    let blobs_dir = data_dir.join("blobs/sha256");
    let local_name = args.local_name.unwrap_or_else(|| img.default_local_name());
    let img_dir = data_dir.join("images").join(&local_name);
    tokio::fs::create_dir_all(&img_dir).await?;
    tokio::fs::write(img_dir.join("manifest.json"), &manifest_bytes).await?;

    let cfg_bytes = client.get_blob_bytes(&manifest.config.digest).await?;
    let cfg_val: Value = serde_json::from_slice(&cfg_bytes).context("parse image config")?;
    let nai_sec = cfg_val.get("nai").unwrap_or(&cfg_val);
    let img_kind: ImageKind = serde_json::from_value(nai_sec["imageKind"].clone())?;
    if img_kind != ImageKind::DataDisk && cfg_val["architecture"] != "arm64" {
        anyhow::bail!(
            "system image requires arm64 architecture for the supported machines, got {}",
            cfg_val["architecture"]
        );
    }
    let img_rootfs_fs: RootfsFsKind = serde_json::from_value(nai_sec["rootfsFs"].clone())?;
    let img_devices: nai_protocol::Devices = nai_sec
        .get("devices")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let img_runtime_config: ImageRuntimeConfig = nai_sec
        .get("runtimeConfig")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let img_recommend: Option<nai_protocol::ImageRecommendConfig> = nai_sec
        .get("recommend")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?;
    let boot: Option<nai_protocol::ImageBoot> = nai_sec
        .get("boot")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?;
    let (img_machine_type, img_ecid, img_boot_args, expected_kernel) = match (img_kind, boot) {
        (ImageKind::System, Some(b)) => {
            anyhow::ensure!(
                cfg_val["os"] == b.machine.os(),
                "OCI OS does not match boot machine"
            );
            if b.machine == MachineType::NaiVirtArm64V1 && (b.kernel.is_none() || b.ecid.is_some())
            {
                anyhow::bail!("nai-virt-arm64-v1 requires a kernel and does not accept ECID");
            }
            (b.machine, b.ecid, b.args, b.kernel)
        }
        (ImageKind::DataDisk, None) if img_devices.is_empty() => {
            (MachineType::default(), None, None, None)
        }
        _ => anyhow::bail!("image kind does not match boot or device declarations"),
    };
    tokio::fs::write(img_dir.join("config.json"), &cfg_bytes).await?;

    let oci_scheme = if img.scheme == "http" {
        "oci+http"
    } else {
        "oci"
    };
    let oci_sep = if img.reference.starts_with("sha256:") {
        "@"
    } else {
        ":"
    };
    let oci_uri = format!(
        "{oci_scheme}://{}/{}{oci_sep}{}",
        img.host, img.repo, img.reference
    );

    let storage_block_size = manifest
        .annotations
        .as_ref()
        .and_then(|a| a.get(NAI_ANNOTATION_STORAGE_BLOCK_SIZE))
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&bs| (4096..=16 * 1024 * 1024).contains(&bs) && bs.is_power_of_two());
    let storage_prefetch = manifest
        .annotations
        .as_ref()
        .and_then(|a| a.get(NAI_ANNOTATION_STORAGE_PREFETCH))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let annotated_sm_digest = manifest
        .annotations
        .as_ref()
        .and_then(|a| a.get(NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST))
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("sha256:") && s.len() == 71);
    let get_ann = |key: &str| -> Option<String> {
        manifest
            .annotations
            .as_ref()
            .and_then(|a| a.get(key))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let mut lineage = ImageLineage {
        os_version: get_ann(NAI_ANNOTATION_OS_VERSION),
        os_build: get_ann(NAI_ANNOTATION_OS_BUILD),
        dyld_uuid: get_ann(NAI_ANNOTATION_DYLD_UUID),
        variant: get_ann(NAI_ANNOTATION_VARIANT),
        kernel_type: get_ann(NAI_ANNOTATION_KERNEL_TYPE),
        kernel_digest: get_ann(NAI_ANNOTATION_KERNEL_DIGEST),
    };

    let mut materialized_layers = Vec::with_capacity(manifest.layers.len());
    let mut layer_refs = Vec::with_capacity(manifest.layers.len());
    let mut aux_path: Option<PathBuf> = None;
    let mut aux_digest: Option<String> = None;
    let mut kernel_path: Option<PathBuf> = None;
    let mut startup_manifest_path: Option<PathBuf> = None;
    let mut startup_manifest_digest: Option<String> = None;
    let mut total_size: u64 = 0;

    // Classify layers first so every bar can be shown up-front (`waiting` / `lazy`), exactly like
    // Docker's per-layer pull view, then download the pending blobs concurrently.
    #[derive(Clone)]
    struct LayerPlan {
        index: usize,
        title: String,
        digest: String,
        size: u64,
        media_type: String,
        is_startup_manifest: bool,
        is_aux: bool,
        is_kernel: bool,
    }

    // When `--lazy` is requested but every OverlayBD disk layer blob is already materialized in
    // `<data-dir>/blobs/sha256/`, keep the image local (`LayerRef::Local`) instead of downgrading
    // it to a remote `oci://` lazy stack (avoiding unnecessary remote Range reads on `nai run --lazy`
    // or a subsequent `nai pull --lazy`). Note: only promote when *all* disk layers are cached so
    // we never mix `Local(layer0)` with an `oci://` URI that expands the entire manifest again.
    let all_disk_layers_cached_locally = if args.lazy {
        let mut has_disk_layer = false;
        let mut all_cached = true;
        for layer in &manifest.layers {
            let role = layer
                .annotations
                .as_ref()
                .and_then(|a| a.get("io.nai.layer.role"))
                .map(String::as_str);
            let is_non_disk = layer.media_type == NAI_STARTUP_MANIFEST_MEDIA_TYPE
                || layer.media_type == NAI_AUX_DISK_MEDIA_TYPE
                || layer.media_type == NAI_KERNEL_MEDIA_TYPE
                || matches!(role, Some("startup-manifest" | "aux-disk" | "kernel"));
            if is_non_disk {
                continue;
            }
            has_disk_layer = true;
            let Some(hex_hash) = layer.digest.strip_prefix("sha256:") else {
                all_cached = false;
                break;
            };
            let blob_path = blobs_dir.join(hex_hash);
            let ok = tokio::fs::metadata(&blob_path)
                .await
                .map(|m| m.is_file() && m.len() == layer.size)
                .unwrap_or(false);
            if !ok {
                all_cached = false;
                break;
            }
        }
        has_disk_layer && all_cached
    } else {
        false
    };
    let effective_lazy = args.lazy && !all_disk_layers_cached_locally;

    let mut plans: Vec<LayerPlan> = Vec::with_capacity(manifest.layers.len());
    for (idx, layer) in manifest.layers.iter().enumerate() {
        let role = layer
            .annotations
            .as_ref()
            .and_then(|a| a.get("io.nai.layer.role"))
            .map(String::as_str);
        let is_startup_manifest =
            layer.media_type == NAI_STARTUP_MANIFEST_MEDIA_TYPE || role == Some("startup-manifest");
        let is_aux = layer.media_type == NAI_AUX_DISK_MEDIA_TYPE || role == Some("aux-disk");
        let is_kernel = layer.media_type == NAI_KERNEL_MEDIA_TYPE || role == Some("kernel");
        let title = layer
            .annotations
            .as_ref()
            .and_then(|a| a.get("org.opencontainers.image.title"))
            .cloned()
            .unwrap_or_else(|| {
                if is_startup_manifest {
                    "startup-manifest.json".to_string()
                } else if is_aux {
                    "aux.img".to_string()
                } else if is_kernel {
                    "kernelcache.im4p".to_string()
                } else {
                    format!(
                        "layer-{idx}.{}.obd",
                        LayerEncoding::from_media(&layer.media_type).name()
                    )
                }
            });
        // Always materialize small non-disk artifacts (`aux.img`, `kernelcache.im4p`,
        // `startup-manifest.json`) even in `--lazy` mode so boot injection and derived `FROM`
        // builds inherit them locally without extra fetches.
        if is_kernel && expected_kernel.as_ref() != Some(&layer.digest) {
            anyhow::bail!("kernel layer does not match boot.kernel");
        }
        if is_aux && img_machine_type == MachineType::NaiVirtArm64V1 {
            anyhow::bail!("nai-virt-arm64-v1 does not accept an Apple auxiliary disk");
        }
        if effective_lazy && !is_aux && !is_kernel && !is_startup_manifest {
            emit_layer(
                progress.as_ref(),
                idx,
                &title,
                Some(&layer.digest),
                LayerPhase::Lazy,
                layer.size,
                layer.size,
            );
            if progress.is_none() {
                eprintln!(
                    "[pull] {title}: lazy (on-demand via RegistryFsV2, {:.1} MiB, {})",
                    layer.size as f64 / (1024.0 * 1024.0),
                    &layer.digest[..layer.digest.len().min(19)]
                );
            }
            layer_refs.push(LayerRef::External {
                oci_ref: oci_uri.clone(),
                digest: layer.digest.clone(),
                size_bytes: layer.size,
                media_type: Some(layer.media_type.clone()),
                title: Some(title),
            });
            total_size = total_size.saturating_add(layer.size);
            continue;
        }
        emit_layer(
            progress.as_ref(),
            idx,
            &title,
            Some(&layer.digest),
            LayerPhase::Waiting,
            0,
            layer.size,
        );
        plans.push(LayerPlan {
            index: idx,
            title,
            digest: layer.digest.clone(),
            size: layer.size,
            media_type: layer.media_type.clone(),
            is_startup_manifest,
            is_aux,
            is_kernel,
        });
    }

    let mut blobs: HashMap<usize, PathBuf> = HashMap::with_capacity(plans.len());
    let mut first_err: Option<anyhow::Error> = None;
    let downloads = futures_util::stream::iter(plans.iter().cloned().map(|plan| {
        let mut worker = client.fork();
        let blobs_dir = blobs_dir.clone();
        let progress = progress.clone();
        async move {
            let res = worker
                .download_blob_to_store(
                    &blobs_dir,
                    &plan.digest,
                    plan.size,
                    &plan.title,
                    plan.index,
                    progress.as_ref(),
                )
                .await;
            (plan, res)
        }
    }))
    .buffer_unordered(PULL_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;
    for (plan, res) in downloads {
        match res {
            Ok(path) => {
                blobs.insert(plan.index, path);
            }
            Err(e) => {
                emit_layer(
                    progress.as_ref(),
                    plan.index,
                    &plan.title,
                    Some(&plan.digest),
                    LayerPhase::Failed,
                    0,
                    plan.size,
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }

    for plan in &plans {
        let blob_path = blobs
            .remove(&plan.index)
            .ok_or_else(|| anyhow!("layer {} was not materialized", plan.title))?;
        let link_path = img_dir.join(&plan.title);
        if link_path.exists() || link_path.symlink_metadata().is_ok() {
            let _ = tokio::fs::remove_file(&link_path).await;
        }
        #[cfg(unix)]
        tokio::fs::symlink(&blob_path, &link_path)
            .await
            .with_context(|| {
                format!("symlink {} -> {}", link_path.display(), blob_path.display())
            })?;
        if plan.is_startup_manifest {
            startup_manifest_path = Some(link_path);
            startup_manifest_digest = Some(plan.digest.clone());
        } else if plan.is_aux {
            aux_path = Some(link_path);
            aux_digest = Some(plan.digest.clone());
        } else if plan.is_kernel {
            kernel_path = Some(link_path);
            lineage.kernel_digest = Some(plan.digest.clone());
            if lineage.kernel_type.is_none() {
                lineage.kernel_type = Some("naios-xnu".to_string());
            }
        } else {
            layer_refs.push(LayerRef::Local {
                path: link_path.clone(),
                digest: Some(plan.digest.clone()),
                size_bytes: Some(plan.size),
            });
            materialized_layers.push(link_path);
        }
        if !plan.is_startup_manifest && !plan.is_kernel {
            total_size = total_size.saturating_add(plan.size);
        }
        let _ = &plan.media_type;
    }

    img_kind
        .validate_boot(
            img_machine_type,
            kernel_path.is_some(),
            aux_path.is_some(),
            img_ecid,
            img_boot_args.as_deref(),
            &img_devices,
        )
        .map_err(anyhow::Error::msg)?;
    if expected_kernel.is_some() && kernel_path.is_none() {
        anyhow::bail!("missing boot.kernel layer");
    }

    // Fallback: if the manifest annotated `org.naios.storage.startup-manifest.digest` without a
    // matching layer entry, still fetch that tiny blob so derived images inherit it seamlessly.
    if startup_manifest_path.is_none() {
        if let Some(ref sm_dig) = annotated_sm_digest {
            if let Ok(sm_bytes) = client.get_blob_bytes(sm_dig).await {
                if sha256_bytes(&sm_bytes).eq_ignore_ascii_case(sm_dig) {
                    let hex_hash = sm_dig.strip_prefix("sha256:").unwrap_or(sm_dig);
                    let blob_path = blobs_dir.join(hex_hash);
                    if !blob_path.is_file() {
                        let _ = tokio::fs::write(&blob_path, &sm_bytes).await;
                    }
                    let link_path = img_dir.join("startup-manifest.json");
                    if link_path.exists() || link_path.symlink_metadata().is_ok() {
                        let _ = tokio::fs::remove_file(&link_path).await;
                    }
                    #[cfg(unix)]
                    let _ = tokio::fs::symlink(&blob_path, &link_path).await;
                    #[cfg(not(unix))]
                    let _ = tokio::fs::copy(&blob_path, &link_path).await;
                    startup_manifest_path = Some(link_path);
                    startup_manifest_digest = Some(sm_dig.clone());
                }
            }
        }
    }

    let root_path = if effective_lazy {
        PathBuf::from(&oci_uri)
    } else {
        materialized_layers
            .last()
            .cloned()
            .unwrap_or_else(|| img_dir.clone())
    };
    let created_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    Ok(ImageRecord {
        content_version: None,
        name: local_name,
        backend: DiskBackendKind::OverlayBd,
        root_path,
        layers: materialized_layers,
        layer_refs,
        aux_path,
        aux_digest,
        storage_block_size,
        storage_prefetch,
        startup_manifest_path,
        startup_manifest_digest,
        ecid: img_ecid,
        kernel_path,
        lineage,
        boot_args: img_boot_args,
        oci_reference: Some(args.reference),
        oci_digest: Some(manifest_digest),
        devices: img_devices,
        kind: img_kind,
        rootfs_fs: img_rootfs_fs,
        machine_type: img_machine_type,
        runtime_config: img_runtime_config,
        recommend: img_recommend,
        warm_snapshot_id: None,
        build_provenance: None,
        virtual_size: total_size,
        created_at_unix_ms,
    })
}

fn sha256_bytes(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

async fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_image_ref_handles_tags_digests_and_schemes() {
        let r = ImageRef::parse("registry.example.com/nai/naios:26.5-gui").unwrap();
        assert_eq!(r.scheme, "https");
        assert_eq!(r.host, "registry.example.com");
        assert_eq!(r.repo, "nai/naios");
        assert_eq!(r.reference, "26.5-gui");
        assert_eq!(r.default_local_name(), "naios-26.5-gui");

        let r2 = ImageRef::parse("http://127.0.0.1:5000/ns/app@sha256:abcdef0123456789").unwrap();
        assert_eq!(r2.scheme, "http");
        assert_eq!(r2.host, "127.0.0.1:5000");
        assert_eq!(r2.repo, "ns/app");
        assert_eq!(r2.reference, "sha256:abcdef0123456789");
        assert_eq!(r2.default_local_name(), "app-abcdef012345");

        let r3 = ImageRef::parse("oci+http://192.0.2.10:15000/nai/macos:26.5-headless").unwrap();
        assert_eq!(r3.scheme, "http");
        assert_eq!(r3.host, "192.0.2.10:15000");
        assert_eq!(r3.repo, "nai/macos");
        assert_eq!(r3.reference, "26.5-headless");

        let r4 = ImageRef::parse("oci://ghcr.io/nai-vm/macos:26.5-gui").unwrap();
        assert_eq!(r4.scheme, "https");
        assert_eq!(r4.host, "ghcr.io");
        assert_eq!(r4.repo, "nai-vm/macos");
        assert_eq!(r4.reference, "26.5-gui");
    }

    #[test]
    fn parse_image_ref_expands_short_names_from_nai_config() {
        let cfg = NaiRegistryConfig {
            default_registry: Some("registry.example.com".into()),
            default_namespace: Some("nai".into()),
            ..Default::default()
        };
        let short = ImageRef::parse_with_config("naios:26.5-gui", &cfg).unwrap();
        assert_eq!(short.host, "registry.example.com");
        assert_eq!(short.repo, "nai/naios");
        assert_eq!(short.reference, "26.5-gui");

        let ns_only = ImageRef::parse_with_config("team/naios:26.5-gui", &cfg).unwrap();
        assert_eq!(ns_only.host, "registry.example.com");
        assert_eq!(ns_only.repo, "team/naios");
        assert_eq!(ns_only.reference, "26.5-gui");

        let explicit = ImageRef::parse_with_config("ghcr.io/foo/bar:v1", &cfg).unwrap();
        assert_eq!(explicit.host, "ghcr.io");
        assert_eq!(explicit.repo, "foo/bar");
        assert_eq!(explicit.reference, "v1");
    }

    #[test]
    fn nai_config_auth_overrides_docker_fallback() {
        let mut auths = BTreeMap::new();
        auths.insert(
            "registry.example.com".to_string(),
            AuthEntry {
                auth: Some(base64::engine::general_purpose::STANDARD.encode("nai-user:nai-pass")),
                ..Default::default()
            },
        );
        let cfg = NaiRegistryConfig {
            auths,
            ..Default::default()
        };
        let auth = resolve_auth("registry.example.com", &cfg, None, None).unwrap();
        assert_eq!(auth.username, "nai-user");
        assert_eq!(auth.password, "nai-pass");
    }

    #[test]
    fn parse_bearer_challenge_parses_headers() {
        let h = r#"Bearer realm="http://auth.example.com/v1/registry/token/",service="docker""#;
        let p = parse_bearer_challenge(h).unwrap();
        assert_eq!(
            p.get("realm").map(String::as_str),
            Some("http://auth.example.com/v1/registry/token/")
        );
        assert_eq!(p.get("service").map(String::as_str), Some("docker"));
    }

    #[tokio::test]
    async fn login_and_logout_persist_and_verify_basic_and_bearer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Spin up a local mock OCI v2 registry verifying Basic auth on /v2/
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t")
        );
        let expected_clone = expected_auth.clone();
        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let exp = expected_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains(&format!("authorization: {exp}"))
                        || req.contains(&format!("Authorization: {exp}"))
                    {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let reg_url = format!("http://{addr}");

        // Wrong password rejected
        let bad = login(tmp.path(), Some(&reg_url), "alice", "wrong", true).await;
        assert!(bad.is_err());

        // Right password verified and persisted with 0600 permissions
        let ok = login(tmp.path(), Some(&reg_url), "alice", "s3cr3t", true)
            .await
            .unwrap();
        assert_eq!(ok.registry, addr.to_string());
        assert!(ok.verified);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&ok.config_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let cfg = load_nai_config(tmp.path());
        let resolved = resolve_auth(&addr.to_string(), &cfg, None, None).unwrap();
        assert_eq!(resolved.username, "alice");
        assert_eq!(resolved.password, "s3cr3t");

        // Logout clears entry
        let out = logout(tmp.path(), Some(&reg_url)).unwrap();
        assert!(out.removed);
        let cfg2 = load_nai_config(tmp.path());
        assert!(lookup_auth_map(&cfg2.auths, &addr.to_string()).is_none());
    }

    #[tokio::test]
    async fn hybrid_external_and_local_oci_push_mounts_base_and_preserves_runtime_config() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let base_bytes = b"EXTERNAL-BASE-LAYER-DATA-0001".to_vec();
        let base_digest = format!("sha256:{}", hex::encode(Sha256::digest(&base_bytes)));
        let mut local_bytes = vec![0u8; 512];
        local_bytes[..8].copy_from_slice(b"ZFile\0\x01\0");
        local_bytes[76] = 1; // LZ4, despite the legacy .zstd.obd filename
        let local_digest = format!("sha256:{}", hex::encode(Sha256::digest(&local_bytes)));

        let blobs: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        blobs
            .lock()
            .unwrap()
            .insert(format!("org/base:{base_digest}"), base_bytes.clone());
        let uploads: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let manifests: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let mount_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let blobs_srv = Arc::clone(&blobs);
        let uploads_srv = Arc::clone(&uploads);
        let manifests_srv = Arc::clone(&manifests);
        let mount_hits_srv = Arc::clone(&mount_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let blobs = Arc::clone(&blobs_srv);
                let uploads = Arc::clone(&uploads_srv);
                let manifests = Arc::clone(&manifests_srv);
                let mount_hits = Arc::clone(&mount_hits_srv);
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end;
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&req_buf[..hdr_end]).into_owned();
                    let mut lines = hdr_str.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = req_buf[hdr_end..].to_vec();
                    while body.len() < content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);

                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    let resp: Vec<u8> = if method == "HEAD" && path.contains("/blobs/") {
                        let rest = path.strip_prefix("/v2/").unwrap_or("");
                        let (repo, dig) = rest.split_once("/blobs/").unwrap_or(("", ""));
                        if blobs.lock().unwrap().contains_key(&format!("{repo}:{dig}")) {
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                                .to_vec()
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    } else if method == "POST" && path.ends_with("/blobs/uploads/") {
                        let repo = path
                            .strip_prefix("/v2/")
                            .and_then(|s| s.strip_suffix("/blobs/uploads/"))
                            .unwrap_or("");
                        let mut mount_dig = None;
                        let mut from_repo = None;
                        for kv in query.split('&') {
                            if let Some((k, v)) = kv.split_once('=') {
                                let decoded = v
                                    .replace("%3A", ":")
                                    .replace("%3a", ":")
                                    .replace("%2F", "/")
                                    .replace("%2f", "/");
                                if k == "mount" {
                                    mount_dig = Some(decoded);
                                } else if k == "from" {
                                    from_repo = Some(decoded);
                                }
                            }
                        }
                        if let (Some(md), Some(fr)) = (mount_dig, from_repo) {
                            let src_data =
                                blobs.lock().unwrap().get(&format!("{fr}:{md}")).cloned();
                            if let Some(data) = src_data {
                                blobs.lock().unwrap().insert(format!("{repo}:{md}"), data);
                                mount_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                format!("HTTP/1.1 201 Created\r\nConnection: close\r\nDocker-Content-Digest: {md}\r\nContent-Length: 0\r\n\r\n").into_bytes()
                            } else {
                                format!("HTTP/1.1 202 Accepted\r\nConnection: close\r\nLocation: /v2/{repo}/blobs/uploads/u1\r\nContent-Length: 0\r\n\r\n").into_bytes()
                            }
                        } else {
                            format!("HTTP/1.1 202 Accepted\r\nConnection: close\r\nLocation: /v2/{repo}/blobs/uploads/u1\r\nContent-Length: 0\r\n\r\n").into_bytes()
                        }
                    } else if method == "PATCH" && path.contains("/blobs/uploads/") {
                        uploads
                            .lock()
                            .unwrap()
                            .entry(path.to_string())
                            .or_default()
                            .extend_from_slice(&body);
                        format!("HTTP/1.1 202 Accepted\r\nConnection: close\r\nLocation: {path}\r\nContent-Length: 0\r\n\r\n").into_bytes()
                    } else if method == "PUT" && path.contains("/blobs/uploads/") {
                        let repo = path
                            .strip_prefix("/v2/")
                            .and_then(|s| s.split_once("/blobs/uploads/"))
                            .map(|(r, _)| r)
                            .unwrap_or("");
                        let dig = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("digest="))
                            .map(|v| {
                                v.replace("%3A", ":")
                                    .replace("%3a", ":")
                                    .replace("%2F", "/")
                                    .replace("%2f", "/")
                            })
                            .unwrap_or_default();
                        let mut full = uploads.lock().unwrap().remove(path).unwrap_or_default();
                        full.extend_from_slice(&body);
                        blobs.lock().unwrap().insert(format!("{repo}:{dig}"), full);
                        format!("HTTP/1.1 201 Created\r\nConnection: close\r\nDocker-Content-Digest: {dig}\r\nContent-Length: 0\r\n\r\n").into_bytes()
                    } else if method == "PUT" && path.contains("/manifests/") {
                        let key = path.strip_prefix("/v2/").unwrap_or("").to_string();
                        let dig = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
                        manifests.lock().unwrap().insert(key, body);
                        format!("HTTP/1.1 201 Created\r\nConnection: close\r\nDocker-Content-Digest: {dig}\r\nContent-Length: 0\r\n\r\n").into_bytes()
                    } else if method == "GET" && path.contains("/manifests/") {
                        let key = path.strip_prefix("/v2/").unwrap_or("");
                        if let Some(m) = manifests.lock().unwrap().get(key).cloned() {
                            let dig = format!("sha256:{}", hex::encode(Sha256::digest(&m)));
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: {OCI_MANIFEST_MEDIA_TYPE}\r\nDocker-Content-Digest: {dig}\r\nContent-Length: {}\r\n\r\n",
                                m.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&m);
                            out
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    } else if method == "GET" && path.contains("/blobs/") {
                        let rest = path.strip_prefix("/v2/").unwrap_or("");
                        let (repo, dig) = rest.split_once("/blobs/").unwrap_or(("", ""));
                        if let Some(b) =
                            blobs.lock().unwrap().get(&format!("{repo}:{dig}")).cloned()
                        {
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                                b.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&b);
                            out
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    } else {
                        b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                            .to_vec()
                    };
                    let _ = sock.write_all(&resp).await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let local_layer = tmp.path().join("delta.zstd.obd");
        std::fs::write(&local_layer, &local_bytes).unwrap();

        let mut rc = ImageRuntimeConfig {
            workdir: Some("/srv/app".to_string()),
            cmd: vec!["/srv/app/run".to_string()],
            ..Default::default()
        };
        rc.env.insert("MODE".to_string(), "hybrid".to_string());

        let sm_path = tmp.path().join("startup-manifest.json");
        let sm_bytes = br#"{"schema_version":1,"virtual_size":8388608,"block_size_hint":262144,"ranges":[[0,65536]]}"#;
        std::fs::write(&sm_path, sm_bytes).unwrap();
        let expected_sm_digest = sha256_bytes(sm_bytes);

        let kc_path = tmp.path().join("kernelcache.im4p");
        let kc_bytes = b"\xcf\xfa\xed\xfemock-naios-xnu-kernelcache-payload";
        std::fs::write(&kc_path, kc_bytes).unwrap();
        let expected_kc_digest = sha256_bytes(kc_bytes);

        let push_events: Arc<Mutex<Vec<LayerProgress>>> = Arc::new(Mutex::new(Vec::new()));
        let push_sink_events = Arc::clone(&push_events);
        let push_sink: ProgressSink = Arc::new(move |lp: LayerProgress| {
            push_sink_events.lock().unwrap().push(lp);
        });
        let push_res = push_oci_image_with_progress(
            tmp.path(),
            PushArgs {
                reference: format!("http://{addr}/org/app:v1"),
                layers: Vec::new(),
                layer_refs: vec![
                    LayerRef::External {
                        oci_ref: format!("http://{addr}/org/base:v1"),
                        digest: base_digest.clone(),
                        size_bytes: base_bytes.len() as u64,
                        media_type: None,
                        title: Some("base.zstd.obd".to_string()),
                    },
                    LayerRef::Local {
                        path: local_layer,
                        digest: Some(local_digest.clone()),
                        size_bytes: Some(local_bytes.len() as u64),
                    },
                ],
                aux_disk: None,
                kernel_path: Some(kc_path),
                lineage: ImageLineage {
                    os_version: Some("26.5".to_string()),
                    os_build: Some("25F71".to_string()),
                    dyld_uuid: Some("E4F81234-5678-90AB-CDEF-1234567890AB".to_string()),
                    variant: Some("minimal".to_string()),
                    kernel_type: Some("naios-xnu".to_string()),
                    kernel_digest: None,
                },
                ecid: Some(99),
                boot_args: Some("-v".to_string()),
                extra_tags: Vec::new(),
                devices: Default::default(),
                image_kind: ImageKind::System,
                rootfs_fs: RootfsFsKind::Apfs,
                machine_type: MachineType::VmappleV1,
                runtime_config: Some(rc.clone()),
                recommend: Some(nai_protocol::ImageRecommendConfig {
                    cpus: Some(8),
                    memory_mb: Some(16384),
                }),
                block_size_hint: Some(262_144),
                prefetch_hint: None,
                startup_manifest_path: Some(sm_path),
                extra_annotations: BTreeMap::new(),
                username: None,
                password: None,
            },
            Some(push_sink),
        )
        .await
        .unwrap();

        // Per-layer push progress: every layer bar must reach a terminal state with byte totals.
        {
            let events = push_events.lock().unwrap();
            assert!(
                !events.is_empty(),
                "push must emit per-layer progress events"
            );
            assert!(
                events.iter().any(|e| e.phase == LayerPhase::Hashing),
                "push must report hashing progress"
            );
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e.phase, LayerPhase::Uploading | LayerPhase::Cached)),
                "push must report upload/cached progress"
            );
            assert!(
                events.iter().any(|e| e.phase == LayerPhase::Done),
                "push must report a completed layer"
            );
        }
        assert_eq!(push_res["layers"].as_array().map(|a| a.len()), Some(4));
        assert_eq!(push_res["layers"][0]["mediaType"], NAI_LAYER_MEDIA_TYPE);
        assert_eq!(push_res["layers"][1]["mediaType"], NAI_LZ4_LAYER_MEDIA_TYPE);
        assert_eq!(push_res["layers"][1]["digest"], local_digest);
        assert!(blobs.lock().unwrap().values().any(|bytes| {
            serde_json::from_slice::<Value>(bytes).is_ok_and(|cfg| cfg["compression"] == "mixed")
        }));
        // External base layer MUST have used cross-repo blob mount (zero re-upload)!
        assert_eq!(
            mount_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "expected cross-repo blob mount for External base layer"
        );

        // Now lazy-pull `org/app:v1` back and verify `runtime_config`, `layer_refs`,
        // detached `kernelcache.im4p`, `ImageLineage`, AND Startup Manifest all survived `--lazy`!
        let pull_dir = tempfile::tempdir().unwrap();
        let pulled = pull_oci_image(
            pull_dir.path(),
            PullArgs {
                reference: format!("http://{addr}/org/app:v1"),
                local_name: Some("pulled:v1".to_string()),
                username: None,
                password: None,
                lazy: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(pulled.layer_refs.len(), 2);
        assert!(pulled.layer_refs[0].is_external());
        assert_eq!(pulled.layer_refs[0].digest(), Some(base_digest.as_str()));
        assert_eq!(pulled.layer_refs[1].digest(), Some(local_digest.as_str()));
        assert_eq!(pulled.runtime_config, rc);
        assert_eq!(
            pulled.recommend,
            Some(nai_protocol::ImageRecommendConfig {
                cpus: Some(8),
                memory_mb: Some(16384),
            })
        );
        assert_eq!(pulled.ecid, Some(99));
        assert_eq!(pulled.boot_args.as_deref(), Some("-v"));
        assert_eq!(pulled.storage_block_size, Some(262_144));
        assert_eq!(pulled.storage_prefetch.as_deref(), Some("startup-manifest"));
        assert_eq!(
            pulled.startup_manifest_digest.as_deref(),
            Some(expected_sm_digest.as_str())
        );
        let pulled_sm = pulled
            .startup_manifest_path
            .as_ref()
            .expect("lazy pull must materialize startup-manifest.json locally");
        assert_eq!(std::fs::read(pulled_sm).unwrap(), sm_bytes);
        let pulled_kc = pulled
            .kernel_path
            .as_ref()
            .expect("lazy pull must materialize kernelcache.im4p locally");
        assert_eq!(std::fs::read(pulled_kc).unwrap(), kc_bytes);
        assert_eq!(pulled.lineage.os_version.as_deref(), Some("26.5"));
        assert_eq!(pulled.lineage.os_build.as_deref(), Some("25F71"));
        assert_eq!(
            pulled.lineage.dyld_uuid.as_deref(),
            Some("E4F81234-5678-90AB-CDEF-1234567890AB")
        );
        assert_eq!(pulled.lineage.variant.as_deref(), Some("minimal"));
        assert_eq!(pulled.lineage.kernel_type.as_deref(), Some("naios-xnu"));
        assert_eq!(
            pulled.lineage.kernel_digest.as_deref(),
            Some(expected_kc_digest.as_str())
        );

        // Also verify PureDarwin DirectKernel + Ext4 image with ZERO aux/ECID roundtrips cleanly!
        let pd_layer = tmp.path().join("puredarwin-ext4.zstd.obd");
        // Valid ZFile v1 header (CompressOptions at offset 72, algo=2 => zstd), as required
        // by `nai_oci::encoding::LayerEncoding::detect` on push/pull.
        let mut pd_bytes = vec![0u8; 77];
        pd_bytes[..8].copy_from_slice(b"ZFile\0\x01\0");
        pd_bytes[76] = 2;
        std::fs::write(&pd_layer, &pd_bytes).unwrap();
        let pd_kc = tmp.path().join("kernel");
        let pd_kc_bytes = b"\xcf\xfa\xed\xfepuredarwin-arm64-mh-fileset";
        std::fs::write(&pd_kc, pd_kc_bytes).unwrap();
        let system_image = || PushArgs {
            reference: format!("http://{addr}/nai-vm/puredarwin:minimal"),
            layers: Vec::new(),
            layer_refs: vec![LayerRef::Local {
                path: pd_layer.clone(),
                digest: None,
                size_bytes: Some(pd_bytes.len() as u64),
            }],
            aux_disk: None,
            kernel_path: Some(pd_kc.clone()),
            lineage: ImageLineage {
                variant: Some("puredarwin-minimal".to_string()),
                ..Default::default()
            },
            ecid: None,
            boot_args: Some("serial=3 -nogzalloc_mode".to_string()),
            extra_tags: Vec::new(),
            devices: Default::default(),
            image_kind: ImageKind::System,
            rootfs_fs: RootfsFsKind::Ext4,
            machine_type: MachineType::NaiVirtArm64V1,
            runtime_config: None,
            recommend: None,
            extra_annotations: Default::default(),
            block_size_hint: None,
            prefetch_hint: None,
            startup_manifest_path: None,
            username: None,
            password: None,
        };
        push_oci_image(tmp.path(), system_image()).await.unwrap();

        let pd_pull_dir = tempfile::tempdir().unwrap();
        let pd_pulled = pull_oci_image(
            pd_pull_dir.path(),
            PullArgs {
                reference: format!("http://{addr}/nai-vm/puredarwin:minimal"),
                local_name: Some("puredarwin:minimal".to_string()),
                username: None,
                password: None,
                lazy: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(pd_pulled.machine_type, MachineType::NaiVirtArm64V1);
        assert_eq!(pd_pulled.rootfs_fs, RootfsFsKind::Ext4);
        assert!(pd_pulled.aux_path.is_none());
        assert!(pd_pulled.ecid.is_none());
        assert_eq!(
            pd_pulled.boot_args.as_deref(),
            Some("serial=3 -nogzalloc_mode")
        );
        let pd_pulled_kc = pd_pulled
            .kernel_path
            .as_ref()
            .expect("DirectKernel lazy pull must materialize kernel locally");
        assert_eq!(std::fs::read(pd_pulled_kc).unwrap(), pd_kc_bytes);

        // iOS is a system image with a separate template, no detached kernel.
        let reference = format!("http://{addr}/nai-vm/ios:phone");
        let template = tmp.path().join("phone.tar");
        std::fs::write(&template, b"phone-template").unwrap();
        push_oci_image(
            tmp.path(),
            PushArgs {
                reference: reference.clone(),
                machine_type: MachineType::Vphone600apV1,
                rootfs_fs: RootfsFsKind::Apfs,
                aux_disk: Some(template),
                kernel_path: None,
                boot_args: None,
                lineage: Default::default(),
                ..system_image()
            },
        )
        .await
        .unwrap();
        let phone = pull_oci_image(
            pd_pull_dir.path(),
            PullArgs {
                reference,
                local_name: Some("ios:phone".into()),
                username: None,
                password: None,
                lazy: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(phone.machine_type, MachineType::Vphone600apV1);
        assert_eq!(phone.kind, ImageKind::System);
        assert!(phone.kernel_path.is_none());
        assert_eq!(
            std::fs::read(phone.aux_path.unwrap()).unwrap(),
            b"phone-template"
        );
    }

    #[tokio::test]
    async fn pull_with_progress_emits_per_layer_events() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let layer_a = vec![1u8; 4096];
        let layer_b = vec![2u8; 8192];
        let cfg = br#"{"architecture":"arm64","os":"darwin","imageKind":"system","rootfsFs":"apfs","boot":{"machine":"vmapple-v1"}}"#.to_vec();
        let da = sha256_bytes(&layer_a);
        let db = sha256_bytes(&layer_b);
        let dc = sha256_bytes(&cfg);
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {"mediaType": NAI_CONFIG_MEDIA_TYPE, "digest": dc, "size": cfg.len()},
            "layers": [
                {"mediaType": NAI_LAYER_MEDIA_TYPE, "digest": da, "size": layer_a.len(),
                 "annotations": {"org.opencontainers.image.title": "base.obd", "io.nai.layer.role": "overlaybd"}},
                {"mediaType": NAI_LAYER_MEDIA_TYPE, "digest": db, "size": layer_b.len(),
                 "annotations": {"org.opencontainers.image.title": "top.obd", "io.nai.layer.role": "overlaybd"}}
            ]
        })
        .to_string()
        .into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let blobs = vec![
            (format!("/v2/org/app/blobs/{dc}"), cfg.clone()),
            (format!("/v2/org/app/blobs/{da}"), layer_a.clone()),
            (format!("/v2/org/app/blobs/{db}"), layer_b.clone()),
        ];
        let manifest_srv = manifest.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let manifest = manifest_srv.clone();
                let blobs = blobs.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let first = String::from_utf8_lossy(&buf)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let mut parts = first.split_whitespace();
                    let _method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let (path, _query) = target.split_once('?').unwrap_or((target, ""));
                    let body: Vec<u8> = if path.contains("/manifests/") {
                        manifest.clone()
                    } else if let Some((_, data)) = blobs.iter().find(|(p, _)| p == path) {
                        data.clone()
                    } else {
                        Vec::new()
                    };
                    let head = if body.is_empty() {
                        "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                            .to_string()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        )
                    };
                    let mut out = head.into_bytes();
                    out.extend_from_slice(&body);
                    let _ = sock.write_all(&out).await;
                });
            }
        });

        let events: Arc<Mutex<Vec<LayerProgress>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&events);
        let sink: ProgressSink = Arc::new(move |lp: LayerProgress| {
            sink_events.lock().unwrap().push(lp);
        });

        let tmp = tempfile::tempdir().unwrap();
        let rec = pull_oci_image_with_progress(
            tmp.path(),
            PullArgs {
                reference: format!("http://{addr}/org/app:v1"),
                local_name: None,
                username: None,
                password: None,
                lazy: false,
            },
            Some(sink),
        )
        .await
        .unwrap();
        assert_eq!(rec.layers.len(), 2);

        let events = events.lock().unwrap();
        for (idx, size) in [
            (0usize, layer_a.len() as u64),
            (1usize, layer_b.len() as u64),
        ] {
            let for_layer: Vec<_> = events.iter().filter(|e| e.index == idx).collect();
            assert!(
                for_layer.iter().any(|e| e.phase == LayerPhase::Waiting),
                "missing Waiting event for layer {idx}"
            );
            assert!(
                for_layer.iter().any(|e| e.phase == LayerPhase::Downloading),
                "missing Downloading event for layer {idx}"
            );
            let done = for_layer
                .iter()
                .rev()
                .find(|e| e.phase == LayerPhase::Done)
                .expect("missing Done event");
            assert_eq!(done.bytes_done, size);
            assert_eq!(done.bytes_total, size);
            let mut last = 0;
            for e in for_layer
                .iter()
                .filter(|e| e.phase == LayerPhase::Downloading)
            {
                assert!(e.bytes_done >= last, "progress must be monotonic");
                last = e.bytes_done;
            }
        }

        // Re-pulling with `lazy: true` when all disk blobs are already cached locally must keep
        // the image materialized (`Local`) instead of downgrading it to an `oci://` lazy stack.
        let lazy_rec = pull_oci_image_with_progress(
            tmp.path(),
            PullArgs {
                reference: format!("http://{addr}/org/app:v1"),
                local_name: None,
                username: None,
                password: None,
                lazy: true,
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(lazy_rec.layers.len(), 2);
        assert!(lazy_rec.layer_refs.iter().all(|r| !r.is_external()));
        assert!(!lazy_rec.root_path.display().to_string().starts_with("oci"));
    }
}
