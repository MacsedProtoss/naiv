//! HMAC-SHA256 traffic access token manager for private Mode A ingress (`allowPublicTraffic: false`).
//!
//! Derivation matches `agentenv/src/sandbox/access.rs`:
//! `hex(HMAC-SHA256(seed, "sandbox-traffic-" + vm_id))`.

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::path::Path;
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

const TRAFFIC_ACCESS_TOKEN_PREFIX: &str = "sandbox-traffic";
const MANAGED_SEED_REL_PATH: &str = "secrets/access-token-seed";
const SEED_BYTES: usize = 32;

/// Generates and verifies per-VM Mode A ingress traffic tokens using constant-time HMAC-SHA256.
#[derive(Clone)]
pub struct AccessTokenManager {
    seed: Vec<u8>,
}

impl std::fmt::Debug for AccessTokenManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessTokenManager(<redacted>)")
    }
}

impl AccessTokenManager {
    pub fn from_seed(seed: &str) -> Result<Arc<Self>> {
        let trimmed = seed.trim();
        if trimmed.is_empty() {
            bail!("access token seed must not be empty");
        }
        Ok(Arc::new(Self {
            seed: trimmed.as_bytes().to_vec(),
        }))
    }

    /// Load an explicit seed (from `--access-token-seed` / `NAI_ACCESS_TOKEN_SEED`), or read/create
    /// the node-local managed seed at `<data_dir>/secrets/access-token-seed` (mode `0600`).
    pub fn load_or_create(data_dir: &Path, explicit_seed: Option<&str>) -> Result<Arc<Self>> {
        if let Some(seed) = explicit_seed
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Self::from_seed(seed);
        }

        let seed_path = data_dir.join(MANAGED_SEED_REL_PATH);
        if seed_path.is_file() {
            let contents = std::fs::read_to_string(&seed_path)
                .with_context(|| format!("read access token seed {}", seed_path.display()))?;
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return Self::from_seed(trimmed);
            }
        }

        if let Some(parent) = seed_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create secrets dir {}", parent.display()))?;
        }
        let mut raw = [0u8; SEED_BYTES];
        rand::thread_rng().fill_bytes(&mut raw);
        let hex_seed = hex::encode(raw);

        let tmp = seed_path.with_extension("tmp");
        std::fs::write(&tmp, format!("{hex_seed}\n"))
            .with_context(|| format!("write temp access token seed {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &seed_path)
            .with_context(|| format!("persist access token seed {}", seed_path.display()))?;

        Self::from_seed(&hex_seed)
    }

    pub fn generate_traffic_token(&self, vm_id: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.seed).expect("HMAC-SHA256 accepts keys of any length");
        mac.update(format!("{TRAFFIC_ACCESS_TOKEN_PREFIX}-{vm_id}").as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn verify_traffic_token(&self, vm_id: &str, candidate: &str) -> bool {
        let mut decoded = [0u8; 32];
        let hex_ok = hex::decode_to_slice(candidate.trim(), &mut decoded).is_ok();
        let mut mac =
            HmacSha256::new_from_slice(&self.seed).expect("HMAC-SHA256 accepts keys of any length");
        mac.update(format!("{TRAFFIC_ACCESS_TOKEN_PREFIX}-{vm_id}").as_bytes());
        // Keep verification constant-time regardless of hex decode validity.
        mac.verify_slice(&decoded).is_ok() && hex_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_deterministic_hmac_tokens() {
        let mgr = AccessTokenManager::from_seed("test-shared-seed-1234").unwrap();
        let tok = mgr.generate_traffic_token("vm-alpha");
        assert_eq!(tok.len(), 64);
        assert!(mgr.verify_traffic_token("vm-alpha", &tok));
        assert!(!mgr.verify_traffic_token("vm-beta", &tok));
        assert!(!mgr.verify_traffic_token("vm-alpha", "not-hex"));
        assert!(!mgr.verify_traffic_token("vm-alpha", &"0".repeat(64)));
    }

    #[test]
    fn persists_managed_seed_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let m1 = AccessTokenManager::load_or_create(dir.path(), None).unwrap();
        let m2 = AccessTokenManager::load_or_create(dir.path(), None).unwrap();
        assert_eq!(
            m1.generate_traffic_token("vm-1"),
            m2.generate_traffic_token("vm-1")
        );
    }
}
