use anyhow::{bail, Context, Result};
use nai_protocol::{RpcRequest, RpcResponse};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Client abstraction for talking to `nai-manager` (and, during transition to `~/.nai/nai.sock`,
/// per-VM `nai-vmm` control sockets).
///
/// Every call unwraps the JSON-RPC envelope and converts `RpcResponse.error` into a Rust `Err`
/// so CLI commands never silently exit 0 on server errors.
#[derive(Clone, Debug)]
pub struct NaiClient {
    data_dir: PathBuf,
    manager_sock: PathBuf,
}

impl NaiClient {
    pub fn new(data_dir: PathBuf) -> Self {
        let manager_sock = data_dir.join("manager.sock");
        Self {
            data_dir,
            manager_sock,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn manager_sock(&self) -> &Path {
        &self.manager_sock
    }

    /// Resolve a per-VM control socket: explicit override -> `NAI_CTRL_SOCK` -> default path.
    pub fn resolve_ctrl_sock(&self, vm_id: &str, explicit: Option<&Path>) -> PathBuf {
        resolve_ctrl_sock(&self.data_dir, vm_id, explicit)
    }

    /// Call `nai-manager`, auto-starting it unless `NAI_NO_AUTOSTART=1`.
    pub async fn call_manager(&self, method: &str, params: Value) -> Result<Value> {
        let autostart_disabled = std::env::var("NAI_NO_AUTOSTART").as_deref() == Ok("1");
        if !autostart_disabled && UnixStream::connect(&self.manager_sock).await.is_err() {
            self.ensure_manager_running().await?;
        }
        let resp = send_rpc_raw(&self.manager_sock, method, params).await?;
        unwrap_rpc_response(method, resp)
    }

    /// Call `nai-manager` and deserialize the unwrapped `result` payload.
    pub async fn call_manager_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T> {
        let val = self.call_manager(method, params).await?;
        serde_json::from_value(val)
            .with_context(|| format!("decode `{method}` response payload"))
    }

    /// Ping `nai-manager` directly without auto-starting it.
    pub async fn ping_direct(&self) -> Result<Value> {
        let resp = send_rpc_raw(&self.manager_sock, "ping", serde_json::json!({})).await?;
        unwrap_rpc_response("ping", resp)
    }

    /// Call a per-VM `nai-vmm` control socket directly and unwrap the response.
    pub async fn call_vmm(
        &self,
        vm_id: &str,
        ctrl_sock: Option<&Path>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let sock = self.resolve_ctrl_sock(vm_id, ctrl_sock);
        let resp = send_rpc_raw(&sock, method, params).await?;
        unwrap_rpc_response(method, resp)
    }

    /// Start `nai-manager` detached if `manager.sock` is not yet listening.
    pub async fn ensure_manager_running(&self) -> Result<()> {
        if UnixStream::connect(&self.manager_sock).await.is_ok() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("create data dir {}", self.data_dir.display()))?;
        let manager_bin = find_internal_bin("nai-manager");
        let log_path = self.data_dir.join("manager.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("open {}", log_path.display()))?;
        let log_err = log_file.try_clone()?;

        let mut cmd = Command::new(&manager_bin);
        cmd.arg("--data-dir")
            .arg(&self.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd.spawn()
            .with_context(|| format!("auto-start `nai-manager` ({})", manager_bin.display()))?;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if UnixStream::connect(&self.manager_sock).await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!(
            "auto-started `nai-manager` but {} did not become ready within 3s (check {})",
            self.manager_sock.display(),
            log_path.display()
        );
    }
}

pub fn resolve_ctrl_sock(data_dir: &Path, vm_id: &str, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if vm_id.ends_with(".sock") || vm_id.contains('/') {
        return PathBuf::from(vm_id);
    }
    if let Ok(env_sock) = std::env::var("NAI_CTRL_SOCK") {
        if !env_sock.is_empty() {
            return PathBuf::from(env_sock);
        }
    }
    let default = data_dir
        .join("run")
        .join(vm_id)
        .join(format!("vm-{vm_id}.ctrl.sock"));
    if default.exists() {
        return default;
    }
    let tmp = PathBuf::from(format!("/tmp/nai-{vm_id}.ctrl.sock"));
    if tmp.exists() {
        return tmp;
    }
    default
}

/// Locate an internal runtime binary (`nai-manager`, `nai-vmm`):
/// sibling of `nai` -> `../libexec/nai/<name>` -> `$PATH`.
pub fn find_internal_bin(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
            if let Some(prefix) = dir.parent() {
                let libexec = prefix.join("libexec").join("nai").join(name);
                if libexec.is_file() {
                    return libexec;
                }
            }
        }
    }
    PathBuf::from(name)
}

pub fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join(".nai")
}

pub fn unwrap_rpc_response(method: &str, resp: RpcResponse) -> Result<Value> {
    if let Some(err) = resp.error {
        bail!("{}", err.message);
    }
    Ok(resp.result.unwrap_or_else(|| {
        serde_json::json!({ "ok": true, "method": method })
    }))
}

async fn send_rpc_raw(sock: &Path, method: &str, params: Value) -> Result<RpcResponse> {
    let mut stream = UnixStream::connect(sock).await.with_context(|| {
        format!(
            "connect to {} (is `nai-manager` or `nai-vmm` running?)",
            sock.display()
        )
    })?;
    let req = RpcRequest {
        id: 1,
        method: method.to_string(),
        params,
    };
    let mut bytes = serde_json::to_vec(&req)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        bail!("connection to {} closed without response", sock.display());
    }
    let resp: RpcResponse = serde_json::from_str(line.trim())
        .with_context(|| format!("invalid JSON-RPC response from {}", sock.display()))?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_rpc_response_returns_err_on_rpc_error() {
        let resp = RpcResponse::err(1, -32000, "unknown vm 'ghost'");
        let err = unwrap_rpc_response("inspect_vm", resp).unwrap_err();
        assert_eq!(err.to_string(), "unknown vm 'ghost'");
    }

    #[test]
    fn unwrap_rpc_response_strips_envelope() {
        let resp = RpcResponse::ok(1, serde_json::json!({ "vm_id": "dev1" }));
        let val = unwrap_rpc_response("start_vm", resp).unwrap();
        assert_eq!(val["vm_id"], "dev1");
        assert!(val.get("id").is_none());
        assert!(val.get("result").is_none());
    }
}
