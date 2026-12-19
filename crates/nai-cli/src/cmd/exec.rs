//! `nai exec` and `nai connect`: full-duplex streaming command execution & interactive PTY shell
//! over RFC 6455 WebSocket `GET /v1/vms/{id}/exec` on `~/.nai/nai.sock`.

use crate::client::{percent_encode, NaiClient};
use crate::error::ExitCodeError;
use crate::output::OutputCtx;
use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use nai_protocol::ws::WsMessage;
use nai_protocol::{
    decode_exit_payload, encode_resize_payload, encode_signal_payload, posix_exit_code,
    AgentExecStreamParams, AgentStreamTag, VmRecord, VmState,
};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Args, Debug)]
pub struct ExecArgs {
    /// Target running VM ID.
    pub vm: String,
    /// Keep STDIN open even if not attached.
    #[arg(short = 'i', long)]
    pub interactive: bool,
    /// Allocate a pseudo-TTY.
    #[arg(short = 't', long)]
    pub tty: bool,
    /// Detached mode: run command in the background inside the guest.
    #[arg(short = 'd', long)]
    pub detach: bool,
    /// Username or UID (`<name|uid>[:<group|gid>]`).
    #[arg(short = 'u', long)]
    pub user: Option<String>,
    /// Working directory inside the guest.
    #[arg(short = 'w', long)]
    pub workdir: Option<String>,
    /// Set environment variables (`KEY=VALUE` or `KEY` to forward from host).
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    /// Command and arguments to run inside the guest.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ConnectArgs {
    /// Target running VM ID.
    pub vm: String,
    /// Username or UID (`<name|uid>[:<group|gid>]`).
    #[arg(short = 'u', long)]
    pub user: Option<String>,
    /// Working directory inside the guest.
    #[arg(short = 'w', long)]
    pub workdir: Option<String>,
    /// Set environment variables (`KEY=VALUE` or `KEY` to forward from host).
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    /// Login shell path inside the guest (defaults to `/bin/zsh`).
    #[arg(long, default_value = "/bin/zsh")]
    pub shell: String,
}

/// Parse Docker-style `-e KEY=VAL` or `-e KEY` (inherit from host env).
pub fn parse_env_flags(raw: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in raw {
        if let Some((k, v)) = item.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        } else if let Ok(v) = std::env::var(item) {
            out.push((item.clone(), v));
        }
    }
    out
}

/// Look up a VM via `~/.nai/nai.sock` (`GET /v1/vms/{id}`) and ensure it is currently `Running`.
pub async fn resolve_running_vm(client: &NaiClient, vm_id: &str) -> Result<VmRecord> {
    let val: Value = client
        .get_json(&format!("/v1/vms/{}", percent_encode(vm_id)))
        .await?;
    let rec: VmRecord = serde_json::from_value(
        val.get("record")
            .cloned()
            .context("GET /v1/vms/{id} missing record")?,
    )?;
    if rec.state != VmState::Running {
        bail!(
            "VM '{}' is not running (state: {:?}); start or resume it first",
            rec.vm_id,
            rec.state
        );
    }
    Ok(rec)
}

pub async fn handle_exec(client: &NaiClient, args: ExecArgs, out: OutputCtx) -> Result<()> {
    let rec = resolve_running_vm(client, &args.vm).await?;
    let (cmd, cmd_args) = args
        .command
        .split_first()
        .ok_or_else(|| anyhow!("missing command"))?;
    let (cols, rows) = if args.tty {
        query_tty_size()
            .map(|(c, r)| (Some(c), Some(r)))
            .unwrap_or((Some(80), Some(24)))
    } else {
        (None, None)
    };
    let params = AgentExecStreamParams {
        cmd: cmd.clone(),
        args: cmd_args.to_vec(),
        env: parse_env_flags(&args.env),
        workdir: args.workdir,
        user: args.user,
        stdin: args.interactive || args.tty,
        tty: args.tty,
        cols,
        rows,
        detach: args.detach,
    };

    let res = exec_stream_via_api(client, &rec.vm_id, params, Duration::from_secs(0)).await?;
    if args.detach {
        if out.is_json() {
            out.print_json(&json!({
                "vm_id": rec.vm_id,
                "detached": true,
                "detail": res.detached_output,
            }))?;
        } else if let Some(msg) = res.detached_output {
            out.print_id(&msg);
        }
        return Ok(());
    }

    if res.exit_code != 0 {
        return Err(ExitCodeError::silent(res.exit_code).into());
    }
    Ok(())
}

pub async fn handle_connect(client: &NaiClient, args: ConnectArgs, out: OutputCtx) -> Result<()> {
    let exec_args = ExecArgs {
        vm: args.vm,
        interactive: true,
        tty: true,
        detach: false,
        user: args.user,
        workdir: args.workdir,
        env: args.env,
        command: vec![args.shell, "-l".to_string()],
    };
    handle_exec(client, exec_args, out).await
}

pub struct ExecStreamOutcome {
    pub exit_code: i32,
    pub detached_output: Option<String>,
}

/// Run an `exec_stream` session attached to this process's stdio/TTY via
/// WebSocket `GET /v1/vms/{id}/exec` on `~/.nai/nai.sock`.
pub async fn exec_stream_via_api(
    client: &NaiClient,
    vm_id: &str,
    mut params: AgentExecStreamParams,
    retry_timeout: Duration,
) -> Result<ExecStreamOutcome> {
    let local_stdin_is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    if params.tty && params.cols.is_none() {
        if let Some((c, r)) = query_tty_size() {
            params.cols = Some(c);
            params.rows = Some(r);
        }
    }

    let deadline = Instant::now() + retry_timeout;
    loop {
        match run_ws_exec_once(client, vm_id, &params, local_stdin_is_tty).await {
            Ok(outcome) => return Ok(outcome),
            Err(ExecAttemptError::TransientBeforeOutput(e)) if Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(ExecAttemptError::TransientBeforeOutput(e))
            | Err(ExecAttemptError::Fatal(e)) => return Err(e),
        }
    }
}

enum ExecAttemptError {
    TransientBeforeOutput(anyhow::Error),
    Fatal(anyhow::Error),
}

async fn run_ws_exec_once(
    client: &NaiClient,
    vm_id: &str,
    params: &AgentExecStreamParams,
    local_stdin_is_tty: bool,
) -> std::result::Result<ExecStreamOutcome, ExecAttemptError> {
    let ws_path = format!("/v1/vms/{}/exec", percent_encode(vm_id));
    let mut ws = client
        .open_ws(&ws_path)
        .await
        .map_err(ExecAttemptError::TransientBeforeOutput)?;

    let init_json = serde_json::to_string(params)
        .map_err(|e| ExecAttemptError::Fatal(e.into()))?;
    ws.write_text(&init_json)
        .await
        .map_err(|e| ExecAttemptError::TransientBeforeOutput(e.into()))?;

    if params.detach {
        loop {
            match ws
                .read_message()
                .await
                .map_err(|e| ExecAttemptError::Fatal(e.into()))?
            {
                Some(WsMessage::Text(text)) => {
                    let ack: Value = serde_json::from_str(&text)
                        .with_context(|| format!("invalid detached exec ack: {text}"))
                        .map_err(ExecAttemptError::Fatal)?;
                    if !ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                        let err = ack
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("guest exec failed");
                        return Err(ExecAttemptError::Fatal(anyhow!("{err}")));
                    }
                    let detail = ack
                        .get("output")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    return Ok(ExecStreamOutcome {
                        exit_code: 0,
                        detached_output: detail,
                    });
                }
                Some(WsMessage::Binary(frame)) if !frame.is_empty() => {
                    if AgentStreamTag::from_u8(frame[0]) == Some(AgentStreamTag::Error) {
                        let msg = String::from_utf8_lossy(&frame[1..]).into_owned();
                        if msg.contains("connect nai-agent") || msg.contains("dial ") {
                            return Err(ExecAttemptError::TransientBeforeOutput(anyhow!("{msg}")));
                        }
                        return Err(ExecAttemptError::Fatal(anyhow!("guest exec failed: {msg}")));
                    }
                }
                Some(WsMessage::Ping(p)) => {
                    let _ = ws.write_message(&WsMessage::Pong(p)).await;
                }
                Some(WsMessage::Close(_)) | None => {
                    return Err(ExecAttemptError::TransientBeforeOutput(anyhow!(
                        "daemon closed exec WebSocket before detached ack"
                    )));
                }
                Some(_) => {}
            }
        }
    }

    // Put local terminal into raw mode for PTY sessions (restored unconditionally on Drop).
    let _raw_guard = if params.tty && local_stdin_is_tty {
        RawModeGuard::enter(libc::STDIN_FILENO).ok()
    } else {
        None
    };

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

    // Optional SIGWINCH watcher for PTY resize
    let winch_task = if params.tty && local_stdin_is_tty {
        let tx_rz = tx.clone();
        Some(tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            {
                while sig.recv().await.is_some() {
                    if let Some((c, r)) = query_tty_size() {
                        let mut frame = Vec::with_capacity(5);
                        frame.push(AgentStreamTag::Resize as u8);
                        frame.extend_from_slice(&encode_resize_payload(c, r));
                        let _ = tx_rz.send(frame).await;
                    }
                }
            }
        }))
    } else {
        None
    };

    // Forward SIGINT / SIGTERM to remote non-TTY command
    let signal_task = if !params.tty {
        let tx_sig = tx.clone();
        Some(tokio::spawn(async move {
            let mut sigint =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            loop {
                tokio::select! {
                    Some(()) = async {
                        match sigint.as_mut() {
                            Some(s) => s.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let mut frame = Vec::with_capacity(2);
                        frame.push(AgentStreamTag::Signal as u8);
                        frame.extend_from_slice(&encode_signal_payload(libc::SIGINT));
                        let _ = tx_sig.send(frame).await;
                    }
                    Some(()) = async {
                        match sigterm.as_mut() {
                            Some(s) => s.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let mut frame = Vec::with_capacity(2);
                        frame.push(AgentStreamTag::Signal as u8);
                        frame.extend_from_slice(&encode_signal_payload(libc::SIGTERM));
                        let _ = tx_sig.send(frame).await;
                    }
                }
            }
        }))
    } else {
        None
    };

    // Stdin reader thread using poll(2) so it stops cleanly the moment the remote process exits
    // (never leaving a dangling read on STDIN_FILENO after RawModeGuard drops).
    let stop_stdin = Arc::new(AtomicBool::new(false));
    let stdin_thread = if params.stdin || params.tty {
        let tx_in = tx.clone();
        let stop = Arc::clone(&stop_stdin);
        Some(std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while !stop.load(Ordering::Relaxed) {
                let mut pfd = libc::pollfd {
                    fd: libc::STDIN_FILENO,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                    let n = unsafe {
                        libc::read(
                            libc::STDIN_FILENO,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n > 0 {
                        let mut frame = Vec::with_capacity(1 + n as usize);
                        frame.push(AgentStreamTag::Stdin as u8);
                        frame.extend_from_slice(&buf[..n as usize]);
                        if tx_in.blocking_send(frame).is_err() {
                            break;
                        }
                    } else if n == 0 {
                        let _ = tx_in.blocking_send(vec![AgentStreamTag::StdinEof as u8]);
                        break;
                    } else {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };

    let mut exit_code: Option<i32> = None;
    let mut remote_err: Option<String> = None;
    let mut saw_output = false;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();

    loop {
        tokio::select! {
            biased;
            outgoing = rx.recv() => {
                if let Some(frame) = outgoing {
                    if ws.write_binary(&frame).await.is_err() {
                        break;
                    }
                }
            }
            incoming = ws.read_message() => {
                match incoming {
                    Ok(Some(WsMessage::Binary(frame))) => {
                        if frame.is_empty() {
                            continue;
                        }
                        let Some(tag) = AgentStreamTag::from_u8(frame[0]) else {
                            continue;
                        };
                        let payload = &frame[1..];
                        match tag {
                            AgentStreamTag::Stdout => {
                                saw_output = true;
                                let _ = stdout.write_all(payload);
                                let _ = stdout.flush();
                            }
                            AgentStreamTag::Stderr => {
                                saw_output = true;
                                let _ = stderr.write_all(payload);
                                let _ = stderr.flush();
                            }
                            AgentStreamTag::Exit => {
                                saw_output = true;
                                if let Some((code, sig)) = decode_exit_payload(payload) {
                                    exit_code = Some(posix_exit_code(code, sig));
                                } else {
                                    exit_code = Some(1);
                                }
                                break;
                            }
                            AgentStreamTag::Error => {
                                remote_err = Some(String::from_utf8_lossy(payload).into_owned());
                                break;
                            }
                            _ => {}
                        }
                    }
                    Ok(Some(WsMessage::Ping(p))) => {
                        let _ = ws.write_message(&WsMessage::Pong(p)).await;
                    }
                    Ok(Some(WsMessage::Close(_))) | Ok(None) => break,
                    Ok(Some(_)) => {}
                    Err(e) => {
                        if exit_code.is_none() && remote_err.is_none() {
                            remote_err = Some(e.to_string());
                        }
                        break;
                    }
                }
            }
        }
    }

    // Tear down local helpers cleanly BEFORE dropping `_raw_guard`.
    stop_stdin.store(true, Ordering::Relaxed);
    drop(tx);
    if let Some(t) = winch_task {
        t.abort();
    }
    if let Some(t) = signal_task {
        t.abort();
    }
    if let Some(h) = stdin_thread {
        let _ = h.join();
    }
    let _ = ws.write_close(1000, "done").await;

    if let Some(err) = remote_err {
        if !saw_output && (err.contains("connect nai-agent") || err.contains("dial ")) {
            return Err(ExecAttemptError::TransientBeforeOutput(anyhow!("{err}")));
        }
        return Err(ExecAttemptError::Fatal(anyhow!("guest exec failed: {err}")));
    }

    Ok(ExecStreamOutcome {
        exit_code: exit_code.unwrap_or(0),
        detached_output: None,
    })
}

fn query_tty_size() -> Option<(u16, u16)> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}

struct RawModeGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl RawModeGuard {
    fn enter(fd: libc::c_int) -> Result<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            bail!("tcgetattr failed: {}", std::io::Error::last_os_error());
        }
        let mut raw = orig;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            bail!("tcsetattr failed: {}", std::io::Error::last_os_error());
        }
        Ok(Self { fd, orig })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_env_flags_handles_literal_and_inherited() {
        std::env::set_var("NAI_TEST_ENV_INHERIT", "from_host");
        let parsed = parse_env_flags(&[
            "FOO=bar=baz".to_string(),
            "NAI_TEST_ENV_INHERIT".to_string(),
            "NAI_TEST_DEFINITELY_UNSET_999".to_string(),
        ]);
        assert_eq!(
            parsed,
            vec![
                ("FOO".to_string(), "bar=baz".to_string()),
                ("NAI_TEST_ENV_INHERIT".to_string(), "from_host".to_string()),
            ]
        );
    }
}
