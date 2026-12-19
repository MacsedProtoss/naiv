//! `nai exec` and `nai connect`: full-duplex streaming command execution & interactive PTY shell
//! over `nai-agent` (`NAI_AGENT_GUEST_PORT = 9900` via per-VM DIAL socket).

use crate::client::NaiClient;
use crate::error::ExitCodeError;
use crate::output::OutputCtx;
use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use nai_net::dial_guest_tcp;
use nai_protocol::{
    decode_agent_frame_header, decode_exit_payload, encode_agent_frame_header,
    encode_resize_payload, encode_signal_payload, posix_exit_code, AgentExecStreamParams,
    AgentStreamTag, VmRecord, VmState, AGENT_FRAME_HEADER_LEN, NAI_AGENT_GUEST_PORT,
};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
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

/// Look up a VM via `nai-manager` and ensure it is currently `Running`.
pub async fn resolve_running_vm(client: &NaiClient, vm_id: &str) -> Result<VmRecord> {
    let val: Value = client
        .call_manager("inspect_vm", json!({ "vm_id": vm_id }))
        .await?;
    let rec: VmRecord = serde_json::from_value(
        val.get("record")
            .cloned()
            .context("inspect_vm missing record")?,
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
        query_tty_size().map(|(c, r)| (Some(c), Some(r))).unwrap_or((Some(80), Some(24)))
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

    let res = exec_stream_on_dial_sock(&rec.dial_sock, params, Duration::from_secs(0)).await?;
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

/// Dial `nai-agent` over `dial_sock`, optionally retrying until `retry_timeout`, and run
/// an `exec_stream` session attached to this process's stdio/TTY.
pub async fn exec_stream_on_dial_sock(
    dial_sock: &Path,
    mut params: AgentExecStreamParams,
    retry_timeout: Duration,
) -> Result<ExecStreamOutcome> {
    let stream = dial_agent_with_retry(dial_sock, retry_timeout).await?;

    let local_stdin_is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    if params.tty && params.cols.is_none() {
        if let Some((c, r)) = query_tty_size() {
            params.cols = Some(c);
            params.rows = Some(r);
        }
    }

    let req_val = json!({
        "op": "exec_stream",
        "cmd": params.cmd,
        "args": params.args,
        "env": params.env,
        "workdir": params.workdir,
        "user": params.user,
        "stdin": params.stdin,
        "tty": params.tty,
        "cols": params.cols,
        "rows": params.rows,
        "detach": params.detach,
    });

    let mut br = BufReader::new(stream);
    let mut line_bytes = serde_json::to_vec(&req_val)?;
    line_bytes.push(b'\n');
    br.get_mut().write_all(&line_bytes).await?;
    br.get_mut().flush().await?;

    let mut resp_line = String::new();
    let n = br.read_line(&mut resp_line).await?;
    if n == 0 {
        bail!("nai-agent closed connection before responding to exec_stream");
    }
    let resp: Value = serde_json::from_str(resp_line.trim())
        .with_context(|| format!("parse nai-agent exec_stream response: {}", resp_line.trim()))?;
    if !resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown nai-agent error");
        bail!("guest exec failed: {err}");
    }

    if params.detach {
        let detail = resp
            .get("output")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        return Ok(ExecStreamOutcome {
            exit_code: 0,
            detached_output: detail,
        });
    }

    let buffered = br.buffer().to_vec();
    let raw_stream = br.into_inner();
    let (sock_r, mut sock_w) = tokio::io::split(raw_stream);
    let mut framed_r = std::io::Cursor::new(buffered).chain(sock_r);

    // Put local terminal into raw mode for PTY sessions (restored unconditionally on Drop).
    let _raw_guard = if params.tty && local_stdin_is_tty {
        RawModeGuard::enter(libc::STDIN_FILENO).ok()
    } else {
        None
    };

    let (tx, mut rx) = mpsc::channel::<(AgentStreamTag, Vec<u8>)>(64);

    // Outgoing frame writer
    let writer_task = tokio::spawn(async move {
        while let Some((tag, payload)) = rx.recv().await {
            if write_frame(&mut sock_w, tag, &payload).await.is_err() {
                break;
            }
        }
        let _ = sock_w.shutdown().await;
    });

    // Optional SIGWINCH watcher for PTY resize
    let winch_task = if params.tty && local_stdin_is_tty {
        let tx_rz = tx.clone();
        Some(tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            {
                while sig.recv().await.is_some() {
                    if let Some((c, r)) = query_tty_size() {
                        let _ = tx_rz
                            .send((AgentStreamTag::Resize, encode_resize_payload(c, r).to_vec()))
                            .await;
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
                        let _ = tx_sig.send((AgentStreamTag::Signal, encode_signal_payload(libc::SIGINT).to_vec())).await;
                    }
                    Some(()) = async {
                        match sigterm.as_mut() {
                            Some(s) => s.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let _ = tx_sig.send((AgentStreamTag::Signal, encode_signal_payload(libc::SIGTERM).to_vec())).await;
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
                        if tx_in
                            .blocking_send((AgentStreamTag::Stdin, buf[..n as usize].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    } else if n == 0 {
                        let _ = tx_in.blocking_send((AgentStreamTag::StdinEof, Vec::new()));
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

    // Main incoming frame loop
    let mut exit_code: Option<i32> = None;
    let mut stream_err: Option<String> = None;
    while let Some((tag, payload)) = read_frame(&mut framed_r).await? {
        match tag {
            AgentStreamTag::Stdout => {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&payload)?;
                stdout.flush()?;
            }
            AgentStreamTag::Stderr => {
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(&payload)?;
                stderr.flush()?;
            }
            AgentStreamTag::Exit => {
                if let Some((code, sig)) = decode_exit_payload(&payload) {
                    exit_code = Some(posix_exit_code(code, sig));
                } else {
                    exit_code = Some(1);
                }
                break;
            }
            AgentStreamTag::Error => {
                stream_err = Some(String::from_utf8_lossy(&payload).into_owned());
                break;
            }
            _ => {}
        }
    }

    // Tear down background input/signal tasks cleanly BEFORE RawModeGuard drops.
    stop_stdin.store(true, Ordering::Relaxed);
    if let Some(t) = winch_task {
        t.abort();
    }
    if let Some(t) = signal_task {
        t.abort();
    }
    drop(tx);
    let _ = writer_task.await;
    if let Some(handle) = stdin_thread {
        let _ = handle.join();
    }

    if let Some(err) = stream_err {
        bail!("guest exec stream error: {err}");
    }
    Ok(ExecStreamOutcome {
        exit_code: exit_code.unwrap_or(1),
        detached_output: None,
    })
}

async fn dial_agent_with_retry(
    dial_sock: &Path,
    retry_timeout: Duration,
) -> Result<tokio::net::UnixStream> {
    let deadline = Instant::now() + retry_timeout;
    loop {
        match dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e).with_context(|| {
                        format!(
                            "connect to nai-agent on guest port {} via {}",
                            NAI_AGENT_GUEST_PORT,
                            dial_sock.display()
                        )
                    });
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    tag: AgentStreamTag,
    payload: &[u8],
) -> Result<()> {
    let hdr = encode_agent_frame_header(tag, payload.len());
    w.write_all(&hdr).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(AgentStreamTag, Vec<u8>)>> {
    let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let Some((tag, len)) = decode_agent_frame_header(hdr) else {
        bail!("invalid frame header from nai-agent");
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Some((tag, payload)))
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
            return Err(std::io::Error::last_os_error().into());
        }
        let mut raw = orig;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(std::io::Error::last_os_error().into());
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
