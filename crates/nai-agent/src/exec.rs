//! Streaming command execution (`exec_stream`) for `nai-agent`:
//! - Non-TTY piped mode with separate `STDOUT` / `STDERR` streams, `STDIN` / `STDIN_EOF`, and `SIGNAL`
//! - Real POSIX PTY mode (`openpty` + `setsid` + `TIOCSCTTY`) with live `TIOCSWINSZ` resize
//! - Detached background mode (`detach: true`)

use crate::{send_json_line, sys, AgentResp};
use anyhow::{anyhow, bail, Context, Result};
use nai_protocol::{
    decode_agent_frame_header, decode_resize_payload, decode_signal_payload,
    encode_agent_frame_header, encode_exit_payload, AgentExecStreamParams, AgentStreamTag,
    AGENT_FRAME_HEADER_LEN,
};
use nix::errno::Errno;
use nix::fcntl::{fcntl, FcntlArg, FdFlag};
use nix::pty::{openpty, Winsize};
use nix::sys::signal::{kill, Signal};
use nix::unistd::{setsid, Group, Pid, Uid, User};
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

nix::ioctl_write_ptr_bad!(tiocswinsz, nix::libc::TIOCSWINSZ, Winsize);

pub(crate) const INTERNAL_DROP_PRIVS_FLAG: &str = "--internal-drop-privs";
pub(crate) struct ResolvedUser {
    pub uid: u32,
    pub gid: u32,
    pub username: Option<String>,
    pub home: Option<String>,
    pub supplementary_gids: Vec<u32>,
}

/// Internal single-threaded trampoline invoked via `/bin/launchctl asuser <uid> <nai-agent>
/// --internal-drop-privs <uid> <gid> <username_or_dash> -- <cmd> [args...]`.
pub(crate) fn run_internal_drop_privs_and_exit() -> ! {
    use std::ffi::CString;

    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw_args.len() < 7 || raw_args[5] != "--" {
        eprintln!("nai-agent: invalid {INTERNAL_DROP_PRIVS_FLAG} invocation");
        std::process::exit(125);
    }
    let uid: u32 = match raw_args[2].to_string_lossy().parse() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("nai-agent: invalid uid: {e}");
            std::process::exit(125);
        }
    };
    let gid: u32 = match raw_args[3].to_string_lossy().parse() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("nai-agent: invalid gid: {e}");
            std::process::exit(125);
        }
    };
    let user_arg = raw_args[4].to_string_lossy();
    let username = if user_arg == "-" || user_arg.is_empty() {
        None
    } else {
        Some(user_arg.into_owned())
    };

    if let Some(ref name) = username {
        if let Ok(c_name) = CString::new(name.as_str()) {
            let rc = unsafe { sys::initgroups_for_user(&c_name, gid) };
            if rc != 0 {
                let g = [gid as nix::libc::gid_t];
                unsafe {
                    let _ = sys::set_supplementary_groups(&g);
                }
            }
        }
    } else {
        let g = [gid as nix::libc::gid_t];
        unsafe {
            let _ = sys::set_supplementary_groups(&g);
        }
    }

    if unsafe { nix::libc::setgid(gid as nix::libc::gid_t) } != 0 {
        eprintln!(
            "nai-agent: setgid({gid}) failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(125);
    }
    if unsafe { nix::libc::setuid(uid as nix::libc::uid_t) } != 0 {
        eprintln!(
            "nai-agent: setuid({uid}) failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(125);
    }

    let target_cmd = &raw_args[6];
    let target_args = &raw_args[7..];
    let err = std::process::Command::new(target_cmd)
        .args(target_args)
        .exec();
    let code = match err.kind() {
        std::io::ErrorKind::NotFound => 127,
        std::io::ErrorKind::PermissionDenied => 126,
        _ => 126,
    };
    eprintln!(
        "nai-agent: exec '{}' failed: {err}",
        target_cmd.to_string_lossy()
    );
    std::process::exit(code);
}

struct PendingPrivDrop {
    uid: u32,
    gid: u32,
    gids: Vec<nix::libc::gid_t>,
    apply_groups: bool,
}

impl PendingPrivDrop {
    unsafe fn apply(&self) -> std::io::Result<()> {
        if self.apply_groups
            && !self.gids.is_empty()
            && sys::set_supplementary_groups(&self.gids) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if nix::libc::setgid(self.gid as nix::libc::gid_t) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if nix::libc::setuid(self.uid as nix::libc::uid_t) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

fn build_std_exec_command(
    params: &AgentExecStreamParams,
    user: Option<&ResolvedUser>,
) -> (std::process::Command, Option<PendingPrivDrop>) {
    let resolved_prog = sys::resolve_guest_program(&params.cmd);
    let mut pending_drop = None;
    let mut cmd = if let Some(u) = user {
        if let Some(self_exe) = sys::should_use_launchctl_asuser(u.uid) {
            let mut c = std::process::Command::new("/bin/launchctl");
            c.arg("asuser")
                .arg(u.uid.to_string())
                .arg(self_exe)
                .arg(INTERNAL_DROP_PRIVS_FLAG)
                .arg(u.uid.to_string())
                .arg(u.gid.to_string())
                .arg(u.username.as_deref().unwrap_or("-"))
                .arg("--")
                .arg(&resolved_prog)
                .args(&params.args);
            c
        } else {
            let mut c = std::process::Command::new(&resolved_prog);
            c.args(&params.args);
            let cur_euid = unsafe { nix::libc::geteuid() };
            let cur_egid = unsafe { nix::libc::getegid() };
            if u.uid != cur_euid || u.gid != cur_egid {
                pending_drop = Some(PendingPrivDrop {
                    uid: u.uid,
                    gid: u.gid,
                    gids: if cur_euid == 0 {
                        u.supplementary_gids
                            .iter()
                            .map(|&g| g as nix::libc::gid_t)
                            .collect()
                    } else {
                        Vec::new()
                    },
                    apply_groups: cur_euid == 0,
                });
            }
            c
        }
    } else {
        let mut c = std::process::Command::new(&resolved_prog);
        c.args(&params.args);
        c
    };

    if let Some(ref wd) = params.workdir {
        cmd.current_dir(wd);
    }
    if let Some(u) = user {
        if let Some(ref h) = u.home {
            cmd.env("HOME", h);
        }
        if let Some(ref name) = u.username {
            cmd.env("USER", name);
            cmd.env("LOGNAME", name);
        }
    }
    if let Some(path) = sys::default_exec_path() {
        cmd.env("PATH", path);
    }
    for (k, v) in &params.env {
        cmd.env(k, v);
    }
    (cmd, pending_drop)
}

pub(crate) fn resolve_user_spec(spec: &str) -> Result<ResolvedUser> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("empty user specification");
    }
    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim()).filter(|s| !s.is_empty())),
        None => (trimmed, None),
    };

    let (uid, default_gid, username, home) = if let Ok(num_uid) = user_part.parse::<u32>() {
        match User::from_uid(Uid::from_raw(num_uid)).ok().flatten() {
            Some(pw) => (
                num_uid,
                pw.gid.as_raw(),
                Some(pw.name),
                Some(pw.dir.to_string_lossy().into_owned()),
            ),
            None => (num_uid, num_uid, None, None),
        }
    } else {
        let pw = User::from_name(user_part)
            .with_context(|| format!("lookup user '{user_part}'"))?
            .ok_or_else(|| anyhow!("unknown user '{user_part}'"))?;
        (
            pw.uid.as_raw(),
            pw.gid.as_raw(),
            Some(pw.name),
            Some(pw.dir.to_string_lossy().into_owned()),
        )
    };

    let gid = if let Some(gp) = group_part {
        if let Ok(num_gid) = gp.parse::<u32>() {
            num_gid
        } else {
            let gr = Group::from_name(gp)
                .with_context(|| format!("lookup group '{gp}'"))?
                .ok_or_else(|| anyhow!("unknown group '{gp}'"))?;
            gr.gid.as_raw()
        }
    } else {
        default_gid
    };

    let supplementary_gids = sys::lookup_supplementary_gids(username.as_deref(), gid);

    Ok(ResolvedUser {
        uid,
        gid,
        username,
        home,
        supplementary_gids,
    })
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
        bail!("invalid exec stream frame header");
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Some((tag, payload)))
}

fn exit_status_pair(status: std::process::ExitStatus) -> (i32, i32) {
    if let Some(code) = status.code() {
        (code, 0)
    } else if let Some(sig) = status.signal() {
        (0, sig)
    } else {
        (1, 0)
    }
}

pub(crate) async fn handle_exec_stream(
    mut client: TcpStream,
    initial_buf: Vec<u8>,
    params: AgentExecStreamParams,
) {
    let _ = client.set_nodelay(true);
    if params.cmd.trim().is_empty() {
        let _ = send_json_line(&mut client, &AgentResp::err("empty command")).await;
        return;
    }
    if let Some(ref iso) = params.isolation {
        if !iso.is_empty() && iso != "none" {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!("unsupported exec isolation mode: '{iso}'")),
            )
            .await;
            return;
        }
    }

    let resolved_user = match params.user.as_deref() {
        Some(spec) => match resolve_user_spec(spec) {
            Ok(u) => Some(u),
            Err(e) => {
                let _ = send_json_line(&mut client, &AgentResp::err(e.to_string())).await;
                return;
            }
        },
        None => None,
    };

    if params.detach {
        match spawn_detached(&params, resolved_user.as_ref()) {
            Ok(pid) => {
                let _ = send_json_line(&mut client, &AgentResp::ok_msg(format!("pid={pid}"))).await;
            }
            Err(e) => {
                let _ = send_json_line(&mut client, &AgentResp::err(format!("{e:#}"))).await;
            }
        }
        return;
    }

    if params.tty {
        if let Err(e) = run_pty_stream(client, initial_buf, params, resolved_user).await {
            tracing::debug!(error = %e, "pty exec_stream ended");
        }
    } else if let Err(e) = run_piped_stream(client, initial_buf, params, resolved_user).await {
        tracing::debug!(error = %e, "piped exec_stream ended");
    }
}

fn spawn_detached(params: &AgentExecStreamParams, user: Option<&ResolvedUser>) -> Result<u32> {
    let (mut cmd, pending_drop) = build_std_exec_command(params, user);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(drop) = pending_drop {
        unsafe {
            cmd.pre_exec(move || drop.apply());
        }
    }
    let child = cmd
        .spawn()
        .with_context(|| format!("spawn detached '{}'", params.cmd))?;
    Ok(child.id())
}

async fn run_piped_stream(
    mut client: TcpStream,
    initial_buf: Vec<u8>,
    params: AgentExecStreamParams,
    user: Option<ResolvedUser>,
) -> Result<()> {
    let (mut std_cmd, pending_drop) = build_std_exec_command(&params, user.as_ref());
    std_cmd
        .stdin(if params.stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        std_cmd.pre_exec(move || {
            if nix::libc::setpgid(0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(ref drop) = pending_drop {
                drop.apply()?;
            }
            Ok(())
        });
    }
    let mut cmd = tokio::process::Command::from(std_cmd);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!("spawn '{}' failed: {e}", params.cmd)),
            )
            .await;
            return Ok(());
        }
    };

    send_json_line(&mut client, &AgentResp::ok_empty()).await?;

    let child_pgrp = child.id().map(|p| Pid::from_raw(-(p as i32)));
    let mut child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take().expect("piped stdout");
    let child_stderr = child.stderr.take().expect("piped stderr");

    let (sock_r, mut sock_w) = client.into_split();
    let mut framed_r = std::io::Cursor::new(initial_buf).chain(sock_r);

    let (tx, mut rx) = mpsc::channel::<(AgentStreamTag, Vec<u8>)>(64);

    let writer_task = tokio::spawn(async move {
        while let Some((tag, data)) = rx.recv().await {
            if write_frame(&mut sock_w, tag, &data).await.is_err() {
                break;
            }
        }
        let _ = sock_w.shutdown().await;
    });

    let tx_out = tx.clone();
    let stdout_task = tokio::spawn(async move {
        let mut r = child_stdout;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx_out
                        .send((AgentStreamTag::Stdout, buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let tx_err = tx.clone();
    let stderr_task = tokio::spawn(async move {
        let mut r = child_stderr;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx_err
                        .send((AgentStreamTag::Stderr, buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let disconnect_notify = Arc::new(tokio::sync::Notify::new());
    let disconnect_notify_in = Arc::clone(&disconnect_notify);
    let input_task = tokio::spawn(async move {
        while let Ok(Some((tag, payload))) = read_frame(&mut framed_r).await {
            match tag {
                AgentStreamTag::Stdin => {
                    if let Some(ref mut sin) = child_stdin {
                        if sin.write_all(&payload).await.is_err() {
                            child_stdin = None;
                        }
                    }
                }
                AgentStreamTag::StdinEof => {
                    child_stdin = None;
                }
                AgentStreamTag::Signal => {
                    if let (Some(sig_num), Some(pgrp)) =
                        (decode_signal_payload(&payload), child_pgrp)
                    {
                        if let Ok(sig) = Signal::try_from(sig_num) {
                            let _ = kill(pgrp, sig);
                        }
                    }
                }
                AgentStreamTag::Resize => {}
                _ => {}
            }
        }
        drop(child_stdin);
        disconnect_notify_in.notify_one();
    });

    let timeout_dur = params
        .timeout_secs
        .filter(|&s| s > 0)
        .map(std::time::Duration::from_secs);
    let cancel_on_disconnect = params.cancel_on_disconnect;

    let status = wait_with_timeout_or_disconnect(
        &mut child,
        child_pgrp,
        timeout_dur,
        cancel_on_disconnect,
        disconnect_notify,
    )
    .await?;

    let _ = stdout_task.await;
    let _ = stderr_task.await;
    input_task.abort();

    let (code, sig) = exit_status_pair(status);
    let _ = tx
        .send((
            AgentStreamTag::Exit,
            encode_exit_payload(code, sig).to_vec(),
        ))
        .await;
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

async fn wait_with_timeout_or_disconnect(
    child: &mut tokio::process::Child,
    child_pgrp: Option<Pid>,
    timeout: Option<std::time::Duration>,
    cancel_on_disconnect: bool,
    disconnect_notify: Arc<tokio::sync::Notify>,
) -> Result<std::process::ExitStatus> {
    let terminate = async |child: &mut tokio::process::Child,
                           pgrp: Option<Pid>|
           -> Result<std::process::ExitStatus> {
        if let Some(pg) = pgrp {
            let _ = kill(pg, Signal::SIGTERM);
        }
        match tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await {
            Ok(res) => Ok(res?),
            Err(_) => {
                if let Some(pg) = pgrp {
                    let _ = kill(pg, Signal::SIGKILL);
                } else {
                    let _ = child.kill().await;
                }
                Ok(child.wait().await?)
            }
        }
    };

    tokio::select! {
        res = child.wait() => Ok(res?),
        _ = async {
            match timeout {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            tracing::warn!(?timeout, "exec_stream timed out; terminating process group");
            terminate(child, child_pgrp).await
        }
        _ = async {
            if cancel_on_disconnect {
                disconnect_notify.notified().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            tracing::info!("exec_stream client disconnected; terminating process group");
            terminate(child, child_pgrp).await
        }
    }
}

fn open_pty(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd)> {
    let ws = Winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = openpty(&ws, None).context("openpty failed")?;
    let _ = fcntl(&pty.master, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
    let _ = fcntl(&pty.slave, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
    Ok((pty.master, pty.slave))
}

fn set_pty_winsize(master_fd: RawFd, cols: u16, rows: u16) {
    let ws = Winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = tiocswinsz(master_fd, &ws);
    }
}

async fn run_pty_stream(
    mut client: TcpStream,
    initial_buf: Vec<u8>,
    params: AgentExecStreamParams,
    user: Option<ResolvedUser>,
) -> Result<()> {
    let cols = params.cols.unwrap_or(80);
    let rows = params.rows.unwrap_or(24);
    let (master_fd, slave_fd) = match open_pty(cols, rows) {
        Ok(fds) => fds,
        Err(e) => {
            let _ = send_json_line(&mut client, &AgentResp::err(format!("{e:#}"))).await;
            return Ok(());
        }
    };

    let (fd_in, fd_out, fd_err) = match (
        slave_fd.try_clone(),
        slave_fd.try_clone(),
        slave_fd.try_clone(),
    ) {
        (Ok(i), Ok(o), Ok(e)) => (i, o, e),
        _ => {
            let _ = send_json_line(&mut client, &AgentResp::err("dup PTY slave fd failed")).await;
            return Ok(());
        }
    };

    let (mut cmd, pending_drop) = build_std_exec_command(&params, user.as_ref());
    cmd.stdin(Stdio::from(fd_in))
        .stdout(Stdio::from(fd_out))
        .stderr(Stdio::from(fd_err));

    let has_term = params.env.iter().any(|(k, _)| k == "TERM");
    if !has_term {
        cmd.env("TERM", "xterm-256color");
    }

    unsafe {
        cmd.pre_exec(move || {
            setsid().map_err(std::io::Error::from)?;
            #[allow(clippy::unnecessary_cast)]
            if nix::libc::ioctl(0, nix::libc::TIOCSCTTY as nix::libc::c_ulong, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(ref drop) = pending_drop {
                drop.apply()?;
            }
            Ok(())
        });
    }

    let mut cmd = tokio::process::Command::from(cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = send_json_line(
                &mut client,
                &AgentResp::err(format!("spawn PTY '{}' failed: {e}", params.cmd)),
            )
            .await;
            return Ok(());
        }
    };
    drop(cmd);
    drop(slave_fd);

    send_json_line(&mut client, &AgentResp::ok_empty()).await?;

    let child_pgrp = Pid::from_raw(-(child.id().unwrap_or(0) as i32));
    let master = Arc::new(master_fd);
    let (sock_r, mut sock_w) = client.into_split();
    let mut framed_r = std::io::Cursor::new(initial_buf).chain(sock_r);

    let (tx, mut rx) = mpsc::channel::<(AgentStreamTag, Vec<u8>)>(64);

    let writer_task = tokio::spawn(async move {
        while let Some((tag, data)) = rx.recv().await {
            if write_frame(&mut sock_w, tag, &data).await.is_err() {
                break;
            }
        }
        let _ = sock_w.shutdown().await;
    });

    let master_read = Arc::clone(&master);
    let tx_pty = tx.clone();
    let pty_read_task = tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match nix::unistd::read(&master_read, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx_pty
                        .blocking_send((AgentStreamTag::Stdout, buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(Errno::EINTR) => continue,
                Err(_) => break,
            }
        }
    });

    let master_in = Arc::clone(&master);
    let disconnect_notify = Arc::new(tokio::sync::Notify::new());
    let disconnect_notify_in = Arc::clone(&disconnect_notify);
    let input_task = tokio::spawn(async move {
        while let Ok(Some((tag, payload))) = read_frame(&mut framed_r).await {
            match tag {
                AgentStreamTag::Stdin => {
                    let mut off = 0;
                    while off < payload.len() {
                        match nix::unistd::write(&master_in, &payload[off..]) {
                            Ok(0) => break,
                            Ok(n) => off += n,
                            Err(Errno::EINTR) => continue,
                            Err(_) => break,
                        }
                    }
                }
                AgentStreamTag::StdinEof => {
                    let _ = nix::unistd::write(&master_in, &[0x04]);
                }
                AgentStreamTag::Resize => {
                    if let Some((cols, rows)) = decode_resize_payload(&payload) {
                        use std::os::fd::AsRawFd;
                        set_pty_winsize(master_in.as_raw_fd(), cols, rows);
                        let _ = kill(child_pgrp, Signal::SIGWINCH);
                    }
                }
                AgentStreamTag::Signal => {
                    if let Some(sig_num) = decode_signal_payload(&payload) {
                        if let Ok(sig) = Signal::try_from(sig_num) {
                            let _ = kill(child_pgrp, sig);
                        }
                    }
                }
                _ => {}
            }
        }
        disconnect_notify_in.notify_one();
    });

    let timeout_dur = params
        .timeout_secs
        .filter(|&s| s > 0)
        .map(std::time::Duration::from_secs);
    let cancel_on_disconnect = params.cancel_on_disconnect;

    let status = wait_with_timeout_or_disconnect(
        &mut child,
        Some(child_pgrp),
        timeout_dur,
        cancel_on_disconnect,
        disconnect_notify,
    )
    .await?;

    let _ = pty_read_task.await;
    input_task.abort();

    let (code, sig) = exit_status_pair(status);
    let _ = tx
        .send((
            AgentStreamTag::Exit,
            encode_exit_payload(code, sig).to_vec(),
        ))
        .await;
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_path_inherits_platform_default_and_allows_override() {
        let mut params = AgentExecStreamParams {
            cmd: "/bin/sh".into(),
            ..Default::default()
        };
        let (cmd, _) = build_std_exec_command(&params, None);
        let path = |cmd: &std::process::Command| {
            cmd.get_envs()
                .find(|(k, _)| *k == "PATH")
                .map(|(_, v)| v.unwrap().to_owned())
        };
        if std::env::consts::OS == "ios" {
            assert!(path(&cmd).unwrap().to_string_lossy().contains("/var/jb/"));
        } else {
            assert_eq!(path(&cmd), None);
        }
        params.env.push(("PATH".into(), "/custom/bin".into()));
        let (cmd, _) = build_std_exec_command(&params, None);
        assert_eq!(path(&cmd), Some("/custom/bin".into()));
    }
}
