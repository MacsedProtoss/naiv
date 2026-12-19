//! Streaming command execution (`exec_stream`) for `nai-agent`:
//! - Non-TTY piped mode with separate `STDOUT` / `STDERR` streams, `STDIN` / `STDIN_EOF`, and `SIGNAL`
//! - Real POSIX PTY mode (`openpty` + `setsid` + `TIOCSCTTY`) with live `TIOCSWINSZ` resize
//! - Detached background mode (`detach: true`)

use crate::{send_json_line, AgentResp};
use anyhow::{anyhow, bail, Context, Result};
use nai_protocol::{
    decode_agent_frame_header, decode_resize_payload, decode_signal_payload,
    encode_agent_frame_header, encode_exit_payload, AgentExecStreamParams, AgentStreamTag,
    AGENT_FRAME_HEADER_LEN,
};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub(crate) struct ResolvedUser {
    pub uid: u32,
    pub gid: u32,
    pub username: Option<String>,
    pub home: Option<String>,
}

/// Resolve a Docker-style `user[:group]` spec (name or numeric uid/gid).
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
        unsafe {
            let pw = libc::getpwuid(num_uid as libc::uid_t);
            if !pw.is_null() {
                let name = std::ffi::CStr::from_ptr((*pw).pw_name)
                    .to_string_lossy()
                    .into_owned();
                let dir = std::ffi::CStr::from_ptr((*pw).pw_dir)
                    .to_string_lossy()
                    .into_owned();
                (num_uid, (*pw).pw_gid as u32, Some(name), Some(dir))
            } else {
                (num_uid, num_uid, None, None)
            }
        }
    } else {
        let c_user = CString::new(user_part).context("invalid username")?;
        unsafe {
            let pw = libc::getpwnam(c_user.as_ptr());
            if pw.is_null() {
                bail!("unknown user '{user_part}'");
            }
            let dir = std::ffi::CStr::from_ptr((*pw).pw_dir)
                .to_string_lossy()
                .into_owned();
            (
                (*pw).pw_uid as u32,
                (*pw).pw_gid as u32,
                Some(user_part.to_string()),
                Some(dir),
            )
        }
    };

    let gid = if let Some(gp) = group_part {
        if let Ok(num_gid) = gp.parse::<u32>() {
            num_gid
        } else {
            let c_grp = CString::new(gp).context("invalid group name")?;
            unsafe {
                let gr = libc::getgrnam(c_grp.as_ptr());
                if gr.is_null() {
                    bail!("unknown group '{gp}'");
                }
                (*gr).gr_gid as u32
            }
        }
    } else {
        default_gid
    };

    Ok(ResolvedUser {
        uid,
        gid,
        username,
        home,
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
                let _ =
                    send_json_line(&mut client, &AgentResp::ok_msg(format!("pid={pid}"))).await;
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
    let mut cmd = std::process::Command::new(&params.cmd);
    cmd.args(&params.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(ref wd) = params.workdir {
        cmd.current_dir(wd);
    }
    if let Some(u) = user {
        if let Some(ref h) = u.home {
            cmd.env("HOME", h);
        }
        if let Some(ref name) = u.username {
            cmd.env("USER", name);
        }
        cmd.uid(u.uid).gid(u.gid);
    }
    for (k, v) in &params.env {
        cmd.env(k, v);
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
    let mut cmd = tokio::process::Command::new(&params.cmd);
    cmd.args(&params.args)
        .stdin(if params.stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(ref wd) = params.workdir {
        cmd.current_dir(wd);
    }
    if let Some(ref u) = user {
        if let Some(ref h) = u.home {
            cmd.env("HOME", h);
        }
        if let Some(ref name) = u.username {
            cmd.env("USER", name);
        }
        cmd.uid(u.uid).gid(u.gid);
    }
    for (k, v) in &params.env {
        cmd.env(k, v);
    }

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

    let child_pid = child.id().map(|p| p as libc::pid_t);
    let mut child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take().expect("piped stdout");
    let child_stderr = child.stderr.take().expect("piped stderr");

    let (sock_r, mut sock_w) = client.into_split();
    let mut framed_r = std::io::Cursor::new(initial_buf).chain(sock_r);

    let (tx, mut rx) = mpsc::channel::<(AgentStreamTag, Vec<u8>)>(64);

    // Writer task: serializes outgoing frames to TCP socket.
    let writer_task = tokio::spawn(async move {
        while let Some((tag, data)) = rx.recv().await {
            if write_frame(&mut sock_w, tag, &data).await.is_err() {
                break;
            }
        }
        let _ = sock_w.shutdown().await;
    });

    // Stdout pump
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

    // Stderr pump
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

    // Client input / signal reader task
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
                    if let (Some(sig), Some(pid)) = (decode_signal_payload(&payload), child_pid) {
                        unsafe {
                            let _ = libc::kill(pid, sig);
                        }
                    }
                }
                AgentStreamTag::Resize => {}
                _ => {}
            }
        }
        drop(child_stdin);
    });

    let status = child.wait().await?;
    // Wait for stdout and stderr pipes to fully drain before emitting Exit!
    let _ = stdout_task.await;
    let _ = stderr_task.await;
    input_task.abort();

    let (code, sig) = exit_status_pair(status);
    let _ = tx
        .send((AgentStreamTag::Exit, encode_exit_payload(code, sig).to_vec()))
        .await;
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

fn open_pty(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd)> {
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    let mut ws = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws,
        )
    };
    if rc != 0 {
        return Err(anyhow!(
            "openpty failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        let _ = libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)))
    }
}

fn set_pty_winsize(master_fd: RawFd, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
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

    // Dup slave fd for stdin/stdout/stderr so Stdio owns three distinct FDs.
    let slave_raw = slave_fd.as_raw_fd();
    let fd_in = unsafe { libc::dup(slave_raw) };
    let fd_out = unsafe { libc::dup(slave_raw) };
    let fd_err = unsafe { libc::dup(slave_raw) };
    if fd_in < 0 || fd_out < 0 || fd_err < 0 {
        for fd in [fd_in, fd_out, fd_err] {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
        let _ = send_json_line(&mut client, &AgentResp::err("dup PTY slave fd failed")).await;
        return Ok(());
    }

    let mut cmd = std::process::Command::new(&params.cmd);
    cmd.args(&params.args);
    unsafe {
        cmd.stdin(Stdio::from_raw_fd(fd_in))
            .stdout(Stdio::from_raw_fd(fd_out))
            .stderr(Stdio::from_raw_fd(fd_err));
    }

    let has_term = params.env.iter().any(|(k, _)| k == "TERM");
    if !has_term {
        cmd.env("TERM", "xterm-256color");
    }
    if let Some(ref wd) = params.workdir {
        cmd.current_dir(wd);
    }
    if let Some(ref u) = user {
        if let Some(ref h) = u.home {
            cmd.env("HOME", h);
        }
        if let Some(ref name) = u.username {
            cmd.env("USER", name);
        }
        cmd.uid(u.uid).gid(u.gid);
    }
    for (k, v) in &params.env {
        cmd.env(k, v);
    }

    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            // Acquire controlling terminal on stdin (fd 0 = PTY slave).
            #[allow(clippy::unnecessary_cast)]
            if libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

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
    // Close parent's copy of slave fd immediately so PTY master reads EOF when child exits!
    drop(slave_fd);

    send_json_line(&mut client, &AgentResp::ok_empty()).await?;

    let child_pid = child.id() as libc::pid_t;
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

    // Blocking PTY master reader task (reads until EOF / EIO after child exits).
    let master_read = Arc::clone(&master);
    let tx_pty = tx.clone();
    let pty_read_task = tokio::task::spawn_blocking(move || {
        let fd = master_read.as_raw_fd();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                if tx_pty
                    .blocking_send((AgentStreamTag::Stdout, buf[..n as usize].to_vec()))
                    .is_err()
                {
                    break;
                }
            } else if n == 0 {
                break;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                // EIO / EBADF on macOS/Linux means all slave FDs closed.
                break;
            }
        }
    });

    // Client -> PTY master pump (Stdin / Resize / Signal)
    let master_write = Arc::clone(&master);
    let input_task = tokio::spawn(async move {
        while let Ok(Some((tag, payload))) = read_frame(&mut framed_r).await {
            match tag {
                AgentStreamTag::Stdin => {
                    let fd = master_write.as_raw_fd();
                    let data = payload;
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut written = 0usize;
                        while written < data.len() {
                            let n = unsafe {
                                libc::write(
                                    fd,
                                    data[written..].as_ptr() as *const libc::c_void,
                                    data.len() - written,
                                )
                            };
                            if n > 0 {
                                written += n as usize;
                            } else {
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                break;
                            }
                        }
                    })
                    .await;
                }
                AgentStreamTag::StdinEof => {
                    // Send Ctrl-D (0x04) to PTY if client signals EOF
                    let fd = master_write.as_raw_fd();
                    let eof = [0x04u8];
                    unsafe {
                        let _ = libc::write(fd, eof.as_ptr() as *const libc::c_void, 1);
                    }
                }
                AgentStreamTag::Resize => {
                    if let Some((c, r)) = decode_resize_payload(&payload) {
                        set_pty_winsize(master_write.as_raw_fd(), c, r);
                        unsafe {
                            let _ = libc::kill(-child_pid, libc::SIGWINCH);
                        }
                    }
                }
                AgentStreamTag::Signal => {
                    if let Some(sig) = decode_signal_payload(&payload) {
                        unsafe {
                            let _ = libc::kill(-child_pid, sig);
                        }
                    }
                }
                _ => {}
            }
        }
    });

    // Wait for child process on blocking pool
    let status = tokio::task::spawn_blocking(move || child.wait()).await??;
    // Wait for PTY output reader to finish draining buffered terminal output
    let _ = pty_read_task.await;
    input_task.abort();

    let (code, sig) = exit_status_pair(status);
    let _ = tx
        .send((AgentStreamTag::Exit, encode_exit_payload(code, sig).to_vec()))
        .await;
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}
