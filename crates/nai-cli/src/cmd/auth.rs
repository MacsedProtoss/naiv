//! `nai login` and `nai logout`: OCI registry credential verification & persistence
//! in `<data_dir>/config.json` (mode `0600`).

use crate::client::NaiClient;
use crate::output::OutputCtx;
use anyhow::{bail, Result};
use clap::Args;
use std::io::{self, BufRead, Read, Write};

#[derive(Args, Debug)]
pub struct LoginArgs {
    /// Target registry host or URL (defaults to the configured default registry).
    pub registry: Option<String>,
    /// Registry username.
    #[arg(short = 'u', long)]
    pub username: Option<String>,
    /// Registry password (prefer `--password-stdin` or interactive prompt to avoid shell history).
    #[arg(short = 'p', long)]
    pub password: Option<String>,
    /// Read the password from STDIN (trimmed of trailing newline).
    #[arg(long)]
    pub password_stdin: bool,
    /// Save credentials without probing the registry `/v2/` endpoint.
    #[arg(long)]
    pub skip_verify: bool,
}

#[derive(Args, Debug)]
pub struct LogoutArgs {
    /// Target registry host or URL (defaults to the configured default registry).
    pub registry: Option<String>,
}

pub async fn handle_login(client: &NaiClient, args: LoginArgs, out: OutputCtx) -> Result<()> {
    if args.password.is_some() && args.password_stdin {
        bail!("cannot specify both --password and --password-stdin");
    }

    let username = match args.username {
        Some(u) if !u.trim().is_empty() => u,
        _ => prompt_line("Username: ")?,
    };

    let password = if args.password_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf.trim_end_matches(&['\r', '\n'][..]).to_string()
    } else if let Some(p) = args.password {
        p
    } else {
        prompt_password("Password: ")?
    };

    let res = nai_oci::login(
        client.data_dir(),
        args.registry.as_deref(),
        &username,
        &password,
        !args.skip_verify,
    )
    .await?;

    if out.is_json() {
        out.print_json(&res)?;
    } else if out.quiet {
        out.print_id(&res.registry);
    } else {
        println!(
            "Login Succeeded ({}, saved to {})",
            res.registry,
            res.config_path.display()
        );
    }
    Ok(())
}

pub fn handle_logout(client: &NaiClient, args: LogoutArgs, out: OutputCtx) -> Result<()> {
    let res = nai_oci::logout(client.data_dir(), args.registry.as_deref())?;
    if out.is_json() {
        out.print_json(&res)?;
    } else if out.quiet {
        out.print_id(&res.registry);
    } else if res.removed {
        println!("Removing login credentials for {}", res.registry);
    } else {
        println!("No saved login credentials for {}", res.registry);
    }
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    let mut err = io::stderr().lock();
    write!(err, "{prompt}")?;
    err.flush()?;
    drop(err);
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn prompt_password(prompt: &str) -> Result<String> {
    let mut err = io::stderr().lock();
    write!(err, "{prompt}")?;
    err.flush()?;
    drop(err);

    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    let _guard = if is_tty {
        EchoOffGuard::enter(libc::STDIN_FILENO).ok()
    } else {
        None
    };

    let mut line = String::new();
    let res = io::stdin().lock().read_line(&mut line);
    drop(_guard);
    if is_tty {
        eprintln!();
    }
    res?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

struct EchoOffGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl EchoOffGuard {
    fn enter(fd: libc::c_int) -> Result<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { fd, orig })
    }
}

impl Drop for EchoOffGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}
