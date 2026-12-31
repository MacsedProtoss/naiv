//! `naiv` runs parallel Darwin workloads in lightweight VMs on Apple Silicon.

mod client;
mod cmd;
mod error;
mod output;
mod parse;
mod progress;

use crate::client::{current_exe, default_data_dir, percent_encode, NaiClient};
use crate::cmd::{
    auth::{LoginArgs, LogoutArgs},
    build::{BuildArgs, BuilderCmd},
    completion::CompletionArgs,
    context::{resolve_connection, ContextCmd, ResolvedConnection},
    cp::CpArgs,
    daemon::DaemonCmd,
    exec::{ConnectArgs, ExecArgs},
    gui::{GuiCmd, ViewArgs},
    image::{ImageCmd, PullCmdArgs, PushCmdArgs, RmiArgs, TagArgs},
    lifecycle::{
        InspectArgs, LogsArgs, PauseArgs, PsArgs, ResumeArgs, RmArgs, StartArgs, StopArgs,
        TunnelArgs,
    },
    mount::MountCmd,
    network::NetworkCmd,
    node::NodeCmd,
    run::{CreateArgs, ForkArgs, RunArgs},
    snapshot::SnapshotCmd,
    system::SystemCmd,
    tasks::TaskCmd,
    volume::VolumeCmd,
};
use crate::error::ExitCodeError;
use crate::output::{OutputCtx, OutputMode};
use anyhow::{bail, Result};
use clap::{CommandFactory, Parser, Subcommand};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = env!("CARGO_BIN_NAME"),
    version,
    about = "Lightweight virtualization for parallel Darwin workloads on Apple Silicon"
)]
struct Cli {
    /// Persistent naiv data directory (defaults to `~/.nai` or `$NAI_DATA_DIR`).
    #[arg(
        long,
        env = "NAI_DATA_DIR",
        global = true,
        help_heading = "Global Options"
    )]
    data_dir: Option<PathBuf>,

    /// Control-plane UNIX socket path (defaults to `<data-dir>/nai.sock` or `$NAI_SOCKET`).
    #[arg(
        long,
        env = "NAI_SOCKET",
        global = true,
        help_heading = "Global Options"
    )]
    socket: Option<PathBuf>,

    /// Remote cluster `nai-gateway` HTTP(S) endpoint (e.g. `https://gw.internal` or `$NAI_ENDPOINT`).
    #[arg(
        long,
        env = "NAI_ENDPOINT",
        global = true,
        help_heading = "Global Options"
    )]
    endpoint: Option<String>,

    /// Named cluster context from `<data-dir>/config.json` (or `local`, or `$NAI_CONTEXT`).
    #[arg(
        id = "cluster_context",
        long = "context",
        env = "NAI_CONTEXT",
        global = true,
        help_heading = "Global Options"
    )]
    cluster_context: Option<String>,

    /// Optional API/Bearer authentication token for remote cluster endpoints (`$NAI_API_TOKEN` or `$NAI_TOKEN`).
    #[arg(
        long,
        env = "NAI_TOKEN",
        global = true,
        help_heading = "Global Options"
    )]
    token: Option<String>,

    /// Optional PEM CA certificate bundle for verifying `https://` cluster gateways (`$NAI_CA_CERT`).
    #[arg(
        long = "ca-cert",
        env = "NAI_CA_CERT",
        global = true,
        help_heading = "Global Options"
    )]
    ca_cert: Option<PathBuf>,

    /// Skip TLS certificate verification for self-signed `https://` cluster gateways (`$NAI_INSECURE_TLS`).
    #[arg(long = "insecure-tls", global = true, help_heading = "Global Options")]
    insecure_tls: bool,

    /// Output format (`auto`: table on TTY / JSON when piped; `table`; `json`).
    #[arg(short = 'o', long = "output", value_enum, default_value_t = OutputMode::Auto, global = true, help_heading = "Global Options")]
    output: OutputMode,

    /// Quiet mode: print only resource IDs/names.
    #[arg(short = 'q', long, global = true, help_heading = "Global Options")]
    quiet: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    // --- VM Lifecycle ---
    /// Run a VM from an image, local snapshot (COW fork), or remote OCI reference.
    Run(RunArgs),
    /// Create a VM from a local image without starting it.
    Create(CreateArgs),
    /// COW-fork one or more VMs directly from a published snapshot.
    Fork(ForkArgs),
    /// List VMs (running/paused by default; use `-a` to show all).
    #[command(visible_aliases = ["ls", "list"])]
    Ps(PsArgs),
    /// Start one or more created/stopped VMs.
    Start(StartArgs),
    /// Stop one or more running VMs, allowing each VM time to shut down cleanly.
    Stop(StopArgs),
    /// Pause all vCPUs and GPU of one or more running VMs.
    Pause(PauseArgs),
    /// Resume one or more paused VMs.
    Resume(ResumeArgs),
    /// Remove one or more VMs.
    #[command(visible_alias = "delete")]
    Rm(RmArgs),
    /// Execute a command inside a running VM via `nai-agent` (supports `-it` PTY & streaming stdio).
    Exec(ExecArgs),
    /// Open an interactive login shell inside a running VM (`exec -it <vm> -- /bin/zsh -l`).
    Connect(ConnectArgs),
    /// Copy files or directories between the host and a running VM (`<VM>:<PATH>`).
    Cp(CpArgs),
    /// Open a native zero-copy Metal desktop window for a running GUI VM.
    View(ViewArgs),
    /// Fetch the serial console or VMM logs of a VM.
    Logs(LogsArgs),
    /// Return low-level JSON metadata for a VM, image, snapshot, or volume.
    Inspect(InspectArgs),
    /// Open a local TCP tunnel to a guest port.
    Tunnel(TunnelArgs),

    // --- Build, Images & Registry ---
    /// Build a Darwin VM image from a Dockerfile (PureDarwin or macOS).
    Build(BuildArgs),
    /// Manage the build cache (prune unused layers and builder snapshots).
    Builder {
        #[command(subcommand)]
        sub: BuilderCmd,
    },
    /// Authenticate with an OCI registry and store credentials in `<data-dir>/config.json`.
    Login(LoginArgs),
    /// Remove saved credentials for an OCI registry.
    Logout(LogoutArgs),
    /// Pull an OCI OverlayBD image from a registry.
    Pull(PullCmdArgs),
    /// Push a local image or OverlayBD layers to an OCI registry.
    Push(PushCmdArgs),
    /// Create a local tag/alias pointing to an existing image.
    Tag(TagArgs),
    /// List locally registered images.
    Images,
    /// Remove one or more local images.
    Rmi(RmiArgs),
    /// Manage base OS images (init, ls, pull, push, tag, rm, inspect, warm, ipsw, import-raw).
    Image {
        #[command(subcommand)]
        sub: ImageCmd,
    },

    // --- Snapshots & Storage ---
    /// Manage live COW memory + disk + GPU snapshots.
    #[command(visible_alias = "snap")]
    Snapshot {
        #[command(subcommand)]
        sub: SnapshotCmd,
    },
    /// Manage persistent host data volumes (`raw` sparse or OverlayBD `.obd`).
    Volume {
        #[command(subcommand)]
        sub: VolumeCmd,
    },
    /// Manage VM network policies and virtual networks (`policy get|set`).
    #[command(visible_alias = "net")]
    Network {
        #[command(subcommand)]
        sub: NetworkCmd,
    },
    /// Inspect and re-sync `virtio-fs` and `virtio-blk` mounts inside a VM.
    Mount {
        #[command(subcommand)]
        sub: MountCmd,
    },

    // --- GUI & Virtual Hardware ---
    /// List VM hardware and control live devices.
    Device {
        #[command(subcommand)]
        sub: cmd::device::DeviceCmd,
    },
    /// GUI display, screenshot, video recording, HID input, and virtual UVC camera controls.
    Gui {
        #[command(subcommand)]
        sub: GuiCmd,
    },

    // --- System & Tooling ---
    /// Manage saved remote cluster contexts (`set`, `use`, `ls`, `show`, `rm`).
    #[command(visible_alias = "ctx")]
    Context {
        #[command(subcommand)]
        sub: ContextCmd,
    },
    /// Manage Mac nodes in a multi-node cluster (`ls`, `inspect`, `drain`, `undrain`).
    #[command(visible_alias = "nodes")]
    Node {
        #[command(subcommand)]
        sub: NodeCmd,
    },
    /// Manage runtime system information, disk usage, and garbage collection.
    System {
        #[command(subcommand)]
        sub: SystemCmd,
    },
    /// Manage the background `nai-manager` daemon (start, stop, status, launchd install/uninstall).
    Daemon {
        #[command(subcommand)]
        sub: DaemonCmd,
    },
    /// Inspect, watch, or cancel background daemon tasks (pull, import, materialize, promote).
    #[command(visible_alias = "tasks")]
    Task {
        #[command(subcommand)]
        sub: TaskCmd,
    },
    /// Check host readiness (Apple Silicon, Hypervisor.framework entitlement, APFS, manager).
    Doctor,
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`).
    Completion(CompletionArgs),

    /// Hidden internal APFS rootfs worker invoked under `sudo` or inside a rootless Builder VM.
    #[command(name = "__internal-mkrootfs", hide = true)]
    InternalMkrootfs {
        #[command(subcommand)]
        sub: cmd::init::InternalMkrootfsCmd,
    },

    /// Dispatch unknown subcommands to external `nai-<subcommand>` executables on `$PATH`.
    #[command(external_subcommand)]
    External(Vec<OsString>),
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if let Some(exit_err) = err.downcast_ref::<ExitCodeError>() {
                if !exit_err.silent {
                    eprintln!("error: {}", exit_err.message);
                    if let Some(hint) = &exit_err.hint {
                        eprintln!("hint: {hint}");
                    }
                }
                let code = u8::try_from(exit_err.code).unwrap_or(1);
                return ExitCode::from(code);
            }
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    let out = OutputCtx {
        mode: cli.output,
        quiet: cli.quiet,
    };

    // Internal APFS worker runs directly (no daemon auto-start or Tokio runtime).
    if let Cmd::InternalMkrootfs { sub } = cli.cmd {
        return cmd::init::handle_internal_mkrootfs(sub);
    }

    // Completion needs no Tokio runtime.
    if let Cmd::Completion(args) = cli.cmd {
        let mut command = Cli::command();
        return cmd::completion::handle(args, &mut command);
    }

    // Context management operates on `<data-dir>/config.json` directly (no Tokio runtime or live daemon).
    if let Cmd::Context { sub } = cli.cmd {
        let resolved_res = resolve_connection(
            &data_dir,
            cli.endpoint.as_deref(),
            cli.cluster_context.as_deref(),
            cli.token.as_deref(),
            cli.ca_cert.as_deref(),
            cli.insecure_tls,
            cli.socket.as_deref(),
        );
        let resolved = match (&sub, resolved_res) {
            (_, Ok(r)) => r,
            (ContextCmd::Show, Err(e)) => return Err(e),
            (_, Err(_)) => ResolvedConnection::Local {
                socket: cli.socket.clone(),
                source: "fallback".to_string(),
            },
        };
        return cmd::context::handle(&data_dir, &resolved, sub, out);
    }

    let resolved_conn = resolve_connection(
        &data_dir,
        cli.endpoint.as_deref(),
        cli.cluster_context.as_deref(),
        cli.token.as_deref(),
        cli.ca_cert.as_deref(),
        cli.insecure_tls,
        cli.socket.as_deref(),
    )?;

    // External plugin dispatch: `naiv <plugin> ...` -> `nai-<plugin> ...` (automatically inherits
    // resolved active cluster context endpoint, token, and TLS settings).
    if let Cmd::External(ref args) = cli.cmd {
        return dispatch_external_plugin(&cli, &data_dir, &resolved_conn, args);
    }

    // Native AppKit/Metal window MUST run on the OS main thread before Tokio starts.
    if let Cmd::View(args) = cli.cmd {
        if resolved_conn.is_remote() || args.stream {
            let client = match resolved_conn {
                ResolvedConnection::Remote { endpoint, .. } => {
                    NaiClient::with_remote_endpoint(data_dir.clone(), endpoint)
                }
                ResolvedConnection::Local {
                    socket: Some(sock), ..
                } => NaiClient::with_socket(data_dir.clone(), sock),
                ResolvedConnection::Local { socket: None, .. } => NaiClient::new(data_dir.clone()),
            };
            return cmd::gui::run_view_remote(client, &args);
        }
        return cmd::gui::run_view(
            &data_dir,
            &args.vm_id,
            args.ctrl_sock.as_deref(),
            args.title.as_deref(),
        );
    }

    // Foreground VideoToolbox recorder runs before Tokio starts for clean SIGINT/SIGTERM handling.
    if let Cmd::Gui {
        sub: GuiCmd::Record(ref args),
    } = cli.cmd
    {
        if args.action.is_none() && !args.detach {
            if resolved_conn.is_remote() {
                bail!(
                    "foreground `naiv gui record` requires local macOS IOSurface access; pass `-d`/`--detach` to record on a remote cluster node"
                );
            }
            return cmd::gui::run_record_foreground(&data_dir, args, out);
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let client = match resolved_conn {
        ResolvedConnection::Remote { endpoint, .. } => {
            NaiClient::with_remote_endpoint(data_dir.clone(), endpoint)
        }
        ResolvedConnection::Local {
            socket: Some(sock), ..
        } => NaiClient::with_socket(data_dir.clone(), sock),
        ResolvedConnection::Local { socket: None, .. } => NaiClient::new(data_dir.clone()),
    };

    // Handle `naiv run --view` and `naiv fork --view`: start VM via Tokio, then run AppKit viewer on OS main thread.
    match cli.cmd {
        Cmd::Run(args) => {
            let open_view = args.view;
            let verbose_boot = args.verbose;
            if open_view && (client.is_remote() || !cfg!(target_os = "macos")) {
                bail!(
                    "`naiv run --view` requires a local Apple Silicon macOS host (not supported on Linux or over remote `--endpoint`)"
                );
            }
            let auto_rm = args.rm;
            let rec = rt.block_on(cmd::run::handle_run(&client, args, out))?;
            if open_view {
                let _rt_guard = rt.enter();
                let mut boot_monitor = if verbose_boot {
                    Some(progress::BootProgressGuard::start(
                        client.clone(),
                        rec.vm_id.clone(),
                        false,
                        true,
                    ))
                } else {
                    None
                };
                drop(_rt_guard);
                wait_for_sock(&rec.control_sock, Duration::from_secs(5));
                let view_res =
                    cmd::gui::run_view(&data_dir, &rec.vm_id, Some(&rec.control_sock), None);
                if let Some(ref mut mon) = boot_monitor {
                    mon.stop();
                }
                if auto_rm {
                    let _ = rt.block_on(client.delete_json(&format!(
                        "/v1/vms/{}?force=true",
                        percent_encode(&rec.vm_id)
                    )));
                }
                return view_res;
            }
            Ok(())
        }
        Cmd::Fork(args) => {
            let open_view = args.view;
            if open_view && (client.is_remote() || !cfg!(target_os = "macos")) {
                bail!(
                    "`naiv fork --view` requires a local Apple Silicon macOS host (not supported on Linux or over remote `--endpoint`)"
                );
            }
            let recs = rt.block_on(cmd::run::handle_fork(&client, args, out))?;
            if open_view {
                if let Some(rec) = recs.first() {
                    wait_for_sock(&rec.control_sock, Duration::from_secs(5));
                    return cmd::gui::run_view(
                        &data_dir,
                        &rec.vm_id,
                        Some(&rec.control_sock),
                        None,
                    );
                }
            }
            Ok(())
        }
        other => rt.block_on(async_dispatch(&client, other, out)),
    }
}

async fn async_dispatch(client: &NaiClient, cmd: Cmd, out: OutputCtx) -> Result<()> {
    match cmd {
        Cmd::Create(args) => cmd::run::handle_create(client, args, out).await,
        Cmd::Ps(args) => cmd::lifecycle::handle_ps(client, args, out).await,
        Cmd::Start(args) => cmd::lifecycle::handle_start(client, args, out).await,
        Cmd::Stop(args) => cmd::lifecycle::handle_stop(client, args, out).await,
        Cmd::Pause(args) => cmd::lifecycle::handle_pause(client, args, out).await,
        Cmd::Resume(args) => cmd::lifecycle::handle_resume(client, args, out).await,
        Cmd::Rm(args) => cmd::lifecycle::handle_rm(client, args, out).await,
        Cmd::Exec(args) => cmd::exec::handle_exec(client, args, out).await,
        Cmd::Connect(args) => cmd::exec::handle_connect(client, args, out).await,
        Cmd::Cp(args) => cmd::cp::handle_cp(client, args, out).await,
        Cmd::Logs(args) => cmd::lifecycle::handle_logs(client, args).await,
        Cmd::Inspect(args) => cmd::lifecycle::handle_inspect(client, args, out).await,
        Cmd::Tunnel(args) => cmd::lifecycle::handle_tunnel(client, args).await,
        Cmd::Build(args) => cmd::build::handle_build(client, args, out).await,
        Cmd::Builder { sub } => cmd::build::handle_builder(client, sub, out).await,
        Cmd::Login(args) => cmd::auth::handle_login(client, args, out).await,
        Cmd::Logout(args) => cmd::auth::handle_logout(client, args, out),
        Cmd::Pull(args) => cmd::image::handle_pull(client, args, out).await,
        Cmd::Push(args) => cmd::image::handle_push(client, args, out).await,
        Cmd::Tag(args) => cmd::image::handle_tag(client, args, out).await,
        Cmd::Images => cmd::image::handle_images(client, out).await,
        Cmd::Rmi(args) => cmd::image::handle_rmi(client, args, out).await,
        Cmd::Image { sub } => cmd::image::handle(client, sub, out).await,
        Cmd::Snapshot { sub } => cmd::snapshot::handle(client, sub, out).await,
        Cmd::Volume { sub } => cmd::volume::handle(client, sub, out).await,
        Cmd::Network { sub } => cmd::network::handle(client, sub, out).await,
        Cmd::Mount { sub } => cmd::mount::handle(client, sub, out).await,
        Cmd::Device { sub } => cmd::device::handle(client, sub, out).await,
        Cmd::Gui { sub } => cmd::gui::handle(client, sub, out).await,
        Cmd::Node { sub } => cmd::node::handle(client, sub, out).await,
        Cmd::System { sub } => cmd::system::handle(client, sub, out).await,
        Cmd::Daemon { sub } => cmd::daemon::handle(client, sub, out).await,
        Cmd::Task { sub } => cmd::tasks::handle(client, sub, out).await,
        Cmd::Doctor => cmd::system::run_doctor(client, out).await,
        Cmd::Run(_)
        | Cmd::Fork(_)
        | Cmd::View(_)
        | Cmd::Context { .. }
        | Cmd::Completion(_)
        | Cmd::InternalMkrootfs { .. }
        | Cmd::External(_) => unreachable!("handled prior to async_dispatch"),
    }
}

fn wait_for_sock(sock: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if sock.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn dispatch_external_plugin(
    cli: &Cli,
    data_dir: &Path,
    resolved: &ResolvedConnection,
    args: &[OsString],
) -> Result<()> {
    let Some(first) = args.first() else {
        bail!("missing subcommand (run `naiv --help`)");
    };
    let sub = first.to_string_lossy();
    let plugin_name = format!("nai-{sub}");

    // Prefer a sibling binary next to `naiv` (e.g. `target/release/nai-compose` or Homebrew bin),
    // falling back to searching `$PATH`.
    let program: PathBuf = current_exe()
        .and_then(|exe| exe.parent().map(|dir| dir.join(&plugin_name)))
        .filter(|cand| cand.is_file())
        .unwrap_or_else(|| PathBuf::from(&plugin_name));

    let mut cmd = Command::new(&program);
    cmd.args(&args[1..]);
    // Scrub inherited connection env vars first so `--context local` or switching cluster
    // contexts never leaks stale parent-shell endpoint, token, or TLS overrides into plugins.
    for key in [
        "NAI_ENDPOINT",
        "NAI_TOKEN",
        "NAI_API_TOKEN",
        "NAI_API_KEY",
        "NAI_CA_CERT",
        "NAI_INSECURE_TLS",
        "NAI_CONTEXT",
        "NAI_SOCKET",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("NAI_DATA_DIR", data_dir);
    match resolved {
        ResolvedConnection::Remote {
            endpoint,
            context_name,
            ..
        } => {
            cmd.env("NAI_ENDPOINT", &endpoint.raw);
            if let Some(ref tok) = endpoint.token {
                cmd.env("NAI_API_TOKEN", tok);
            }
            if let Some(ref ca) = endpoint.ca_cert {
                cmd.env("NAI_CA_CERT", ca);
            }
            if endpoint.insecure_tls {
                cmd.env("NAI_INSECURE_TLS", "1");
            }
            if let Some(ref ctx) = context_name {
                cmd.env("NAI_CONTEXT", ctx);
            }
        }
        ResolvedConnection::Local { socket, .. } => {
            if let Some(sock) = socket.as_ref().or(cli.socket.as_ref()) {
                cmd.env("NAI_SOCKET", sock);
            }
        }
    }
    if cli.quiet {
        cmd.env("NAI_QUIET", "1");
    }
    let out_str = match cli.output {
        crate::output::OutputMode::Auto => "auto",
        crate::output::OutputMode::Table => "table",
        crate::output::OutputMode::Json => "json",
    };
    cmd.env("NAI_OUTPUT", out_str);
    if let Some(exe) = current_exe() {
        cmd.env("NAI_BIN", exe);
    }

    match cmd.status() {
        Ok(status) => {
            if status.success() {
                Ok(())
            } else {
                let code = status.code().unwrap_or(1);
                Err(ExitCodeError::new(
                    code,
                    format!("plugin `{plugin_name}` exited with status {code}"),
                )
                .into())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(ExitCodeError::new(
                2,
                format!("unknown command '{sub}' (no built-in command and `{plugin_name}` not found in $PATH)"),
            )
            .with_hint("run `naiv --help` to see available commands.")
            .into())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::gui::RecordSubCmd;

    #[test]
    fn clap_command_tree_invariants_hold() {
        // Catches duplicate short/long flags, conflicting defaults, and broken subcommands.
        let command = Cli::command();
        assert_eq!(command.get_name(), "naiv");
        command.debug_assert();
    }

    #[test]
    fn parse_top_level_and_aliases() {
        // Global flags before or after subcommands
        let c = Cli::try_parse_from(["naiv", "ps", "-a", "-o", "json", "-q"]).unwrap();
        assert_eq!(c.output, OutputMode::Json);
        assert!(c.quiet);
        assert!(matches!(c.cmd, Cmd::Ps(PsArgs { all: true, .. })));

        // Alias `ls` -> `ps`
        let c = Cli::try_parse_from(["naiv", "ls"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Ps(_)));

        // Alias `delete` -> `rm`
        let c = Cli::try_parse_from(["naiv", "delete", "-f", "vm-1", "vm-2"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Rm(RmArgs { force: true, .. })));

        // Alias `snap` -> `snapshot`
        let c = Cli::try_parse_from(["naiv", "snap", "prune", "--dry-run"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Snapshot {
                sub: SnapshotCmd::Prune { dry_run: true, .. }
            }
        ));
    }

    #[test]
    fn parse_build_and_builder_flags() {
        let c = Cli::try_parse_from([
            "naiv",
            "build",
            ".",
            "-f",
            "Dockerfile.gui",
            "-t",
            "my-img:v1",
            "--build-arg",
            "FOO=bar",
            "--secret",
            "id=gh,src=/tmp/gh.tok",
            "--squash",
            "--snapshot",
            "--profile",
            "gui",
            "--cpus",
            "8",
            "-m",
            "8G",
            "--keep-failed-vm",
            "--capture-aux",
            "--progress",
            "json",
        ])
        .unwrap();
        let Cmd::Build(args) = c.cmd else {
            panic!("expected Build");
        };
        assert_eq!(args.tags, vec!["my-img:v1"]);
        assert!(args.squash);
        assert!(args.snapshot);
        assert_eq!(args.secrets, vec!["id=gh,src=/tmp/gh.tok"]);

        let bp = Cli::try_parse_from([
            "naiv",
            "builder",
            "prune",
            "--all",
            "--keep-storage",
            "10G",
            "--dry-run",
        ])
        .unwrap();
        assert!(matches!(bp.cmd, Cmd::Builder { .. }));
    }

    #[test]
    fn device_and_legacy_camera_commands() {
        for cmd in [
            "device audio status dev",
            "device audio attach dev --input test-tone",
            "device audio detach dev --input",
            "device ls dev",
            "device display status dev",
            "device display resize dev --width 1440 --height 900",
            "device camera attach dev --index 7 --source test-pattern",
            "device camera set-label dev --index 1 Front",
            "device camera detach dev",
            "gui camera dev attach test-pattern",
            "gui camera dev --index 2 status",
        ] {
            Cli::try_parse_from(std::iter::once("naiv").chain(cmd.split_whitespace())).unwrap();
        }
        assert!(
            Cli::try_parse_from(["naiv", "device", "camera", "status", "dev", "--index", "8"])
                .is_err()
        );
    }

    #[test]
    fn parse_gui_record_all_modes() {
        // Foreground record
        let c = Cli::try_parse_from(["naiv", "gui", "record", "dev1", "out.mp4", "--fps", "60"])
            .unwrap();
        let Cmd::Gui {
            sub: GuiCmd::Record(r),
        } = c.cmd
        else {
            panic!("expected Gui::Record");
        };
        assert!(r.action.is_none());
        assert!(!r.detach);
        assert_eq!(r.vm_id.as_deref(), Some("dev1"));
        assert_eq!(r.path, Some(PathBuf::from("out.mp4")));
        assert_eq!(r.fps, 60);

        // Detached record + global -o json
        let c = Cli::try_parse_from([
            "naiv", "gui", "record", "-d", "dev1", "out.mp4", "-o", "json",
        ])
        .unwrap();
        assert_eq!(c.output, OutputMode::Json);
        let Cmd::Gui {
            sub: GuiCmd::Record(r),
        } = c.cmd
        else {
            panic!("expected Gui::Record");
        };
        assert!(r.detach);
        assert_eq!(r.vm_id.as_deref(), Some("dev1"));

        // Stop subcommand
        let c = Cli::try_parse_from(["naiv", "gui", "record", "stop", "dev1"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Gui {
                sub: GuiCmd::Record(cmd::gui::RecordArgs {
                    action: Some(RecordSubCmd::Stop { .. }),
                    ..
                })
            }
        ));

        // Status subcommand
        let c = Cli::try_parse_from(["naiv", "gui", "record", "status", "dev1"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Gui {
                sub: GuiCmd::Record(cmd::gui::RecordArgs {
                    action: Some(RecordSubCmd::Status { .. }),
                    ..
                })
            }
        ));
    }

    #[test]
    fn parse_run_and_external_plugin() {
        let c = Cli::try_parse_from([
            "naiv",
            "run",
            "-d",
            "--name",
            "dev1",
            "--profile",
            "gui",
            "--display",
            "1920x1080",
            "-m",
            "8G",
            "-p",
            "19222:9222",
            "naios:26.5-core",
        ])
        .unwrap();
        let Cmd::Run(r) = c.cmd else {
            panic!("expected Run");
        };
        assert!(r.detach);
        assert_eq!(r.name.as_deref(), Some("dev1"));
        assert_eq!(r.memory.as_deref(), Some("8G"));
        assert_eq!(r.target, "naios:26.5-core");

        // Legacy `naiv vm` is no longer a built-in command (falls through to External).
        let c = Cli::try_parse_from(["naiv", "vm", "list"]).unwrap();
        assert!(matches!(c.cmd, Cmd::External(_)));
    }

    #[test]
    fn parse_milestone2_commands() {
        // `naiv exec -it -u admin -w /tmp -e FOO=bar dev1 -- /bin/sh -c 'echo hi'`
        let c = Cli::try_parse_from([
            "naiv", "exec", "-it", "-u", "admin", "-w", "/tmp", "-e", "FOO=bar", "dev1", "--",
            "/bin/sh", "-c", "echo hi",
        ])
        .unwrap();
        let Cmd::Exec(e) = c.cmd else {
            panic!("expected Exec");
        };
        assert!(e.interactive && e.tty && !e.detach);
        assert_eq!(e.user.as_deref(), Some("admin"));
        assert_eq!(e.workdir.as_deref(), Some("/tmp"));
        assert_eq!(e.env, vec!["FOO=bar"]);
        assert_eq!(e.vm, "dev1");
        assert_eq!(e.command, vec!["/bin/sh", "-c", "echo hi"]);

        // `naiv connect dev1`
        let c = Cli::try_parse_from(["naiv", "connect", "-u", "mobile", "dev1"]).unwrap();
        let Cmd::Connect(conn) = c.cmd else {
            panic!("expected Connect");
        };
        assert_eq!(conn.vm, "dev1");
        assert_eq!(conn.user.as_deref(), Some("mobile"));
        assert_eq!(conn.shell, "/bin/zsh");

        // `naiv cp -a -L ./a.txt dev1:/tmp/a.txt`
        let c =
            Cli::try_parse_from(["naiv", "cp", "-a", "-L", "./a.txt", "dev1:/tmp/a.txt"]).unwrap();
        let Cmd::Cp(cp) = c.cmd else {
            panic!("expected Cp");
        };
        assert!(cp.archive && cp.follow_link);
        assert_eq!(cp.src, "./a.txt");
        assert_eq!(cp.dst, "dev1:/tmp/a.txt");

        // `naiv pause` / `naiv resume`
        let c = Cli::try_parse_from(["naiv", "pause", "dev1", "dev2"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Pause(PauseArgs { vms }) if vms == vec!["dev1", "dev2"]));
        let c = Cli::try_parse_from(["naiv", "resume", "dev1"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Resume(ResumeArgs { vms }) if vms == vec!["dev1"]));

        // `naiv login` / `naiv logout` / `naiv tag` / `naiv image tag`
        let c = Cli::try_parse_from([
            "naiv",
            "login",
            "registry.example.com",
            "-u",
            "alice",
            "--password-stdin",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Login(LoginArgs {
                password_stdin: true,
                ..
            })
        ));
        let c = Cli::try_parse_from(["naiv", "logout", "registry.example.com"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Logout(_)));
        let c = Cli::try_parse_from(["naiv", "tag", "base:v1", "registry.example.com/nai/base:v1"])
            .unwrap();
        assert!(matches!(c.cmd, Cmd::Tag(_)));
        let c = Cli::try_parse_from(["naiv", "image", "tag", "base:v1", "alias:v1"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::Tag(_)
            }
        ));

        // `naiv run --rm -e A=1 --env-file .env --env-file .env.local demo:v1 -- /bin/sh -c 'exit 7'`
        let c = Cli::try_parse_from([
            "naiv",
            "run",
            "--rm",
            "-e",
            "A=1",
            "--env-file",
            ".env",
            "--env-file",
            ".env.local",
            "demo:v1",
            "--",
            "/bin/sh",
            "-c",
            "exit 7",
        ])
        .unwrap();
        let Cmd::Run(r) = c.cmd else {
            panic!("expected Run");
        };
        assert!(r.rm);
        assert_eq!(r.env, vec!["A=1"]);
        assert_eq!(
            r.env_file,
            vec![PathBuf::from(".env"), PathBuf::from(".env.local")]
        );
        assert_eq!(r.target, "demo:v1");
        assert_eq!(r.command, vec!["/bin/sh", "-c", "exit 7"]);
    }

    #[test]
    fn parse_milestone3a_commands() {
        // `--socket` global flag
        let c = Cli::try_parse_from(["naiv", "--socket", "/tmp/custom.sock", "ps"]).unwrap();
        assert_eq!(c.socket.as_deref(), Some(Path::new("/tmp/custom.sock")));

        // `naiv task ls / inspect / watch / cancel` and alias `naiv tasks ls`
        let c = Cli::try_parse_from(["naiv", "tasks", "ls"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Task { sub: TaskCmd::Ls }));
        let c = Cli::try_parse_from(["naiv", "task", "watch", "t-123"]).unwrap();
        assert!(
            matches!(c.cmd, Cmd::Task { sub: TaskCmd::Watch { task_id } } if task_id == "t-123")
        );
        let c = Cli::try_parse_from(["naiv", "task", "cancel", "t-123"]).unwrap();
        assert!(
            matches!(c.cmd, Cmd::Task { sub: TaskCmd::Cancel { task_id } } if task_id == "t-123")
        );

        // `naiv snapshot tree` & `naiv snapshot promote`
        let c = Cli::try_parse_from(["naiv", "snapshot", "tree"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Snapshot {
                sub: SnapshotCmd::Tree
            }
        ));
        let c = Cli::try_parse_from(["naiv", "snapshot", "promote", "snap1"]).unwrap();
        assert!(
            matches!(c.cmd, Cmd::Snapshot { sub: SnapshotCmd::Promote { snapshot_id, .. } } if snapshot_id == "snap1")
        );

        // `naiv image materialize` & `naiv image cache-prune`
        let c = Cli::try_parse_from(["naiv", "image", "materialize", "base:v1"]).unwrap();
        assert!(
            matches!(c.cmd, Cmd::Image { sub: ImageCmd::Materialize { image } } if image == "base:v1")
        );
        let c =
            Cli::try_parse_from(["naiv", "image", "cache-prune", "--max-bytes", "1024"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::CachePrune { max_bytes: 1024 }
            }
        ));

        // `naiv system events --since-seq 5 --resource-type vm`
        let c = Cli::try_parse_from([
            "naiv",
            "system",
            "events",
            "--since-seq",
            "5",
            "--resource-type",
            "vm",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::System {
                sub: SystemCmd::Events {
                    since_seq: Some(5),
                    resource_type: Some(ref rt),
                }
            } if rt == "vm"
        ));

        // `--endpoint` & `--token` global flags + `naiv node ls|inspect|drain|undrain`
        let c = Cli::try_parse_from([
            "naiv",
            "--endpoint",
            "http://127.0.0.1:8080",
            "--token",
            "tok",
            "nodes",
            "ls",
            "--region",
            "us-west",
        ])
        .unwrap();
        assert_eq!(c.endpoint.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(c.token.as_deref(), Some("tok"));
        assert!(matches!(
            c.cmd,
            Cmd::Node {
                sub: NodeCmd::Ls {
                    region: Some(ref r),
                    state: None
                }
            } if r == "us-west"
        ));
        let c = Cli::try_parse_from(["naiv", "node", "drain", "mac-01"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Node {
                sub: NodeCmd::Drain { ref node_id }
            } if node_id == "mac-01"
        ));
        let c = Cli::try_parse_from(["naiv", "node", "undrain", "mac-01"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Node {
                sub: NodeCmd::Undrain { ref node_id }
            } if node_id == "mac-01"
        ));

        // Default Template = Warm Snapshot COW Fork CLI flags (`--cold`, `--no-snapshot`, `naiv image warm`)
        let c = Cli::try_parse_from(["naiv", "run", "--cold", "demo:v1"]).unwrap();
        let Cmd::Run(r) = c.cmd else {
            panic!("expected Run");
        };
        assert!(r.cold);
        assert!(r.devices.profile.is_none());

        let c =
            Cli::try_parse_from(["naiv", "build", "--no-snapshot", "-t", "app:v1", "."]).unwrap();
        let Cmd::Build(b) = c.cmd else {
            panic!("expected Build");
        };
        assert!(b.no_snapshot && !b.snapshot);
        for flag in ["--cpus", "--memory", "--mount-slots"] {
            assert!(Cli::try_parse_from(["naiv", "image", "warm", "demo:v1", flag, "4"]).is_err());
        }

        let c = Cli::try_parse_from(["naiv", "image", "warm", "demo:v1", "--force"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::Warm {
                    ref image,

                    force: true,
                    ..
                }
            } if image == "demo:v1"
        ));

        // Step 3 P0-Core CLI flags (`--kernel-override`, `push --kernel / --os-build / --dyld-uuid / --variant`)
        let c = Cli::try_parse_from([
            "naiv",
            "run",
            "--kernel-override",
            "/tmp/kc.im4p",
            "demo:v1",
        ])
        .unwrap();
        let Cmd::Run(r) = c.cmd else {
            panic!("expected Run");
        };
        assert_eq!(
            r.kernel_override.as_deref(),
            Some(Path::new("/tmp/kc.im4p"))
        );

        let c = Cli::try_parse_from([
            "naiv",
            "image",
            "push",
            "demo:v1",
            "hub.internal/nai/demo:v1",
            "--kernel",
            "/tmp/kc.im4p",
            "--os-version",
            "26.5",
            "--os-build",
            "25F71",
            "--dyld-uuid",
            "E4F81234-5678-90AB-CDEF-1234567890AB",
            "--variant",
            "minimal",
            "--kernel-type",
            "naios-xnu",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::Push(ref p)
            } if p.kernel.as_deref() == Some(Path::new("/tmp/kc.im4p"))
                && p.os_build.as_deref() == Some("25F71")
                && p.dyld_uuid.as_deref() == Some("E4F81234-5678-90AB-CDEF-1234567890AB")
                && p.variant.as_deref() == Some("minimal")
        ));

        // Step 3 P0-Init / P2 CLI flags (`image init`, `image ipsw`, `system doctor`, `image import-raw`)
        let c = Cli::try_parse_from([
            "naiv",
            "image",
            "init",
            "macos:26.5",
            "--kernel",
            "naios",
            "--builder-image",
            "macos:26.5-base",
            "--no-snapshot",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::Init(ref a)
            } if a.target == "macos:26.5"
                && a.kernel.as_deref() == Some("naios")
                && a.builder_image.as_deref() == Some("macos:26.5-base")
                && a.no_snapshot
        ));

        let c = Cli::try_parse_from(["naiv", "image", "ipsw", "ls", "--remote"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::Ipsw {
                    sub: cmd::init::IpswCmd::Ls { remote: true }
                }
            }
        ));

        let c = Cli::try_parse_from(["naiv", "system", "doctor"]).unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::System {
                sub: SystemCmd::Doctor
            }
        ));

        let c = Cli::try_parse_from([
            "naiv",
            "image",
            "import-raw",
            "migrated:v1",
            "/tmp/disk.raw",
            "--aux",
            "/tmp/aux.img",
            "--ecid",
            "0x0123456789abcdef",
            "--inject-agent",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Image {
                sub: ImageCmd::ImportRaw {
                    ref image_id,
                    inject_agent: true,
                    ..
                }
            } if image_id == "migrated:v1"
        ));
    }
}
