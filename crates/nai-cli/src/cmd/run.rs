use crate::client::{percent_encode, NaiClient};
use crate::cmd::exec::{exec_stream_via_api_with_ready_hook, resolve_env_vars};
use crate::cmd::network::NetworkCliArgs;
use crate::error::ExitCodeError;
use crate::output::{format_mib, format_ports, format_profile, OutputCtx};
use crate::parse::{
    generate_id, looks_like_oci_ref, parse_cli_mounts_all, parse_cli_ports, parse_disk_backend,
    parse_display, parse_memory_mib, parse_profile,
};
use anyhow::{bail, Result};
use clap::{Args, ValueEnum};
use nai_protocol::api::{ImageDetail, ImagePullRequest, SnapshotSummary, TaskAccepted};
use nai_protocol::{
    default_dial_sock_path, is_remote_uri, validate_mount_specs, AgentExecStreamParams, BootMode,
    MountSpec, NetworkMode, VmConfig, VmRecord,
};
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum PullPolicy {
    Missing,
    Always,
    Never,
}

impl PullPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// Optional cluster placement hints forwarded to `nai-gateway` (`X-Nai-Prefer-Region`,
/// `X-Nai-Prefer-DC`, `X-Nai-Prefer-Node` and matching JSON body hints).
#[derive(Args, Debug, Clone, Default)]
pub struct PlacementCliArgs {
    /// Preferred cluster region (overrides active context's default `region`).
    #[arg(long, help_heading = "Cluster Placement Options")]
    pub region: Option<String>,
    /// Preferred cluster datacenter / zone (overrides active context's default `dc`).
    #[arg(long, help_heading = "Cluster Placement Options")]
    pub dc: Option<String>,
    /// Preferred target cluster Mac node ID (`X-Nai-Prefer-Node`).
    #[arg(long = "node", help_heading = "Cluster Placement Options")]
    pub node: Option<String>,
}

impl PlacementCliArgs {
    fn resolve(&self, client: &NaiClient) -> (Option<String>, Option<String>, Option<String>) {
        let region = self
            .region
            .as_deref()
            .or_else(|| client.default_region())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let dc = self
            .dc
            .as_deref()
            .or_else(|| client.default_dc())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let node = self
            .node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        (region, dc, node)
    }

    fn apply(
        &self,
        client: &NaiClient,
        body: &mut serde_json::Value,
    ) -> Vec<(&'static str, String)> {
        let (region, dc, node) = self.resolve(client);
        let mut headers = Vec::new();
        if let Some(r) = region {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("prefer_region".to_string(), json!(r));
            }
            headers.push(("X-Nai-Prefer-Region", r));
        }
        if let Some(d) = dc {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("prefer_dc".to_string(), json!(d));
            }
            headers.push(("X-Nai-Prefer-DC", d));
        }
        if let Some(n) = node {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("prefer_node_id".to_string(), json!(n));
            }
            headers.push(("X-Nai-Prefer-Node", n));
        }
        headers
    }
}

#[derive(Args, Debug)]
pub struct VcpuSchedulingArgs {
    /// Host vCPU thread QoS: inherit, background, utility, default, user-initiated, user-interactive.
    #[arg(long, default_value = "inherit")]
    pub vcpu_qos: nai_protocol::VcpuQos,
    /// Record host CPU and per-performance-level CPU time under run/<vm>/vcpu-*.csv.
    #[arg(long)]
    pub vcpu_trace: bool,
}

impl VcpuSchedulingArgs {
    fn config(&self) -> nai_protocol::VcpuScheduling {
        nai_protocol::VcpuScheduling {
            qos: self.vcpu_qos,
            trace: self.vcpu_trace,
        }
    }
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Image name, local snapshot ID, or remote OCI reference.
    pub target: String,
    /// Assign a name/ID to the VM (auto-generated if omitted).
    #[arg(long)]
    pub name: Option<String>,
    /// Run in background and print VM ID.
    #[arg(short = 'd', long)]
    pub detach: bool,
    /// Keep STDIN open when running an attached command or shell.
    #[arg(short = 'i', long)]
    pub interactive: bool,
    /// Allocate a pseudo-TTY when running an attached command or shell.
    #[arg(short = 't', long)]
    pub tty: bool,
    /// Automatically remove the VM when the attached command, interactive shell, or `--view` exits.
    #[arg(long)]
    pub rm: bool,
    /// Open native zero-copy Metal desktop window after starting.
    #[arg(long)]
    pub view: bool,
    /// Username or UID for the attached guest command (`<name|uid>[:<group|gid>]`).
    #[arg(short = 'u', long)]
    pub user: Option<String>,
    /// Working directory inside the guest for the attached command.
    #[arg(short = 'w', long)]
    pub workdir: Option<String>,
    /// Environment variables for the attached command (`KEY=VALUE` or `KEY` from host).
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    /// Read in a file of environment variables (repeatable; `-e`/`--env` overrides file entries).
    #[arg(long = "env-file")]
    pub env_file: Vec<PathBuf>,
    /// Treat `<TARGET>` explicitly as a local snapshot ID (COW fork).
    #[arg(long, conflicts_with = "from_image")]
    pub from_snapshot: bool,
    /// Treat `<TARGET>` explicitly as an image name / OCI reference.
    #[arg(long, conflicts_with = "from_snapshot")]
    pub from_image: bool,
    /// Force a full cold boot from the image instead of COW-forking its local warm snapshot.
    #[arg(long, conflicts_with = "from_snapshot")]
    pub cold: bool,
    /// Policy for pulling remote OCI images (`missing`, `always`, `never`).
    #[arg(long, value_enum, default_value_t = PullPolicy::Missing)]
    pub pull: PullPolicy,
    /// Enable RegistryFS lazy on-demand pulling when auto-pulling an OCI image.
    #[arg(long)]
    pub lazy: bool,
    /// Stream guest serial boot logs and lazy block-pull progress to stderr while starting.
    #[arg(long)]
    pub verbose: bool,
    /// Number of vCPUs (default `4` for cold boot; inherits snapshot CPUs on fork).
    #[arg(long, alias = "cpu")]
    pub cpus: Option<u32>,
    #[command(flatten)]
    pub scheduling: VcpuSchedulingArgs,
    /// Memory size (e.g. `4G`, `4096M`, or plain MiB; default `4G` on cold boot).
    #[arg(short = 'm', long = "memory", aliases = ["mem", "ram-mb"])]
    pub memory: Option<String>,
    /// Machine profile: `headless` (`macos-headless`) or `gui` (`macos-gui`; inherits image/snapshot profile if omitted).
    #[arg(long)]
    pub profile: Option<String>,
    /// Virtual display logical size `WxH` when using `gui` profile (inherits image recommend display, else `1280x800`).
    #[arg(long)]
    pub display: Option<String>,
    /// Enable 2x Retina HiDPI display scaling (`gui` profile).
    #[arg(long)]
    pub hidpi: bool,
    /// Docker-style volume mount: `<vol_name|host_path>:<guest>[:ro|rw|cow|direct]` or `<guest>` (anonymous volume).
    #[arg(short = 'v', long = "volume")]
    pub volumes: Vec<String>,
    /// Structured mount: `type=image|volume|bind|disk,src=...,dst=...,readonly|rw|cow[,uid=U,gid=G,noowners]`.
    /// On APFS block mounts, `noowners` maps files to the calling non-root user; `uid`/`gid` pins
    /// ownership (implicitly enabling `noowners`). Use `--mount type=image,...` instead of
    /// `--image-mount` when owner control is needed.
    #[arg(long = "mount")]
    pub mounts: Vec<String>,
    /// Mount an OCI/S3/HTTP OverlayBD image as an ephemeral COW data volume (`MOUNT_PATH=IMAGE`).
    #[arg(long = "image-mount", value_name = "MOUNT_PATH=IMAGE")]
    pub image_mounts: Vec<String>,
    /// Mount an OCI/S3/HTTP OverlayBD image read-only (`MOUNT_PATH=IMAGE`).
    #[arg(long = "image-mount-ro", value_name = "MOUNT_PATH=IMAGE")]
    pub image_mounts_ro: Vec<String>,
    /// Pre-allocate `N` empty `virtio-fs` slots (`nai-slot-0..N-1`) for dynamic COW fork rebinding.
    #[arg(long, default_value_t = 0)]
    pub mount_slots: u8,
    /// Docker-style port forward: `-p [host_ip:]host_port:guest_port` or `-p guest_port`.
    #[arg(short = 'p', long = "publish")]
    pub ports: Vec<String>,
    /// Virtual USB UVC camera source (`test-pattern[:WxH[@fps]]` or `shm:/path/to/camera.shm`).
    #[arg(long)]
    pub camera: Option<String>,
    /// Optional per-VM text overlay stamped onto virtual camera NV12 frames.
    #[arg(long)]
    pub camera_label: Option<String>,

    /// Storage backend: `overlaybd` (default) or `raw`.
    #[arg(
        long,
        default_value = "overlaybd",
        help_heading = "Advanced Boot Options"
    )]
    pub disk_backend: String,
    /// Path to Ambrosia firmware binary.
    #[arg(long, help_heading = "Advanced Boot Options")]
    pub firmware: Option<PathBuf>,
    /// Optional direct kernel path (`DirectKernel` mode).
    #[arg(long, help_heading = "Advanced Boot Options")]
    pub kernel: Option<PathBuf>,
    /// Optional detached kernelcache (`kernelcache.im4p` or raw Mach-O) injected into Ambrosia
    /// `bundle.cpio` as `override-kernelcache.im4p` without mutating Preboot.
    #[arg(long = "kernel-override", help_heading = "Advanced Boot Options")]
    pub kernel_override: Option<PathBuf>,
    /// Kernel / firmware boot arguments.
    #[arg(long, help_heading = "Advanced Boot Options")]
    pub boot_args: Option<String>,
    /// Host physical memory reclaim strategy: `auto` (default), `balloon`, `hvc`, or `none`.
    #[arg(long, default_value = "auto", help_heading = "Advanced Memory Options")]
    pub memory_reclaim: String,
    /// Minimum guest memory floor (e.g. `2G`, `1536M`); also enables elastic boot floor.
    #[arg(long, help_heading = "Advanced Memory Options")]
    pub memory_min: Option<String>,
    /// Explicitly disable Split-Mapping DAX (`dyld_shared_cache` cross-VM sharing; enabled automatically by default).
    #[arg(long = "no-dax", help_heading = "Advanced Memory Options")]
    pub no_dax: bool,
    #[command(flatten)]
    pub network: NetworkCliArgs,
    #[command(flatten)]
    pub placement: PlacementCliArgs,

    /// Optional command and arguments to execute inside the VM via `nai-agent`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct CreateArgs {
    /// Registered local image name.
    pub image: String,
    /// Assign a name/ID to the VM (auto-generated if omitted).
    #[arg(long)]
    pub name: Option<String>,
    /// Number of vCPUs.
    #[arg(long, alias = "cpu", default_value_t = 4)]
    pub cpus: u32,
    #[command(flatten)]
    pub scheduling: VcpuSchedulingArgs,
    /// Memory size (e.g. `4G`, `4096M`, or plain MiB).
    #[arg(short = 'm', long = "memory", aliases = ["mem", "ram-mb"], default_value = "4G")]
    pub memory: String,
    /// Machine profile: `headless` (`macos-headless`) or `gui` (`macos-gui`).
    #[arg(long, default_value = "headless")]
    pub profile: String,
    /// Virtual display logical size `WxH` (defaults to `1280x800` on macOS; template default on `vphone`).
    #[arg(long)]
    pub display: Option<String>,
    /// Enable 2x Retina HiDPI display scaling (`gui` profile).
    #[arg(long)]
    pub hidpi: bool,
    /// Docker-style volume mount: `<vol_name|host_path>:<guest>[:ro|rw|cow|direct]` or `<guest>` (anonymous volume).
    #[arg(short = 'v', long = "volume")]
    pub volumes: Vec<String>,
    /// Structured mount: `type=image|volume|bind|disk,src=...,dst=...,readonly|rw|cow[,uid=U,gid=G,noowners]`.
    /// On APFS block mounts, `noowners` maps files to the calling non-root user; `uid`/`gid` pins
    /// ownership (implicitly enabling `noowners`). Use `--mount type=image,...` instead of
    /// `--image-mount` when owner control is needed.
    #[arg(long = "mount")]
    pub mounts: Vec<String>,
    /// Mount an OCI/S3/HTTP OverlayBD image as an ephemeral COW data volume (`MOUNT_PATH=IMAGE`).
    #[arg(long = "image-mount", value_name = "MOUNT_PATH=IMAGE")]
    pub image_mounts: Vec<String>,
    /// Mount an OCI/S3/HTTP OverlayBD image read-only (`MOUNT_PATH=IMAGE`).
    #[arg(long = "image-mount-ro", value_name = "MOUNT_PATH=IMAGE")]
    pub image_mounts_ro: Vec<String>,
    /// Pre-allocate `N` empty `virtio-fs` slots (`nai-slot-0..N-1`) for dynamic COW fork rebinding.
    #[arg(long, default_value_t = 0)]
    pub mount_slots: u8,
    /// Docker-style port forward: `-p [host_ip:]host_port:guest_port` or `-p guest_port`.
    #[arg(short = 'p', long = "publish")]
    pub ports: Vec<String>,
    /// Virtual USB UVC camera source.
    #[arg(long)]
    pub camera: Option<String>,
    /// Optional per-VM text overlay stamped onto virtual camera frames.
    #[arg(long)]
    pub camera_label: Option<String>,

    /// Storage backend: `overlaybd` (default) or `raw`.
    #[arg(
        long,
        default_value = "overlaybd",
        help_heading = "Advanced Boot Options"
    )]
    pub disk_backend: String,
    /// Path to Ambrosia firmware binary.
    #[arg(long, help_heading = "Advanced Boot Options")]
    pub firmware: Option<PathBuf>,
    /// Optional direct kernel path (`DirectKernel` mode).
    #[arg(long, help_heading = "Advanced Boot Options")]
    pub kernel: Option<PathBuf>,
    /// Optional detached kernelcache (`kernelcache.im4p` or raw Mach-O) injected into Ambrosia
    /// `bundle.cpio` as `override-kernelcache.im4p`.
    #[arg(long = "kernel-override", help_heading = "Advanced Boot Options")]
    pub kernel_override: Option<PathBuf>,
    /// Kernel / firmware boot arguments.
    #[arg(long, help_heading = "Advanced Boot Options")]
    pub boot_args: Option<String>,
    /// Host physical memory reclaim strategy: `auto` (default), `balloon`, `hvc`, or `none`.
    #[arg(long, default_value = "auto", help_heading = "Advanced Memory Options")]
    pub memory_reclaim: String,
    /// Minimum guest memory floor (e.g. `2G`, `1536M`); also enables elastic boot floor.
    #[arg(long, help_heading = "Advanced Memory Options")]
    pub memory_min: Option<String>,
    /// Explicitly disable Split-Mapping DAX (`dyld_shared_cache` cross-VM sharing; enabled automatically by default).
    #[arg(long = "no-dax", help_heading = "Advanced Memory Options")]
    pub no_dax: bool,
    #[command(flatten)]
    pub network: NetworkCliArgs,
    #[command(flatten)]
    pub placement: PlacementCliArgs,
}

#[derive(Args, Debug)]
pub struct ForkArgs {
    /// Source snapshot ID to COW-fork from.
    pub snapshot: String,
    /// Assign a name/ID to the forked VM (prefix when `--count > 1`).
    #[arg(long)]
    pub name: Option<String>,
    /// Number of concurrent COW forks to spawn (default `1`).
    #[arg(long, default_value_t = 1)]
    pub count: usize,
    /// Run in background and print VM ID(s).
    #[arg(short = 'd', long)]
    pub detach: bool,
    /// Open native Metal desktop window after forking (only when `--count == 1`).
    #[arg(long)]
    pub view: bool,
    /// Override vCPU count.
    #[arg(long, alias = "cpu")]
    pub cpus: Option<u32>,
    #[command(flatten)]
    pub scheduling: VcpuSchedulingArgs,
    /// Override memory size (e.g. `4G`, `4096M`, or plain MiB).
    #[arg(short = 'm', long = "memory", aliases = ["mem", "ram-mb"])]
    pub memory: Option<String>,
    /// Override or attach volume mounts into pre-allocated fork slots.
    #[arg(short = 'v', long = "volume")]
    pub volumes: Vec<String>,
    /// Override or attach structured mounts on fork (`type=image|volume|bind|disk,...[,uid=U,gid=G,noowners]`).
    #[arg(long = "mount")]
    pub mounts: Vec<String>,
    /// Attach an OCI/S3/HTTP OverlayBD image as an ephemeral COW volume on fork (`MOUNT_PATH=IMAGE`).
    #[arg(long = "image-mount", value_name = "MOUNT_PATH=IMAGE")]
    pub image_mounts: Vec<String>,
    /// Attach an OCI/S3/HTTP OverlayBD image read-only on fork (`MOUNT_PATH=IMAGE`).
    #[arg(long = "image-mount-ro", value_name = "MOUNT_PATH=IMAGE")]
    pub image_mounts_ro: Vec<String>,
    /// Docker-style port forward on fork.
    #[arg(short = 'p', long = "publish")]
    pub ports: Vec<String>,
    /// Virtual USB UVC camera source.
    #[arg(long)]
    pub camera: Option<String>,
    /// Optional per-VM text overlay stamped onto virtual camera frames.
    #[arg(long)]
    pub camera_label: Option<String>,
    /// Host physical memory reclaim strategy: `auto` (default), `balloon`, `hvc`, or `none`.
    #[arg(long, default_value = "auto", help_heading = "Advanced Memory Options")]
    pub memory_reclaim: String,
    /// Minimum guest memory floor (e.g. `2G`, `1536M`).
    #[arg(long, help_heading = "Advanced Memory Options")]
    pub memory_min: Option<String>,
    #[command(flatten)]
    pub network: NetworkCliArgs,
    #[command(flatten)]
    pub placement: PlacementCliArgs,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ResolvedTarget {
    Snapshot(String),
    LocalImage(String),
    PullOciImage(String),
}

/// Deterministic target resolution for `nai run <target>`:
/// 1. Explicit `--from-snapshot` -> `Snapshot`
/// 2. Explicit `--from-image` -> `LocalImage` or `PullOciImage` depending on `pull_policy`
/// 3. Auto: local snapshot -> local image -> remote OCI ref (subject to `pull_policy`)
pub fn resolve_run_target(
    target: &str,
    from_snapshot: bool,
    from_image: bool,
    pull_policy: PullPolicy,
    local_snapshots: &[String],
    local_images: &[String],
) -> Result<ResolvedTarget> {
    let has_snap = local_snapshots.iter().any(|s| s == target);
    let has_img = local_images.iter().any(|i| i == target);

    if from_snapshot {
        if !has_snap {
            bail!("unknown snapshot '{target}'");
        }
        return Ok(ResolvedTarget::Snapshot(target.to_string()));
    }

    if from_image {
        return match pull_policy {
            PullPolicy::Always => Ok(ResolvedTarget::PullOciImage(target.to_string())),
            PullPolicy::Missing if has_img => Ok(ResolvedTarget::LocalImage(target.to_string())),
            PullPolicy::Missing => Ok(ResolvedTarget::PullOciImage(target.to_string())),
            PullPolicy::Never if has_img => Ok(ResolvedTarget::LocalImage(target.to_string())),
            PullPolicy::Never => bail!("image '{target}' not found locally (--pull=never)"),
        };
    }

    if pull_policy == PullPolicy::Always {
        return Ok(ResolvedTarget::PullOciImage(target.to_string()));
    }
    if has_snap {
        return Ok(ResolvedTarget::Snapshot(target.to_string()));
    }
    if has_img {
        return Ok(ResolvedTarget::LocalImage(target.to_string()));
    }
    if pull_policy != PullPolicy::Never && looks_like_oci_ref(target) {
        return Ok(ResolvedTarget::PullOciImage(target.to_string()));
    }
    bail!(
        "target '{target}' not found in local snapshots or images (pass a full OCI reference or run `nai pull` first)"
    )
}

fn build_memory_reclaim_config(
    mode_str: &str,
    memory_min: Option<&str>,
) -> Result<nai_protocol::MemoryReclaimConfig> {
    let mode =
        nai_protocol::MemoryReclaimMode::parse_str(mode_str).map_err(|e| anyhow::anyhow!(e))?;
    let min_memory_mib = memory_min.map(parse_memory_mib).transpose()?;
    Ok(nai_protocol::MemoryReclaimConfig {
        mode,
        min_memory_mib,
        elastic_boot_floor: min_memory_mib.is_some(),
        target_headroom_mib: None,
        idle_threshold_secs: None,
    })
}

/// Reject local host bind/disk mounts in remote cluster mode so users get an actionable error
/// instead of silently referencing paths on a remote macOS cluster node.
pub fn validate_remote_mounts(is_remote: bool, mounts: &[MountSpec]) -> Result<()> {
    if !is_remote {
        return Ok(());
    }
    for m in mounts {
        match m {
            MountSpec::Bind(b) => {
                bail!(
                    "local bind mount '{}' -> '{}' is not supported in remote cluster mode (`--endpoint`); \
                     use `nai cp` to transfer files, or `--image-mount <guest_path>=<oci|s3|http-uri>` for lazy remote data volumes",
                    b.host_path.display(),
                    b.guest_path.display(),
                );
            }
            MountSpec::Disk(d) => {
                if d.volume_name.is_some() {
                    continue;
                }
                let src = d.source_path.to_string_lossy();
                if is_remote_uri(&src) {
                    continue;
                }
                let looks_like_local_path = src.starts_with('/')
                    || src.starts_with("./")
                    || src.starts_with("../")
                    || src.starts_with('~')
                    || d.source_path.is_file();
                if looks_like_local_path
                    || d.backend != Some(nai_protocol::DiskBackendKind::OverlayBd)
                {
                    bail!(
                        "local disk mount '{}' is not supported in remote cluster mode (`--endpoint`); \
                         use `--image-mount <guest_path>=<oci|s3|http-uri>` or `--mount type=image,src=<uri>,dst=<guest_path>` instead",
                        d.source_path.display(),
                    );
                }
            }
        }
    }
    Ok(())
}

/// Fetch snapshot IDs from either a local `nai-manager` (JSON array of `SnapshotSummary`) or a
/// cluster `nai-gateway` (`{"snapshots": [{"id": ...}, ...]}`).
async fn list_snapshot_ids(client: &NaiClient) -> Result<Vec<String>> {
    let raw_snaps = client.get_json("/v1/snapshots").await?;
    parse_snapshot_ids_json(&raw_snaps)
}

/// Decode a single forked `VmRecord` from `POST /v1/snapshots/{id}/fork` or `POST /v1/vms/{id}/fork`,
/// accepting both `nai-manager`'s canonical `{"snapshot_id": ..., "vms": [VmRecord]}` envelope and a
/// bare `VmRecord` object.
fn decode_fork_vm_record(val: serde_json::Value) -> Result<VmRecord> {
    if let Some(first) = val
        .get("vms")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
    {
        return Ok(serde_json::from_value(first.clone())?);
    }
    Ok(serde_json::from_value(val)?)
}

fn parse_snapshot_ids_json(raw_snaps: &serde_json::Value) -> Result<Vec<String>> {
    if let Some(arr) = raw_snaps.get("snapshots").and_then(|v| v.as_array()) {
        return Ok(arr
            .iter()
            .filter_map(|v| {
                v.get("id")
                    .or_else(|| v.get("snapshot_id"))
                    .and_then(|s| s.as_str())
                    .map(ToString::to_string)
            })
            .collect());
    }
    if let Some(arr) = raw_snaps.as_array() {
        return Ok(arr
            .iter()
            .filter_map(|v| {
                v.get("snapshot_id")
                    .or_else(|| v.get("id"))
                    .and_then(|s| s.as_str())
                    .map(ToString::to_string)
            })
            .collect());
    }
    let snaps: Vec<SnapshotSummary> = serde_json::from_value(raw_snaps.clone())?;
    Ok(snaps.into_iter().map(|s| s.snapshot_id).collect())
}

#[allow(clippy::too_many_arguments)]
fn build_vm_config(
    data_dir: &std::path::Path,
    is_remote: bool,
    vm_id: String,
    image: String,
    profile_str: &str,
    display_str: Option<&str>,
    hidpi: bool,
    cpus: u32,
    memory_str: &str,
    disk_backend_str: &str,
    firmware: Option<PathBuf>,
    kernel: Option<PathBuf>,
    kernel_override: Option<PathBuf>,
    boot_args: Option<String>,
    volumes: &[String],
    mounts: &[String],
    image_mounts: &[String],
    image_mounts_ro: &[String],
    mount_slots: u8,
    ports: &[String],
    camera: Option<String>,
    camera_label: Option<String>,
    memory_reclaim_str: &str,
    memory_min_str: Option<&str>,
    no_dax: bool,
    network_args: &NetworkCliArgs,
) -> Result<VmConfig> {
    let (networks, network_policy, network_airgapped) = network_args.build()?;
    if is_remote {
        if let Some(ref fw) = firmware {
            bail!(
                "local `--firmware '{}'` is not supported in remote cluster mode (`--endpoint` / active cluster context); omit `--firmware` to use the scheduled Mac node's default firmware",
                fw.display()
            );
        }
        if let Some(ref k) = kernel {
            bail!(
                "local `--kernel '{}'` is not supported in remote cluster mode (`--endpoint` / active cluster context)",
                k.display()
            );
        }
        if let Some(ref ko) = kernel_override {
            bail!(
                "local `--kernel-override '{}'` is not supported in remote cluster mode (`--endpoint` / active cluster context); package the custom kernel into an OCI image layer instead",
                ko.display()
            );
        }
    }
    let profile = parse_profile(profile_str)?;
    let (display_width, display_height) = match display_str {
        Some(spec) => {
            let (w, h) = parse_display(spec)?;
            (Some(w), Some(h))
        }
        None if profile == nai_protocol::MachineProfile::Vphone => (None, None),
        None => {
            let (w, h) = parse_display("1280x800")?;
            (Some(w), Some(h))
        }
    };
    let memory_mib = parse_memory_mib(memory_str)?;
    let disk_backend = parse_disk_backend(disk_backend_str)?;
    let boot_mode = if profile == nai_protocol::MachineProfile::Vphone {
        BootMode::Vphone {
            template_dir: firmware,
            ecid: None,
            boot_args,
            screen_ppi: None,
            screen_scale: None,
            mac_address: None,
        }
    } else if let Some(k) = kernel {
        BootMode::DirectKernel {
            kernel_path: k,
            dtb_path: None,
            initrd_path: None,
            boot_args: boot_args.or_else(|| Some("console=ttyAMA0".into())),
        }
    } else {
        BootMode::Ambrosia {
            // Leave empty unless explicitly overridden via `--firmware` so the owning Mac node
            // resolves its own `default_firmware_path()` (prevents Linux/remote path leakage and
            // preserves Warm Snapshot eligibility).
            firmware_path: firmware.unwrap_or_default(),
            boot_args,
            ecid: None,
        }
    };
    let parsed_mounts = parse_cli_mounts_all(volumes, mounts, image_mounts, image_mounts_ro)?;
    validate_remote_mounts(is_remote, &parsed_mounts)?;
    let parsed_ports = parse_cli_ports(ports)?;
    validate_mount_specs(profile, false, &parsed_mounts, mount_slots)
        .map_err(|e| anyhow::anyhow!(e))?;
    let (root_disk, overlaybd_upper_dir, serial_log, control_sock, dial_sock) = if is_remote {
        // Never leak client-local paths into remote cluster VmConfigs; the scheduled Mac node's
        // `nai-manager` assigns canonical paths under its own `data_dir/run/<vm_id>/`.
        (PathBuf::new(), None, None, PathBuf::new(), PathBuf::new())
    } else {
        let run_dir = data_dir.join("run").join(&vm_id);
        (
            run_dir.join("root.raw"),
            Some(run_dir.join("root-upper")),
            Some(run_dir.join("serial.log")),
            run_dir.join(format!("vm-{vm_id}.ctrl.sock")),
            default_dial_sock_path(&run_dir, &vm_id),
        )
    };
    Ok(VmConfig {
        vm_id: vm_id.clone(),
        name: vm_id.clone(),
        profile,
        boot_mode,
        cpus,
        memory_mib,
        disk_backend,
        root_disk,
        aux_disk: None,
        overlaybd_lower_layers: vec![],
        overlaybd_upper_dir,
        image_id: Some(image),
        snapshot_parent_id: None,
        restore_from: None,
        network_mode: NetworkMode::DynamicProxy,
        networks,
        network_policy,
        network_airgapped,
        always_denied_cidrs: vec![],
        serial_log,
        control_sock,
        dial_sock,
        vsock_sock: None,
        inherited_lease_fds: vec![],
        display_width,
        display_height,
        display_hidpi: hidpi,
        mounts: parsed_mounts,
        reserved_fs_slots: mount_slots,
        ports: parsed_ports,
        camera,
        camera_label,
        vcpu_scheduling: Default::default(),
        memory_reclaim: build_memory_reclaim_config(memory_reclaim_str, memory_min_str)?,
        kernel_override,
        kernel_digest: None,
        local_policy_override: None,
        sfr_apticket_override: None,
        tools_dir: None,
        tools_digest: None,
        dax_mode: if no_dax {
            nai_protocol::DaxMode::Disabled
        } else {
            nai_protocol::DaxMode::Auto
        },
        dax_file: None,
        labels: std::collections::BTreeMap::new(),
        api_sock: None,
    })
}

pub async fn handle_create(client: &NaiClient, args: CreateArgs, out: OutputCtx) -> Result<()> {
    let vm_id = args.name.unwrap_or_else(|| generate_id("nai"));
    let mut cfg = build_vm_config(
        client.data_dir(),
        client.is_remote(),
        vm_id,
        args.image,
        &args.profile,
        args.display.as_deref(),
        args.hidpi,
        args.cpus,
        &args.memory,
        &args.disk_backend,
        args.firmware,
        args.kernel,
        args.kernel_override,
        args.boot_args,
        &args.volumes,
        &args.mounts,
        &args.image_mounts,
        &args.image_mounts_ro,
        args.mount_slots,
        &args.ports,
        args.camera,
        args.camera_label,
        &args.memory_reclaim,
        args.memory_min.as_deref(),
        args.no_dax,
        &args.network,
    )?;
    cfg.vcpu_scheduling = args.scheduling.config();
    let mut req_body = json!({
        "config": cfg,
        "pull_policy": "missing",
        "lazy": client.is_remote(),
    });
    let hdr_owned = args.placement.apply(client, &mut req_body);
    let hdr_refs: Vec<(&str, &str)> = hdr_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let rec: VmRecord = client
        .post_typed_with_headers("/v1/vms", &req_body, &hdr_refs)
        .await?;
    if out.quiet || !out.is_json() {
        out.print_id(&rec.vm_id);
    } else {
        out.print_json(&rec)?;
    }
    Ok(())
}

fn strip_oci_scheme(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix("oci+http://")
        .or_else(|| t.strip_prefix("oci://"))
        .or_else(|| t.strip_prefix("https://"))
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t)
}

/// Look up a local `ImageDetail` by exact `image_id`, exact `oci_reference`, or scheme-normalized
/// `oci_reference` (matching `oci://`, `oci+http://`, `http(s)://`, and bare `host/repo:tag`).
fn find_local_image_detail<'a>(
    img_details: &'a [ImageDetail],
    target: &str,
) -> Option<&'a ImageDetail> {
    if let Some(d) = img_details.iter().find(|i| i.image_id == target) {
        return Some(d);
    }
    if let Some(d) = img_details
        .iter()
        .find(|i| i.oci_reference.as_deref() == Some(target))
    {
        return Some(d);
    }
    let norm = strip_oci_scheme(target);
    img_details.iter().find(|i| {
        i.oci_reference
            .as_deref()
            .is_some_and(|r| strip_oci_scheme(r) == norm)
    })
}

/// Start a VM via `nai run`, returning the started `VmRecord` (so `main.rs` can optionally
/// launch the native Metal desktop viewer on the OS main thread when `--view` was set).
pub async fn handle_run(client: &NaiClient, args: RunArgs, out: OutputCtx) -> Result<VmRecord> {
    let resolved_env = resolve_env_vars(&args.env_file, &args.env)?;
    let snap_ids = list_snapshot_ids(client).await?;

    let img_details: Vec<ImageDetail> =
        match client.get_typed::<Vec<ImageDetail>>("/v1/images").await {
            Ok(imgs) => imgs,
            Err(_) if client.is_remote() => Vec::new(),
            Err(e) => return Err(e),
        };
    let mut img_names: Vec<String> = img_details.iter().map(|i| i.image_id.clone()).collect();
    if client.is_remote()
        && !args.from_snapshot
        && !snap_ids.iter().any(|s| s == &args.target)
        && !img_names.iter().any(|i| i == &args.target)
    {
        img_names.push(args.target.clone());
    }

    let resolved =
        if client.is_remote() && !args.from_snapshot && !snap_ids.iter().any(|s| s == &args.target)
        {
            // In remote cluster mode, always delegate OCI pull policy (`missing` / `always` / `never`)
            // to the scheduled Mac node via `POST /v1/vms` so only the selected node performs an
            // on-demand `--lazy` pull instead of hitting a non-existent `/v1/images/pull` gateway route.
            ResolvedTarget::LocalImage(args.target.clone())
        } else {
            let matched_local = if !args.from_snapshot
                && (args.from_image || args.cold || !snap_ids.iter().any(|s| s == &args.target))
            {
                find_local_image_detail(&img_details, &args.target)
            } else {
                None
            };
            let effective_target: &str = match (args.pull, matched_local) {
                (PullPolicy::Always, Some(d))
                    if !looks_like_oci_ref(&args.target) && d.oci_reference.is_some() =>
                {
                    d.oci_reference.as_deref().unwrap_or(&args.target)
                }
                (PullPolicy::Missing | PullPolicy::Never, Some(d)) => d.image_id.as_str(),
                _ => args.target.as_str(),
            };
            resolve_run_target(
                effective_target,
                args.from_snapshot,
                args.from_image || args.cold,
                args.pull,
                &snap_ids,
                &img_names,
            )?
        };

    let rec: VmRecord = match resolved {
        ResolvedTarget::Snapshot(snapshot_id) => {
            let parsed_mounts = parse_cli_mounts_all(
                &args.volumes,
                &args.mounts,
                &args.image_mounts,
                &args.image_mounts_ro,
            )?;
            validate_remote_mounts(client.is_remote(), &parsed_mounts)?;
            let parsed_ports = parse_cli_ports(&args.ports)?;
            let memory_mib = args.memory.as_deref().map(parse_memory_mib).transpose()?;
            let vm_id = args.name.unwrap_or_else(|| generate_id("fork"));
            let (networks, network_policy, network_airgapped) = args.network.build()?;
            let url = format!("/v1/snapshots/{}/fork", percent_encode(&snapshot_id));
            let mut body = json!({
                "vm_id": vm_id,
                "cpus": args.cpus,
                "vcpu_scheduling": args.scheduling.config(),
                "memory_mib": memory_mib,
                "mounts": parsed_mounts,
                "ports": parsed_ports,
                "camera": args.camera,
                "camera_label": args.camera_label,
                "memory_reclaim": build_memory_reclaim_config(&args.memory_reclaim, args.memory_min.as_deref())?,
                "networks": networks,
                "network_policy": network_policy,
                "network_airgapped": network_airgapped,
            });
            let hdr_owned = args.placement.apply(client, &mut body);
            let hdr_refs: Vec<(&str, &str)> =
                hdr_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let fork_val = client
                .post_json_with_headers(&url, &body, &hdr_refs)
                .await?;
            decode_fork_vm_record(fork_val)?
        }
        ResolvedTarget::LocalImage(image_name) => {
            let img_detail = img_details.iter().find(|i| i.image_id == image_name);
            create_and_start_from_image(client, &args, image_name, img_detail).await?
        }
        ResolvedTarget::PullOciImage(reference) => {
            if !out.is_json() {
                eprintln!("Pulling OCI image {reference}...");
            }
            let pull_req = ImagePullRequest {
                reference: reference.clone(),
                name: None,
                lazy: args.lazy,
                username: None,
                password: None,
            };
            let accepted: TaskAccepted = client
                .post_typed("/v1/images/pull", &serde_json::to_value(&pull_req)?)
                .await?;
            let task = client
                .wait_for_task(&accepted.task_id, crate::progress::progress_enabled(&out))
                .await?;
            let image_name = task
                .result
                .as_ref()
                .and_then(|v| v.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or(reference);
            let img_detail = client
                .get_typed::<ImageDetail>(&format!("/v1/images/{}", percent_encode(&image_name)))
                .await
                .ok();
            create_and_start_from_image(client, &args, image_name, img_detail.as_ref()).await?
        }
    };

    let should_exec =
        !args.detach && !args.view && (!args.command.is_empty() || args.interactive || args.tty);

    if should_exec {
        let mut boot_monitor = crate::progress::BootProgressGuard::start(
            client.clone(),
            rec.vm_id.clone(),
            crate::progress::progress_enabled(&out),
            args.verbose,
        );
        // Ensure all configured mounts (`-v`, `--mount`, Dockerfile `VOLUME`) are mounted inside
        // the guest before executing the attached command (eliminating the cold-boot mount race).
        let mounts_url = format!("/v1/vms/{}/mounts", percent_encode(&rec.vm_id));
        let has_mounts = client
            .get_json(&mounts_url)
            .await
            .ok()
            .and_then(|v| {
                v.get("configured_mounts")
                    .and_then(|m| m.as_array())
                    .map(|a| !a.is_empty())
            })
            .unwrap_or(
                !args.volumes.is_empty()
                    || !args.mounts.is_empty()
                    || !args.image_mounts.is_empty()
                    || !args.image_mounts_ro.is_empty(),
            );
        if has_mounts {
            if let Err(e) = wait_and_sync_mounts(client, &rec.vm_id, Duration::from_secs(120)).await
            {
                boot_monitor.stop();
                return Err(e);
            }
        }

        // Inherit ENTRYPOINT / CMD from image runtime_config when running from a built image.
        let img_rc = match rec.image_id.as_deref() {
            Some(img_id) => client
                .get_typed::<ImageDetail>(&format!("/v1/images/{}", percent_encode(img_id)))
                .await
                .ok()
                .map(|d| d.runtime_config),
            None => None,
        };
        let effective_argv: Vec<String> = match img_rc {
            Some(ref rc) if !rc.entrypoint.is_empty() => {
                let mut full = rc.entrypoint.clone();
                if !args.command.is_empty() {
                    full.extend(args.command.iter().cloned());
                } else {
                    full.extend(rc.cmd.iter().cloned());
                }
                full
            }
            Some(ref rc) if args.command.is_empty() && !rc.cmd.is_empty() => rc.cmd.clone(),
            _ => args.command.clone(),
        };
        let (cmd, cmd_args) = if let Some((first, rest)) = effective_argv.split_first() {
            (first.clone(), rest.to_vec())
        } else {
            ("/bin/zsh".to_string(), vec!["-l".to_string()])
        };
        let params = AgentExecStreamParams {
            cmd,
            args: cmd_args,
            env: resolved_env,
            workdir: args.workdir.clone(),
            user: args.user.clone(),
            stdin: args.interactive || args.tty,
            tty: args.tty,
            cols: None,
            rows: None,
            detach: false,
            ..Default::default()
        };
        let exec_res = exec_stream_via_api_with_ready_hook(
            client,
            &rec.vm_id,
            params,
            Duration::from_secs(120),
            Some(boot_monitor.stopper()),
        )
        .await;
        boot_monitor.stop();
        if args.rm {
            let _ = client
                .delete_json(&format!(
                    "/v1/vms/{}?force=true",
                    percent_encode(&rec.vm_id)
                ))
                .await;
        }
        let outcome = exec_res?;
        if outcome.exit_code != 0 {
            return Err(ExitCodeError::silent(outcome.exit_code).into());
        }
        return Ok(rec);
    }

    if out.quiet || args.detach {
        if out.is_json() && !out.quiet {
            out.print_json(&rec)?;
        } else {
            out.print_id(&rec.vm_id);
        }
    } else if out.is_json() {
        out.print_json(&rec)?;
    } else {
        print_started_summary(&rec);
    }

    Ok(rec)
}

/// Poll `POST /v1/vms/{id}/mounts/sync` until `nai-agent` is up and reports all configured mounts
/// reconciled (`ok == true`), eliminating the cold-boot race for non-interactive `nai run -v ... -- <cmd>`.
async fn wait_and_sync_mounts(client: &NaiClient, vm_id: &str, timeout: Duration) -> Result<()> {
    let url = format!("/v1/vms/{}/mounts/sync", percent_encode(vm_id));
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err: Option<String> = None;
    while tokio::time::Instant::now() < deadline {
        match client.post_json(&url, &json!({})).await {
            Ok(val) => {
                if val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    return Ok(());
                }
                last_err = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| Some(val.to_string()));
            }
            Err(e) => {
                last_err = Some(format!("{e:#}"));
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    bail!(
        "timed out waiting for guest mounts on VM '{vm_id}' to sync: {}",
        last_err.unwrap_or_else(|| "nai-agent unreachable".to_string())
    )
}

async fn create_and_start_from_image(
    client: &NaiClient,
    args: &RunArgs,
    image_name: String,
    image_detail: Option<&ImageDetail>,
) -> Result<VmRecord> {
    let vm_id = args.name.clone().unwrap_or_else(|| generate_id("nai"));
    // Server (`POST /v1/vms`) is the single source of truth for inheriting `profile` and
    // `recommend.{cpus, memory_mb, display}` when `explicit_*` flags are false; client still passes
    // `image_detail.profile` so client-side mount-slot validation matches the target profile.
    let default_profile = image_detail.map(|d| d.profile.as_str());
    let profile_known = args.profile.is_some() || default_profile.is_some();
    let effective_profile = args
        .profile
        .as_deref()
        .or(default_profile)
        .unwrap_or("headless");
    let mut cfg = build_vm_config(
        client.data_dir(),
        client.is_remote(),
        vm_id.clone(),
        image_name,
        effective_profile,
        args.display.as_deref(),
        args.hidpi,
        args.cpus.unwrap_or(4),
        args.memory.as_deref().unwrap_or("4G"),
        &args.disk_backend,
        args.firmware.clone(),
        args.kernel.clone(),
        args.kernel_override.clone(),
        args.boot_args.clone(),
        &args.volumes,
        &args.mounts,
        &args.image_mounts,
        &args.image_mounts_ro,
        args.mount_slots,
        &args.ports,
        args.camera.clone(),
        args.camera_label.clone(),
        &args.memory_reclaim,
        args.memory_min.as_deref(),
        args.no_dax,
        &args.network,
    )?;
    // Preserve omitted display dimensions when neither `--profile` nor local image metadata is
    // known (e.g. first remote pull of a vphone OCI image), so the node can apply profile-specific
    // defaults after resolving the image rather than inheriting macOS 1280x800 dimensions.
    if args.display.is_none() && !profile_known {
        cfg.display_width = None;
        cfg.display_height = None;
    }
    cfg.vcpu_scheduling = args.scheduling.config();
    let mut req_body = json!({
        "config": cfg,
        "start": true,
        "cold": args.cold,
        "prefer_warm_snapshot": !args.cold,
        "serial_boot_log": args.verbose || args.view,
        "explicit_cpus": args.cpus.is_some(),
        "explicit_memory": args.memory.is_some(),
        "explicit_profile": args.profile.is_some(),
        "explicit_display": args.display.is_some(),
        "pull_policy": args.pull.as_str(),
        "lazy": args.lazy || client.is_remote(),
    });
    let hdr_owned = args.placement.apply(client, &mut req_body);
    let hdr_refs: Vec<(&str, &str)> = hdr_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    match client
        .post_typed_with_headers::<VmRecord>("/v1/vms", &req_body, &hdr_refs)
        .await
    {
        Ok(started) => Ok(started),
        Err(err) => {
            if args.rm {
                let _ = client
                    .delete_json(&format!("/v1/vms/{}?force=true", percent_encode(&vm_id)))
                    .await;
            }
            Err(err)
        }
    }
}

pub async fn handle_fork(
    client: &NaiClient,
    args: ForkArgs,
    out: OutputCtx,
) -> Result<Vec<VmRecord>> {
    if args.count == 0 {
        bail!("--count must be >= 1");
    }
    if args.view && args.count > 1 {
        bail!("--view is only supported when --count == 1");
    }
    let parsed_mounts = parse_cli_mounts_all(
        &args.volumes,
        &args.mounts,
        &args.image_mounts,
        &args.image_mounts_ro,
    )?;
    validate_remote_mounts(client.is_remote(), &parsed_mounts)?;
    let parsed_ports = parse_cli_ports(&args.ports)?;
    let memory_mib = args.memory.as_deref().map(parse_memory_mib).transpose()?;

    // Support forking either from a published snapshot ID or directly from a running VM ID.
    // In remote cluster mode, a snapshot created < 5s ago may already be in Gateway Redis
    // `snap:` affinity before the next node heartbeat populates `GET /v1/snapshots`, so probe
    // `GET /v1/snapshots/{id}` before falling back to `/v1/vms/{id}/fork`.
    let snap_ids = list_snapshot_ids(client).await.unwrap_or_default();
    let is_snapshot = if snap_ids.iter().any(|s| s == &args.snapshot) {
        true
    } else {
        client
            .get_json(&format!("/v1/snapshots/{}", percent_encode(&args.snapshot)))
            .await
            .is_ok()
    };

    let (networks, network_policy, network_airgapped) = args.network.build()?;
    let mut started = Vec::with_capacity(args.count);
    for idx in 0..args.count {
        let vm_id = match (&args.name, args.count) {
            (Some(base), 1) => base.clone(),
            (Some(base), _) => format!("{base}-{}", idx + 1),
            (None, _) => generate_id("fork"),
        };
        let mut body = json!({
            "vm_id": vm_id,
            "vcpu_scheduling": args.scheduling.config(),
            "cpus": args.cpus,
            "memory_mib": memory_mib,
            "mounts": parsed_mounts,
            "ports": parsed_ports,
            "camera": args.camera,
            "camera_label": args.camera_label,
            "memory_reclaim": build_memory_reclaim_config(&args.memory_reclaim, args.memory_min.as_deref())?,
            "networks": networks,
            "network_policy": network_policy,
            "network_airgapped": network_airgapped,
        });
        let hdr_owned = args.placement.apply(client, &mut body);
        let hdr_refs: Vec<(&str, &str)> = hdr_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let url = if is_snapshot {
            format!("/v1/snapshots/{}/fork", percent_encode(&args.snapshot))
        } else {
            format!("/v1/vms/{}/fork", percent_encode(&args.snapshot))
        };
        let fork_val = client
            .post_json_with_headers(&url, &body, &hdr_refs)
            .await?;
        let rec = decode_fork_vm_record(fork_val)?;
        started.push(rec);
    }

    if out.quiet || args.detach {
        if out.is_json() && !out.quiet {
            if started.len() == 1 {
                out.print_json(&started[0])?;
            } else {
                out.print_json(&started)?;
            }
        } else {
            for r in &started {
                out.print_id(&r.vm_id);
            }
        }
    } else if out.is_json() {
        if started.len() == 1 {
            out.print_json(&started[0])?;
        } else {
            out.print_json(&started)?;
        }
    } else {
        for r in &started {
            print_started_summary(r);
        }
    }
    Ok(started)
}

fn print_started_summary(rec: &VmRecord) {
    let source = match (&rec.image_id, &rec.parent_snapshot) {
        (Some(img), Some(snap)) => format!("{img} (warm:{snap})"),
        (None, Some(snap)) => format!("snapshot:{snap}"),
        (Some(img), None) => img.clone(),
        (None, None) => "-".to_string(),
    };
    println!(
        "Started VM {} (profile={}, source={}, cpus={}, mem={}, ports={})",
        rec.vm_id,
        format_profile(rec.profile),
        source,
        rec.cpus,
        format_mib(rec.memory_mib),
        format_ports(&rec.ports),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcpu_scheduling_options() {
        use clap::Parser;
        #[derive(Parser)]
        struct Options {
            #[command(flatten)]
            scheduling: VcpuSchedulingArgs,
        }
        let cfg = Options::try_parse_from(["nai"])
            .unwrap()
            .scheduling
            .config();
        assert_eq!(cfg, nai_protocol::VcpuScheduling::default());
        let cfg = Options::try_parse_from(["nai", "--vcpu-qos", "user-initiated", "--vcpu-trace"])
            .unwrap()
            .scheduling
            .config();
        assert_eq!(cfg.qos, nai_protocol::VcpuQos::UserInitiated);
        assert!(cfg.trace);
        assert!(Options::try_parse_from(["nai", "--vcpu-qos", "bad"]).is_err());
    }

    #[test]
    fn resolve_run_target_prefers_snapshot_then_image_then_oci() {
        let snaps = vec!["warm-base".to_string()];
        let imgs = vec!["naios:26.5-core".to_string(), "warm-base".to_string()];

        // Snapshot takes precedence over image of same name in auto mode
        assert_eq!(
            resolve_run_target(
                "warm-base",
                false,
                false,
                PullPolicy::Missing,
                &snaps,
                &imgs
            )
            .unwrap(),
            ResolvedTarget::Snapshot("warm-base".to_string())
        );
        // Explicit --from-image disambiguates
        assert_eq!(
            resolve_run_target("warm-base", false, true, PullPolicy::Missing, &snaps, &imgs)
                .unwrap(),
            ResolvedTarget::LocalImage("warm-base".to_string())
        );
        // Local image resolves directly
        assert_eq!(
            resolve_run_target(
                "naios:26.5-core",
                false,
                false,
                PullPolicy::Missing,
                &snaps,
                &imgs
            )
            .unwrap(),
            ResolvedTarget::LocalImage("naios:26.5-core".to_string())
        );
        // Remote OCI ref triggers pull when missing
        assert_eq!(
            resolve_run_target(
                "registry.example.com/nai/naios:26.5-core",
                false,
                false,
                PullPolicy::Missing,
                &snaps,
                &imgs
            )
            .unwrap(),
            ResolvedTarget::PullOciImage("registry.example.com/nai/naios:26.5-core".to_string())
        );
        // --pull never refuses missing remote ref
        assert!(resolve_run_target(
            "registry.example.com/nai/naios:26.5-core",
            false,
            false,
            PullPolicy::Never,
            &snaps,
            &imgs
        )
        .is_err());
        // Unknown plain name errors clearly
        assert!(resolve_run_target(
            "nonexistent",
            false,
            false,
            PullPolicy::Missing,
            &snaps,
            &imgs
        )
        .is_err());
    }

    #[test]
    fn remote_mode_omits_client_paths_and_rejects_local_bind_mounts() {
        let cfg = build_vm_config(
            std::path::Path::new("/home/linux-user/.nai"),
            true,
            "vm-remote-1".to_string(),
            "macos:26.5-headless".to_string(),
            "headless",
            Some("1280x800"),
            false,
            4,
            "4G",
            "overlaybd",
            None,
            None,
            None,
            None,
            &[],
            &[],
            &["/Volumes/repo=oci+http://10.0.0.1:15000/nai/repo:v1".to_string()],
            &[],
            0,
            &[],
            None,
            None,
            "auto",
            None,
            false,
            &NetworkCliArgs::default(),
        )
        .unwrap();
        assert!(cfg.root_disk.as_os_str().is_empty());
        assert!(cfg.control_sock.as_os_str().is_empty());
        assert!(cfg.dial_sock.as_os_str().is_empty());
        assert!(cfg.serial_log.is_none());
        assert!(cfg.overlaybd_upper_dir.is_none());
        let wire = serde_json::to_value(&cfg).unwrap();
        assert!(wire.get("root_disk").is_none());
        assert!(wire["boot_mode"].get("firmware_path").is_none());

        // Local bind mount `-v /home/user/src:/workspace` must fail fast in remote mode
        let bind_mounts = parse_cli_mounts_all(
            &["/home/linux-user/src:/workspace".to_string()],
            &[],
            &[],
            &[],
        )
        .unwrap();
        let err = validate_remote_mounts(true, &bind_mounts).unwrap_err();
        assert!(err.to_string().contains("nai cp") && err.to_string().contains("--image-mount"));

        // Local raw disk file must fail fast in remote mode
        let disk_mounts =
            parse_cli_mounts_all(&["/tmp/data.raw:/Volumes/data".to_string()], &[], &[], &[])
                .unwrap();
        assert!(validate_remote_mounts(true, &disk_mounts).is_err());

        // Remote OCI/S3 image mounts & anonymous/named volumes are allowed in remote mode
        let ok_mounts = parse_cli_mounts_all(
            &[
                "/Volumes/scratch".to_string(),
                "myvol:/Volumes/v".to_string(),
            ],
            &["type=image,src=s3://bucket/data.zstd.obd,dst=/Volumes/s3".to_string()],
            &["/Volumes/repo=hub.internal/org/repo:v1".to_string()],
            &[],
        )
        .unwrap();
        validate_remote_mounts(true, &ok_mounts).unwrap();

        // Remote mode must reject local host `--firmware`, `--kernel`, and `--kernel-override`.
        for (fw, kern, kover) in [
            (Some(PathBuf::from("/tmp/fw.bin")), None, None),
            (None, Some(PathBuf::from("/tmp/vmlinux")), None),
            (None, None, Some(PathBuf::from("/tmp/kc.im4p"))),
        ] {
            let err = build_vm_config(
                std::path::Path::new("/home/linux-user/.nai"),
                true,
                "vm-remote-bad".to_string(),
                "macos:26.5-headless".to_string(),
                "headless",
                Some("1280x800"),
                false,
                4,
                "4G",
                "overlaybd",
                fw,
                kern,
                kover,
                None,
                &[],
                &[],
                &[],
                &[],
                0,
                &[],
                None,
                None,
                "auto",
                None,
                false,
                &NetworkCliArgs::default(),
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("not supported in remote cluster mode"),
                "unexpected error: {err:#}"
            );
        }
    }

    #[test]
    fn parse_snapshot_ids_handles_gateway_envelope_and_local_array() {
        let gw_resp = json!({
            "snapshots": [
                { "id": "snap-gw-1", "node_id": "mac-1" },
                { "snapshot_id": "snap-gw-2", "node_id": "mac-2" }
            ]
        });
        assert_eq!(
            parse_snapshot_ids_json(&gw_resp).unwrap(),
            vec!["snap-gw-1".to_string(), "snap-gw-2".to_string()]
        );

        let local_resp = json!([
            {
                "snapshot_id": "snap-local-1",
                "name": "snap-local-1",
                "parent_id": null,
                "profile": "macos-headless",
                "cpus": 4,
                "memory_mib": 4096,
                "created_at_unix_ms": 1,
                "published": true,
                "active_leases": 0
            }
        ]);
        assert_eq!(
            parse_snapshot_ids_json(&local_resp).unwrap(),
            vec!["snap-local-1".to_string()]
        );
    }

    #[test]
    fn find_local_image_detail_matches_image_id_and_oci_reference() {
        let detail: ImageDetail = serde_json::from_value(json!({
            "image_id": "nai-macos-26.5-gui-base",
            "name": "nai-macos-26.5-gui-base",
            "kind": "image",
            "oci_reference": "registry.example.com/demo/nai-macos:26.5-gui-base",
            "backend": "overlaybd",
            "root_path": "/tmp/layer.obd",
            "virtual_size_bytes": 1024,
            "remote_compressed_bytes": 1024,
            "local_cached_bytes": 1024,
            "cache_ratio": 1.0,
            "is_lazy": false,
            "layers": [],
            "profile": "macos-gui",
            "created_at_unix_ms": 1
        }))
        .unwrap();
        let imgs = vec![detail];

        assert_eq!(
            find_local_image_detail(&imgs, "nai-macos-26.5-gui-base").map(|d| d.image_id.as_str()),
            Some("nai-macos-26.5-gui-base")
        );
        assert_eq!(
            find_local_image_detail(&imgs, "registry.example.com/demo/nai-macos:26.5-gui-base")
                .map(|d| d.image_id.as_str()),
            Some("nai-macos-26.5-gui-base")
        );
        assert_eq!(
            find_local_image_detail(
                &imgs,
                "oci://registry.example.com/demo/nai-macos:26.5-gui-base"
            )
            .map(|d| d.image_id.as_str()),
            Some("nai-macos-26.5-gui-base")
        );
        assert!(
            find_local_image_detail(&imgs, "registry.example.com/demo/nai-macos:other").is_none()
        );
    }

    #[test]
    fn build_vm_config_preserves_explicit_vphone_display_spellings() {
        let dir = PathBuf::from("/tmp/nai-cli-display-test");
        let net = NetworkCliArgs::default();
        let build = |profile: &str, disp: Option<&str>| {
            build_vm_config(
                &dir,
                false,
                "vm-disp".into(),
                "img".into(),
                profile,
                disp,
                false,
                2,
                "4g",
                "overlaybd",
                None,
                None,
                None,
                None,
                &[],
                &[],
                &[],
                &[],
                0,
                &[],
                None,
                None,
                "off",
                None,
                false,
                &net,
            )
            .unwrap()
        };

        let omitted = build("vphone", None);
        assert_eq!(omitted.display_width, None);
        assert_eq!(omitted.display_height, None);

        let lower = build("vphone", Some("1280x800"));
        assert_eq!(lower.display_width, Some(1280));
        assert_eq!(lower.display_height, Some(800));

        let upper = build("vphone", Some("1280X800"));
        assert_eq!(upper.display_width, Some(1280));
        assert_eq!(upper.display_height, Some(800));

        let mac_default = build("headless", None);
        assert_eq!(mac_default.display_width, Some(1280));
        assert_eq!(mac_default.display_height, Some(800));
    }

    #[tokio::test]
    async fn first_remote_run_omits_display_defaults_when_profile_unknown_and_keeps_explicit_display(
    ) {
        use clap::Parser;
        use http_body_util::{BodyExt, Full};
        use hyper::body::{Bytes, Incoming};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        use std::sync::{Arc, Mutex};

        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_srv = Arc::clone(&captured);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let captured_conn = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let captured_req = Arc::clone(&captured_conn);
                        async move {
                            let method = req.method().as_str().to_string();
                            let path = req.uri().path().to_string();
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();
                            let (status, val) = match (method.as_str(), path.as_str()) {
                                ("GET", "/v1/images") | ("GET", "/v1/snapshots") => {
                                    (StatusCode::OK, json!([]))
                                }
                                ("POST", "/v1/vms") => {
                                    let parsed: serde_json::Value =
                                        serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
                                    let vm_id = parsed["config"]["vm_id"]
                                        .as_str()
                                        .unwrap_or("vm-test")
                                        .to_string();
                                    captured_req.lock().unwrap().push(parsed);
                                    (
                                        StatusCode::CREATED,
                                        json!({
                                            "vm_id": vm_id,
                                            "name": vm_id,
                                            "profile": "vphone",
                                            "state": "running",
                                            "pid": 42,
                                            "cpus": 4,
                                            "memory_mib": 4096,
                                            "dial_sock": "/tmp/dial.sock",
                                            "control_sock": "/tmp/ctrl.sock",
                                            "network_mode": nai_protocol::NetworkMode::DynamicProxy,
                                            "image_id": "registry.example.com/team/phone:v1",
                                            "parent_snapshot": null,
                                            "ports": [],
                                            "labels": {},
                                            "created_at_unix_ms": 1700000000000u64
                                        }),
                                    )
                                }
                                _ => (StatusCode::NOT_FOUND, json!({"error": "not found"})),
                            };
                            let resp = Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(val.to_string())))
                                .unwrap();
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = NaiClient::with_endpoint(
            PathBuf::from("/tmp/nai-cli-first-remote-run"),
            &format!("http://{addr}"),
            None,
        )
        .unwrap();

        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            run: RunArgs,
        }

        // Case 1: unknown first-pull OCI image without --profile or --display -> omit display dims.
        let cli1 =
            TestCli::try_parse_from(["run", "registry.example.com/team/phone:v1", "--cold", "-d"])
                .unwrap();
        handle_run(
            &client,
            cli1.run,
            OutputCtx {
                mode: crate::output::OutputMode::Json,
                quiet: true,
            },
        )
        .await
        .unwrap();

        // Case 2: explicit --display 1280x800 without --profile -> preserve explicit dimensions.
        let cli2 = TestCli::try_parse_from([
            "run",
            "registry.example.com/team/phone:v1",
            "--cold",
            "-d",
            "--display",
            "1280x800",
        ])
        .unwrap();
        handle_run(
            &client,
            cli2.run,
            OutputCtx {
                mode: crate::output::OutputMode::Json,
                quiet: true,
            },
        )
        .await
        .unwrap();

        srv.abort();

        let bodies = captured.lock().unwrap();
        assert_eq!(bodies.len(), 2);

        assert!(bodies[0]["config"]["display_width"].is_null());
        assert!(bodies[0]["config"]["display_height"].is_null());
        assert_eq!(bodies[0]["explicit_display"], json!(false));

        assert_eq!(bodies[1]["config"]["display_width"], json!(1280));
        assert_eq!(bodies[1]["config"]["display_height"], json!(800));
        assert_eq!(bodies[1]["explicit_display"], json!(true));
    }
}
