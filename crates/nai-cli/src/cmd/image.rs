use crate::client::{percent_encode, NaiClient};
use crate::output::{render_images, OutputCtx};
use crate::parse::absolutize_path;
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use nai_oci::{self as oci, PullArgs, PushArgs};
use nai_protocol::api::{ImageDetail, ImagePullRequest, TaskAccepted};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

#[derive(Args, Debug)]
pub struct PullCmdArgs {
    /// OCI image reference (e.g. `registry.example.com/nai/naios:26.5-gui`).
    pub reference: String,
    /// Local image name under `<data-dir>/images/` (defaults to `<repo>-<tag>`).
    #[arg(long)]
    pub name: Option<String>,
    /// Register for on-demand partial pull via RegistryFS v2 (downloads only manifest/config/aux.img).
    #[arg(long)]
    pub lazy: bool,
    /// Skip registering the pulled image with `nai-manager` (performs direct local pull).
    #[arg(long)]
    pub no_register: bool,
    /// Optional registry username (defaults to `$NAI_REGISTRY_USER` or `~/.docker/config.json`).
    #[arg(long)]
    pub username: Option<String>,
    /// Optional registry password.
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct PushCmdArgs {
    /// OCI destination reference (or local image name when `--layer` is omitted and `[target]` is given).
    pub reference: String,
    /// Optional remote OCI destination when pushing a registered local image without `--layer`.
    pub target: Option<String>,
    /// Ordered read-only OverlayBD layers (bottom-to-top, repeatable). If omitted, uses the local image's layers.
    #[arg(short = 'l', long = "layer")]
    pub layers: Vec<PathBuf>,
    /// Optional macOS auxiliary NVRAM disk image (`aux-prepared.img`) bundled as an OCI layer.
    #[arg(long = "aux")]
    pub aux_disk: Option<PathBuf>,
    /// Optional detached kernelcache (`kernelcache.im4p` or raw Mach-O) uploaded as an independent
    /// non-disk OCI layer (`io.nai.layer.role = "kernel"`), injected via Ambrosia `override-kernelcache.im4p`.
    #[arg(long = "kernel")]
    pub kernel: Option<PathBuf>,
    /// macOS marketing version annotation (`org.naios.os.version`, e.g. `26.5`).
    #[arg(long = "os-version")]
    pub os_version: Option<String>,
    /// Exact macOS OS Build annotation (`org.naios.os.build`, e.g. `25F71`).
    #[arg(long = "os-build")]
    pub os_build: Option<String>,
    /// `dyld_shared_cache_arm64e` UUID annotation (`org.naios.dyld.uuid`).
    #[arg(long = "dyld-uuid")]
    pub dyld_uuid: Option<String>,
    /// Base image variant annotation (`org.naios.variant`: `stock` or `minimal`).
    #[arg(long = "variant")]
    pub variant: Option<String>,
    /// Kernel flavor annotation (`org.naios.kernel.type`: `stock` or `naios-xnu`).
    #[arg(long = "kernel-type")]
    pub kernel_type: Option<String>,
    /// Optional Apple Silicon ECID matching the aux disk boot objects (e.g. `0x0123456789abcdef`).
    #[arg(long)]
    pub ecid: Option<String>,
    /// Optional default kernel boot-args stored in OCI config.
    #[arg(long)]
    pub boot_args: Option<String>,
    /// Additional tags to point to the same manifest (repeatable).
    #[arg(short = 't', long = "tag")]
    pub extra_tags: Vec<String>,
    /// Machine profile recorded in the OCI image config (inherits image profile when pushing a local image).
    #[arg(long)]
    pub profile: Option<String>,
    /// Recommended per-image lazy cache block size (`org.naios.storage.block-size`, e.g. `256k`, `1m`, `4m`).
    #[arg(long = "block-size")]
    pub block_size: Option<String>,
    /// Recommended prefetch policy (`org.naios.storage.prefetch`: `on-demand`, `startup-manifest`, `background`).
    #[arg(long)]
    pub prefetch: Option<String>,
    /// Path to a recorded Startup Manifest JSON file uploaded alongside the image layers.
    #[arg(long = "startup-manifest", conflicts_with = "no_startup_manifest")]
    pub startup_manifest: Option<PathBuf>,
    /// Explicitly omit any inherited Startup Manifest when pushing this image.
    #[arg(long = "no-startup-manifest", conflicts_with = "startup_manifest")]
    pub no_startup_manifest: bool,
    /// Optional registry username.
    #[arg(long)]
    pub username: Option<String>,
    /// Optional registry password.
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct RmiArgs {
    /// One or more local image names to remove.
    #[arg(required = true)]
    pub images: Vec<String>,
    /// Force removal even if referenced by stopped VMs.
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct TagArgs {
    /// Existing local image name.
    pub source: String,
    /// New tag or OCI reference name to assign locally.
    pub target: String,
}

#[derive(Subcommand, Debug)]
pub enum ImageCmd {
    /// List locally registered images.
    #[command(visible_alias = "list")]
    Ls,
    /// Pull an OCI OverlayBD image from a registry.
    Pull(PullCmdArgs),
    /// Push a local image or OverlayBD layers to an OCI registry.
    Push(PushCmdArgs),
    /// Create a local alias/tag pointing to an existing image.
    Tag(TagArgs),
    /// Remove one or more local images.
    #[command(visible_alias = "delete")]
    Rm(RmiArgs),
    /// Inspect detailed metadata and lazy-cache ratio of a local image.
    Inspect { image: String },
    /// Prefetch all remote chunks of a lazy image into local storage.
    Materialize { image: String },
    /// Capture a clean local APFS Warm Snapshot for instant `< 50 ms` `nai run` COW forks.
    Warm {
        /// Registered local image name.
        image: String,
        /// Number of vCPUs for the warm template snapshot (default `4`).
        #[arg(long, alias = "cpu")]
        cpus: Option<u32>,
        /// Memory size (e.g. `4G`, `4096M`; default `4G`).
        #[arg(short = 'm', long = "memory", aliases = ["mem", "ram-mb"])]
        memory: Option<String>,
        /// Machine profile (`headless` or `gui`; defaults to the image's profile).
        #[arg(long)]
        profile: Option<String>,
        /// Pre-allocated empty `virtio-fs` slots for dynamic `-v` bind mounts on COW fork (default `4`).
        #[arg(long)]
        mount_slots: Option<u8>,
        /// Maximum seconds to wait for `nai-agent` readiness (default `180`).
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        /// Force capturing a new warm snapshot even if a compatible one already exists.
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Prune the lazy chunk cache (optionally keeping up to `--max-bytes`).
    CachePrune {
        #[arg(long, default_value_t = 0)]
        max_bytes: u64,
    },
    /// Import an existing raw disk image into an OverlayBD base layer.
    ImportRaw {
        image_id: String,
        raw_path: PathBuf,
        #[arg(long, default_value = "zstd")]
        compression: String,
    },
    /// Install a macOS IPSW via `scripts/import-ipsw-vz.swift` and import into OverlayBD.
    ImportIpsw {
        image_id: String,
        ipsw_path: PathBuf,
        #[arg(long, default_value_t = 64)]
        disk_gb: u32,
    },
}

pub async fn handle_images(client: &NaiClient, out: OutputCtx) -> Result<()> {
    let imgs: Vec<ImageDetail> = client.get_typed("/v1/images").await?;
    render_images(out, &imgs)
}

pub async fn handle_pull(client: &NaiClient, args: PullCmdArgs, out: OutputCtx) -> Result<()> {
    if args.no_register {
        let rec = oci::pull_oci_image(
            client.data_dir(),
            PullArgs {
                reference: args.reference,
                local_name: args.name,
                username: args.username,
                password: args.password,
                lazy: args.lazy,
            },
        )
        .await?;
        if out.quiet || !out.is_json() {
            out.print_id(&rec.name);
        } else {
            out.print_json(&rec)?;
        }
        return Ok(());
    }

    let req = ImagePullRequest {
        reference: args.reference.clone(),
        name: args.name,
        lazy: args.lazy,
        username: args.username,
        password: args.password,
    };
    let accepted: TaskAccepted = client
        .post_typed("/v1/images/pull", &serde_json::to_value(&req)?)
        .await?;
    let task = client
        .wait_for_task(&accepted.task_id, !out.is_json())
        .await?;
    let name = task
        .result
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or(args.reference);
    if out.quiet || !out.is_json() {
        out.print_id(&name);
    } else if let Some(ref res) = task.result {
        out.print_value(res)?;
    } else {
        out.print_json(&task)?;
    }
    Ok(())
}

pub async fn handle_push(client: &NaiClient, args: PushCmdArgs, out: OutputCtx) -> Result<()> {
    let (
        push_ref,
        layers,
        layer_refs,
        aux_disk,
        parsed_ecid,
        boot_args,
        profile,
        runtime_config,
        image_kind,
        rootfs_fs,
        boot_contract,
        inherited_block_size,
        inherited_prefetch,
        inherited_startup_manifest,
        inherited_kernel_path,
        inherited_lineage,
    ) = if args.layers.is_empty() {
        // Resolve local image metadata via `~/.nai/nai.sock` when `--layer` is omitted.
        let local_name = &args.reference;
        let url = format!("/v1/images/{}", percent_encode(local_name));
        let detail: ImageDetail = client
            .get_typed(&url)
            .await
            .with_context(|| {
                format!(
                    "local image '{local_name}' not found (pass --layer <PATH> to push raw .obd files directly)"
                )
            })?;
        let push_ref = args
            .target
            .or(detail.oci_reference.clone())
            .or_else(|| {
                // Allow `nai push registry.example.com/repo/app:v1` when the local tag itself is an OCI ref.
                if local_name.contains('/') {
                    Some(local_name.clone())
                } else {
                    None
                }
            })
            .with_context(|| {
                format!(
                    "no remote OCI reference known for local image '{local_name}'; pass `nai push {local_name} <registry/repo:tag>`"
                )
            })?;
        let layers: Vec<PathBuf> = if detail.layers.is_empty() {
            vec![PathBuf::from(detail.root_path)]
        } else {
            detail
                .layers
                .into_iter()
                .map(|l| PathBuf::from(l.path))
                .collect()
        };
        let ecid = match args.ecid.as_deref() {
            Some(s) => Some(oci::parse_ecid(s)?),
            None => detail.ecid,
        };
        let rc = if detail.runtime_config.is_empty() {
            None
        } else {
            Some(detail.runtime_config)
        };
        let eff_profile = args
            .profile
            .unwrap_or_else(|| detail.profile.as_str().to_string());
        (
            push_ref,
            layers,
            detail.layer_refs,
            args.aux_disk.or_else(|| detail.aux_path.map(PathBuf::from)),
            ecid,
            args.boot_args.or(detail.boot_args),
            eff_profile,
            rc,
            detail.image_kind,
            detail.rootfs_fs,
            detail.boot_contract,
            detail.storage_block_size,
            detail.storage_prefetch,
            detail.startup_manifest_path.map(PathBuf::from),
            detail.kernel_path.map(PathBuf::from),
            detail.lineage,
        )
    } else {
        let ecid = args.ecid.as_deref().map(oci::parse_ecid).transpose()?;
        (
            args.target.unwrap_or(args.reference),
            args.layers,
            Vec::new(),
            args.aux_disk,
            ecid,
            args.boot_args,
            args.profile.unwrap_or_else(|| "macos-gui".to_string()),
            None,
            Default::default(),
            Default::default(),
            Default::default(),
            None,
            None,
            None,
            None,
            nai_protocol::ImageLineage::default(),
        )
    };

    let explicit_block_size = args
        .block_size
        .as_deref()
        .map(|raw| {
            let sz = crate::parse::parse_byte_size(raw)?;
            if !(4096..=16 * 1024 * 1024).contains(&sz) || !sz.is_power_of_two() {
                anyhow::bail!(
                    "invalid --block-size '{raw}' ({sz} bytes): must be a power of two between 4K and 16M"
                );
            }
            Ok::<u64, anyhow::Error>(sz)
        })
        .transpose()?;
    let block_size_hint = explicit_block_size.or(inherited_block_size);

    let explicit_startup_manifest = args
        .startup_manifest
        .as_deref()
        .map(crate::parse::absolutize_path)
        .transpose()?;
    let startup_manifest_path = if args.no_startup_manifest {
        None
    } else {
        explicit_startup_manifest.or_else(|| inherited_startup_manifest.filter(|p| p.is_file()))
    };
    let prefetch_hint = args.prefetch.or_else(|| {
        if args.no_startup_manifest {
            inherited_prefetch.filter(|p| p != "startup-manifest")
        } else {
            inherited_prefetch
        }
    });

    let kernel_path = match args.kernel {
        Some(ref p) => Some(absolutize_path(p)?),
        None => inherited_kernel_path.filter(|p| p.is_file()),
    };
    let lineage = nai_protocol::ImageLineage {
        os_version: args.os_version.or(inherited_lineage.os_version),
        os_build: args.os_build.or(inherited_lineage.os_build),
        dyld_uuid: args.dyld_uuid.or(inherited_lineage.dyld_uuid),
        variant: args.variant.or(inherited_lineage.variant),
        kernel_type: args.kernel_type.or(inherited_lineage.kernel_type),
        kernel_digest: inherited_lineage.kernel_digest,
    };

    let res = oci::push_oci_image(
        client.data_dir(),
        PushArgs {
            reference: push_ref,
            layers,
            layer_refs,
            aux_disk,
            kernel_path,
            lineage,
            ecid: parsed_ecid,
            boot_args,
            extra_tags: args.extra_tags,
            profile,
            runtime_config,
            image_kind,
            rootfs_fs,
            boot_contract,
            block_size_hint,
            prefetch_hint,
            startup_manifest_path,
            username: args.username,
            password: args.password,
        },
    )
    .await?;

    if out.quiet {
        if let Some(d) = res["manifest_digest"].as_str() {
            out.print_id(d);
        }
    } else {
        out.print_value(&res)?;
    }
    Ok(())
}

pub async fn handle_rmi(client: &NaiClient, args: RmiArgs, out: OutputCtx) -> Result<()> {
    let mut results: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for img in args.images {
        let url = format!("/v1/images/{}?force={}", percent_encode(&img), args.force);
        match client.delete_json(&url).await {
            Ok(v) => {
                if !out.is_json() {
                    out.print_id(&img);
                }
                results.push(v);
            }
            Err(e) => errors.push(format!("{img}: {e}")),
        }
    }
    if out.is_json() && !results.is_empty() {
        if results.len() == 1 {
            out.print_value(&results[0])?;
        } else {
            out.print_json(&results)?;
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

pub async fn handle_tag(client: &NaiClient, args: TagArgs, out: OutputCtx) -> Result<()> {
    let detail: ImageDetail = client
        .post_typed(
            "/v1/images/tag",
            &json!({
                "source": args.source,
                "target": args.target,
            }),
        )
        .await?;
    if out.is_json() {
        out.print_json(&detail)?;
    } else if out.quiet {
        out.print_id(&detail.image_id);
    } else {
        println!("Tagged {} -> {}", args.source, detail.image_id);
    }
    Ok(())
}

pub async fn handle(client: &NaiClient, sub: ImageCmd, out: OutputCtx) -> Result<()> {
    match sub {
        ImageCmd::Ls => handle_images(client, out).await,
        ImageCmd::Pull(args) => handle_pull(client, args, out).await,
        ImageCmd::Push(args) => handle_push(client, args, out).await,
        ImageCmd::Tag(args) => handle_tag(client, args, out).await,
        ImageCmd::Rm(args) => handle_rmi(client, args, out).await,
        ImageCmd::Inspect { image } => {
            let url = format!("/v1/images/{}", percent_encode(&image));
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        ImageCmd::Materialize { image } => {
            let url = format!("/v1/images/{}/materialize", percent_encode(&image));
            let accepted: TaskAccepted = client.post_typed(&url, &json!({})).await?;
            let task = client
                .wait_for_task(&accepted.task_id, !out.is_json())
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&image);
            } else if let Some(ref res) = task.result {
                out.print_value(res)?;
            } else {
                out.print_json(&task)?;
            }
            Ok(())
        }
        ImageCmd::Warm {
            image,
            cpus,
            memory,
            profile,
            mount_slots,
            timeout,
            force,
        } => {
            let memory_mib = memory
                .as_deref()
                .map(crate::parse::parse_memory_mib)
                .transpose()?;
            let url = format!("/v1/images/{}/warm", percent_encode(&image));
            let val = client
                .post_json(
                    &url,
                    &json!({
                        "cpus": cpus,
                        "memory_mib": memory_mib,
                        "profile": profile,
                        "mount_slots": mount_slots,
                        "timeout_secs": timeout,
                        "force": force,
                    }),
                )
                .await?;
            if out.is_json() {
                out.print_value(&val)
            } else if out.quiet {
                if let Some(sid) = val.get("warm_snapshot_id").and_then(|v| v.as_str()) {
                    out.print_id(sid);
                }
                Ok(())
            } else {
                let sid = val
                    .get("warm_snapshot_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let reused = val.get("reused").and_then(|v| v.as_bool()).unwrap_or(false);
                if reused {
                    println!("Image {image} already has compatible warm snapshot {sid}");
                } else {
                    println!("Warmed image {image} -> snapshot {sid}");
                }
                Ok(())
            }
        }
        ImageCmd::CachePrune { max_bytes } => {
            let val = client
                .post_json(
                    "/v1/storage/cache/prune",
                    &json!({ "max_bytes": max_bytes }),
                )
                .await?;
            out.print_value(&val)
        }
        ImageCmd::ImportRaw {
            image_id,
            raw_path,
            compression,
        } => {
            let abs_raw = absolutize_path(&raw_path)?;
            let accepted: TaskAccepted = client
                .post_typed(
                    "/v1/images/import-raw",
                    &json!({
                        "image_id": image_id,
                        "raw_path": abs_raw,
                        "compression": compression,
                    }),
                )
                .await?;
            let task = client
                .wait_for_task(&accepted.task_id, !out.is_json())
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&image_id);
            } else if let Some(ref res) = task.result {
                out.print_value(res)?;
            } else {
                out.print_json(&task)?;
            }
            Ok(())
        }
        ImageCmd::ImportIpsw {
            image_id,
            ipsw_path,
            disk_gb,
        } => {
            let staging = client.data_dir().join("staging").join(&image_id);
            std::fs::create_dir_all(&staging)?;
            let script = find_import_script()?;
            eprintln!(
                "Running Virtualization.framework IPSW installer ({}) -> {} ...",
                script.display(),
                staging.display()
            );
            let status = Command::new("swift")
                .arg(&script)
                .arg("--ipsw")
                .arg(&ipsw_path)
                .arg("--out")
                .arg(&staging)
                .arg("--disk-gb")
                .arg(disk_gb.to_string())
                .status()
                .context("invoke swift import-ipsw-vz.swift")?;
            if !status.success() {
                bail!("import-ipsw-vz.swift exited with {status}");
            }
            let raw_path = staging.join("Disk.img");
            let accepted: TaskAccepted = client
                .post_typed(
                    "/v1/images/import-raw",
                    &json!({
                        "image_id": image_id,
                        "raw_path": raw_path,
                        "compression": "zstd",
                    }),
                )
                .await?;
            let task = client
                .wait_for_task(&accepted.task_id, !out.is_json())
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&image_id);
            } else if let Some(ref res) = task.result {
                out.print_value(res)?;
            } else {
                out.print_json(&task)?;
            }
            Ok(())
        }
    }
}

fn find_import_script() -> Result<PathBuf> {
    for cand in [
        PathBuf::from("scripts/import-ipsw-vz.swift"),
        PathBuf::from("../scripts/import-ipsw-vz.swift"),
    ] {
        if cand.exists() {
            return Ok(cand);
        }
    }
    bail!("could not locate scripts/import-ipsw-vz.swift")
}
