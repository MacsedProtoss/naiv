use crate::client::NaiClient;
use crate::output::{render_images, OutputCtx};
use crate::parse::absolutize_path;
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use nai_oci::{self as oci, PullArgs, PushArgs};
use nai_protocol::ImageRecord;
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
    /// Skip registering the pulled image with `nai-manager`.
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
    /// Optional Apple Silicon ECID matching the aux disk boot objects (e.g. `0x0123456789abcdef`).
    #[arg(long)]
    pub ecid: Option<String>,
    /// Optional default kernel boot-args stored in OCI config.
    #[arg(long)]
    pub boot_args: Option<String>,
    /// Additional tags to point to the same manifest (repeatable).
    #[arg(short = 't', long = "tag")]
    pub extra_tags: Vec<String>,
    /// Machine profile recorded in the OCI image config.
    #[arg(long, default_value = "macos-gui")]
    pub profile: String,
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
    /// Inspect detailed metadata of a local image.
    Inspect { image: String },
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
    let imgs: Vec<ImageRecord> = client.call_manager_typed("list_images", json!({})).await?;
    render_images(out, &imgs)
}

pub async fn handle_pull(client: &NaiClient, args: PullCmdArgs, out: OutputCtx) -> Result<()> {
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
    if !args.no_register {
        if let Err(err) = client
            .call_manager("register_image", json!({ "record": &rec }))
            .await
        {
            eprintln!(
                "warning: failed to register with nai-manager ({err}); image files are ready under {}",
                client.data_dir().join("images").join(&rec.name).display()
            );
        }
    }
    if out.quiet || !out.is_json() {
        out.print_id(&rec.name);
    } else {
        out.print_json(&rec)?;
    }
    Ok(())
}

pub async fn handle_push(client: &NaiClient, args: PushCmdArgs, out: OutputCtx) -> Result<()> {
    let (push_ref, layers, aux_disk, parsed_ecid, boot_args) = if args.layers.is_empty() {
        // Resolve local image metadata when --layer is omitted.
        let local_name = &args.reference;
        let rec: ImageRecord = client
            .call_manager_typed("inspect_image", json!({ "image_id": local_name }))
            .await
            .with_context(|| {
                format!(
                    "local image '{local_name}' not found (pass --layer <PATH> to push raw .obd files directly)"
                )
            })?;
        let push_ref = args
            .target
            .or(rec.oci_reference.clone())
            .with_context(|| {
                format!(
                    "no remote OCI reference known for local image '{local_name}'; pass `nai push {local_name} <registry/repo:tag>`"
                )
            })?;
        let layers = if rec.layers.is_empty() {
            vec![rec.root_path]
        } else {
            rec.layers
        };
        let ecid = match args.ecid.as_deref() {
            Some(s) => Some(oci::parse_ecid(s)?),
            None => rec.ecid,
        };
        (
            push_ref,
            layers,
            args.aux_disk.or(rec.aux_path),
            ecid,
            args.boot_args.or(rec.boot_args),
        )
    } else {
        let ecid = args.ecid.as_deref().map(oci::parse_ecid).transpose()?;
        (
            args.target.unwrap_or(args.reference),
            args.layers,
            args.aux_disk,
            ecid,
            args.boot_args,
        )
    };

    let res = oci::push_oci_image(
        client.data_dir(),
        PushArgs {
            reference: push_ref,
            layers,
            aux_disk,
            ecid: parsed_ecid,
            boot_args,
            extra_tags: args.extra_tags,
            profile: args.profile,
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
        match client
            .call_manager(
                "delete_image",
                json!({ "image_id": img, "force": args.force }),
            )
            .await
        {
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
    let rec: ImageRecord = client
        .call_manager_typed(
            "tag_image",
            json!({
                "source": args.source,
                "target": args.target,
            }),
        )
        .await?;
    if out.is_json() {
        out.print_json(&rec)?;
    } else if out.quiet {
        out.print_id(&rec.name);
    } else {
        println!("Tagged {} -> {}", args.source, rec.name);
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
            let val = client
                .call_manager("inspect_image", json!({ "image_id": image }))
                .await?;
            out.print_value(&val)
        }
        ImageCmd::ImportRaw {
            image_id,
            raw_path,
            compression,
        } => {
            let abs_raw = absolutize_path(&raw_path)?;
            let val = client
                .call_manager(
                    "import_raw_image",
                    json!({
                        "image_id": image_id,
                        "raw_path": abs_raw,
                        "compression": compression,
                    }),
                )
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&image_id);
            } else {
                out.print_value(&val)?;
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
            let val = client
                .call_manager(
                    "import_raw_image",
                    json!({
                        "image_id": image_id,
                        "raw_path": raw_path,
                        "compression": "zstd",
                    }),
                )
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&image_id);
            } else {
                out.print_value(&val)?;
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
