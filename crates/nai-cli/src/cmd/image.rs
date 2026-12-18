use crate::cmd::oci::{self, PullArgs, PushArgs};
use crate::send_rpc;
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Subcommand, Debug)]
pub enum ImageCmd {
    /// List imported base images.
    List,
    /// Push one or more OverlayBD `.obd` layers to an OCI registry (e.g. `registry.example.com/nai/naios:26.5-gui`).
    Push {
        /// OCI image reference (e.g. `registry.example.com/nai/naios:26.5-gui-20261218.1`).
        reference: String,
        /// Ordered read-only OverlayBD layers (bottom-to-top, repeatable: `--layer preboot.obd --layer core.obd`).
        #[arg(short = 'l', long = "layer", required = true)]
        layers: Vec<PathBuf>,
        /// Optional macOS auxiliary NVRAM disk image (`aux-prepared.img`) bundled as an OCI layer.
        #[arg(long = "aux")]
        aux_disk: Option<PathBuf>,
        /// Optional Apple Silicon ECID matching the aux disk boot objects (e.g. `0x0123456789abcdef`).
        #[arg(long)]
        ecid: Option<String>,
        /// Optional default kernel boot-args stored in OCI config (e.g. `amfi_get_out_of_my_way=1 naios.unsealed_ssv=1`).
        #[arg(long)]
        boot_args: Option<String>,
        /// Additional tags to point to the same manifest (e.g. `--tag 26.5-gui`).
        #[arg(short = 't', long = "tag")]
        extra_tags: Vec<String>,
        /// Machine profile recorded in the OCI image config.
        #[arg(long, default_value = "macos-gui")]
        profile: String,
        /// Optional registry username (defaults to `$NAI_REGISTRY_USER` or `~/.docker/config.json`).
        #[arg(long)]
        username: Option<String>,
        /// Optional registry password (defaults to `$NAI_REGISTRY_PASS` or `~/.docker/config.json`).
        #[arg(long)]
        password: Option<String>,
    },
    /// Pull a layered OverlayBD image from an OCI registry into `<data_dir>/blobs/sha256` and register it locally.
    Pull {
        /// OCI image reference (e.g. `registry.example.com/nai/naios:26.5-gui`).
        reference: String,
        /// Local image name under `<data_dir>/images/` (defaults to `<repo>-<tag>`).
        #[arg(long)]
        name: Option<String>,
        /// Optional registry username.
        #[arg(long)]
        username: Option<String>,
        /// Optional registry password.
        #[arg(long)]
        password: Option<String>,
        /// Register for on-demand partial pull via RegistryFsV2 (downloads only manifest/config/aux.img).
        #[arg(long)]
        lazy: bool,
        /// Skip registering the pulled image with `nai-manager` (download blobs & materialize links only).
        #[arg(long)]
        no_register: bool,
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

#[derive(Subcommand, Debug)]
pub enum SnapshotCmd {
    List,
}

pub async fn handle(sub: ImageCmd, data_dir: &Path, sock: &Path) -> Result<()> {
    match sub {
        ImageCmd::List => {
            let resp = send_rpc(sock, "list_images", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        ImageCmd::Push {
            reference,
            layers,
            aux_disk,
            ecid,
            boot_args,
            extra_tags,
            profile,
            username,
            password,
        } => {
            let parsed_ecid = ecid.as_deref().map(oci::parse_ecid).transpose()?;
            let res = oci::push_oci_image(
                data_dir,
                PushArgs {
                    reference,
                    layers,
                    aux_disk,
                    ecid: parsed_ecid,
                    boot_args,
                    extra_tags,
                    profile,
                    username,
                    password,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        ImageCmd::Pull {
            reference,
            name,
            username,
            password,
            lazy,
            no_register,
        } => {
            let rec = oci::pull_oci_image(
                data_dir,
                PullArgs {
                    reference,
                    local_name: name,
                    username,
                    password,
                    lazy,
                },
            )
            .await?;
            if !no_register {
                if let Err(err) =
                    send_rpc(sock, "register_image", json!({ "record": &rec })).await
                {
                    eprintln!(
                        "[pull] warning: failed to register with nai-manager ({err}); image files are ready under {}",
                        data_dir.join("images").join(&rec.name).display()
                    );
                }
            }
            println!("{}", serde_json::to_string_pretty(&rec)?);
            Ok(())
        }
        ImageCmd::ImportRaw {
            image_id,
            raw_path,
            compression,
        } => {
            let resp = send_rpc(
                sock,
                "import_raw_image",
                json!({
                    "image_id": image_id,
                    "raw_path": raw_path,
                    "compression": compression,
                }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        ImageCmd::ImportIpsw {
            image_id,
            ipsw_path,
            disk_gb,
        } => {
            let staging = data_dir.join("staging").join(&image_id);
            std::fs::create_dir_all(&staging)?;
            let script = find_import_script()?;
            println!(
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
            let resp = send_rpc(
                sock,
                "import_raw_image",
                json!({
                    "image_id": image_id,
                    "raw_path": raw_path,
                    "compression": "zstd",
                }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}

pub async fn handle_snapshot(sub: SnapshotCmd, sock: &Path) -> Result<()> {
    match sub {
        SnapshotCmd::List => {
            let resp = send_rpc(sock, "list_snapshots", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}

pub async fn run_gc(sock: &Path, dry_run: bool) -> Result<()> {
    let resp = send_rpc(sock, "gc_snapshots", json!({ "dry_run": dry_run })).await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    Ok(())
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
