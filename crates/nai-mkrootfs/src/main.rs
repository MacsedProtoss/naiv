//! Standalone lightweight `nai-mkrootfs` binary (links zero GUI/AppKit frameworks so it runs
//! inside BOTH Stock macOS VMs and stripped Minimal Headless Builder VMs).

use anyhow::Result;
use clap::{Parser, Subcommand};
use nai_mkrootfs::{
    build_layered, prepare_stock_raw, LayeredBuildArgs, StockPrepareArgs,
};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(name = "nai-mkrootfs")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    Stock {
        #[arg(long)]
        root_disk: PathBuf,
        #[arg(long)]
        is_block_dev: bool,
        #[arg(long)]
        agent_bin: Option<PathBuf>,
        #[arg(long)]
        inject_agent: bool,
        #[arg(long)]
        user: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
    Layered {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        os_tag: String,
        #[arg(long, default_value_t = 64)]
        virtual_size_gib: u64,
        #[arg(long)]
        with_gui: bool,
        #[arg(long)]
        strip_rosetta: bool,
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long)]
        netinit_bin: Option<PathBuf>,
        #[arg(long, default_value = "admin")]
        gui_user: String,
        #[arg(long, default_value = "admin")]
        gui_password: String,
        #[arg(long, default_value = "zstd")]
        compression: String,
        #[arg(long)]
        raw_only: bool,
        #[arg(long)]
        keep_raw: bool,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
}

fn chown_if(path: &Path, uid: Option<u32>, gid: Option<u32>) {
    if let (Some(u), Some(g)) = (uid, gid) {
        if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            unsafe {
                libc::chown(c.as_ptr(), u, g);
            }
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Stock {
            root_disk,
            is_block_dev,
            agent_bin,
            inject_agent,
            user,
            password,
            meta_out,
            chown_uid,
            chown_gid,
        } => {
            let res = prepare_stock_raw(&StockPrepareArgs {
                root_disk: root_disk.clone(),
                is_block_dev,
                agent_bin,
                inject_agent,
                user,
                password,
            })?;
            if let Some(p) = meta_out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&meta_out, serde_json::to_vec_pretty(&res)?)?;
            chown_if(&meta_out, chown_uid, chown_gid);
            if !is_block_dev {
                chown_if(&root_disk, chown_uid, chown_gid);
            }
        }
        Cmd::Layered {
            source,
            source_is_block_dev,
            source_live_root,
            out_dir,
            os_tag,
            virtual_size_gib,
            with_gui,
            strip_rosetta,
            agent_bin,
            netinit_bin,
            gui_user,
            gui_password,
            compression,
            raw_only,
            keep_raw,
            meta_out,
            chown_uid,
            chown_gid,
        } => {
            let res = build_layered(&LayeredBuildArgs {
                source_img: source,
                source_is_block_dev,
                source_live_root,
                out_dir,
                os_tag,
                virtual_size_gib,
                with_gui,
                strip_rosetta,
                agent_bin,
                netinit_bin,
                gui_user,
                gui_password,
                compression,
                raw_only,
                keep_raw,
            })?;
            if let Some(p) = meta_out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&meta_out, serde_json::to_vec_pretty(&res)?)?;
            chown_if(&meta_out, chown_uid, chown_gid);
            for opt in [
                &res.preboot_raw,
                &res.core_raw,
                &res.gui_raw,
                &res.preboot_obd,
                &res.core_obd,
                &res.gui_obd,
            ] {
                if let Some(p) = opt {
                    chown_if(p, chown_uid, chown_gid);
                }
            }
        }
    }
    Ok(())
}
