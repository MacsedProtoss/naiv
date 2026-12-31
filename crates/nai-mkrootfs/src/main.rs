//! Standalone lightweight `nai-mkrootfs` binary (links zero GUI/AppKit frameworks so it runs
//! inside BOTH Stock macOS VMs and stripped Minimal Headless Builder VMs).

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use nai_mkrootfs::{
    apply_feature_to_root, build_layered, check_deps, list_launchd_overrides, prepare_stock_raw,
    resolve_feature_dag, stage_addon, stage_core, stage_gui, stage_preboot, trace_feature,
    tune_launchd, CacheCheckMode, DepsCheckArgs, FeaturePack, LaunchdScope, LaunchdTuneArgs,
    LayeredBuildArgs, StageAddonArgs, StageCoreArgs, StageGuiArgs, StagePrebootArgs,
    StageSourceSpec, StageTargetDisk, StockPrepareArgs, TraceFeatureArgs,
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
        profile: Option<PathBuf>,
        #[arg(long)]
        keep_raw: bool,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
    /// Atomic Stage 1: format target disk, populate Preboot + Cryptexes/OS, finalize ISC partition.
    StagePreboot {
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        target_disk: PathBuf,
        #[arg(long)]
        target_is_block_dev: bool,
        #[arg(long, default_value_t = 64)]
        virtual_size_gib: u64,
        #[arg(long, default_value_t = true)]
        strip_rosetta: bool,
        #[arg(long)]
        meta_out: Option<PathBuf>,
    },
    /// Atomic Stage 2: populate headless `core` onto an APFS disk cloned from `stage-preboot`.
    StageCore {
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        target_disk: PathBuf,
        #[arg(long)]
        target_is_block_dev: bool,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        strip_rosetta: bool,
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long)]
        netinit_bin: Option<PathBuf>,
        #[arg(long)]
        meta_out: Option<PathBuf>,
    },
    /// Atomic Stage 3: overlay minimal GUI userland + provisioning onto a disk cloned from `stage-core`.
    StageGui {
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        target_disk: PathBuf,
        #[arg(long)]
        target_is_block_dev: bool,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        strip_rosetta: bool,
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long)]
        netinit_bin: Option<PathBuf>,
        #[arg(long, default_value = "nai")]
        user: String,
        #[arg(long, default_value = "password")]
        password: String,
        #[arg(long)]
        meta_out: Option<PathBuf>,
    },
    /// Atomic Add-on Stage: apply one or more `feature.toml` capability packs onto a target APFS disk.
    StageAddon {
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        target_disk: PathBuf,
        #[arg(long)]
        target_is_block_dev: bool,
        #[arg(long = "feature", required = true)]
        features: Vec<PathBuf>,
        #[arg(long, default_value_t = true)]
        strip_rosetta: bool,
        #[arg(long)]
        meta_out: Option<PathBuf>,
    },
    /// Apply one or more `feature.toml` packs directly onto a live/mounted root directory (Layer 3).
    ApplyFeature {
        #[arg(long)]
        source_root: PathBuf,
        #[arg(long, default_value = "/")]
        target_sys: PathBuf,
        #[arg(long)]
        target_data: Option<PathBuf>,
        #[arg(long = "feature", required = true)]
        features: Vec<PathBuf>,
        #[arg(long)]
        macos_version: Option<String>,
        #[arg(long, default_value_t = true)]
        strip_rosetta: bool,
    },
    /// Enable/disable macOS launchd services in `disabled.plist` & `disabled.<uid>.plist`.
    LaunchdTune {
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long = "enable")]
        enable: Vec<String>,
        #[arg(long = "disable")]
        disable: Vec<String>,
        #[arg(long, default_value_t = 501)]
        user_uid: u32,
        #[arg(long)]
        system_only: bool,
        #[arg(long)]
        user_only: bool,
        #[arg(long)]
        list: bool,
    },
    /// Static Mach-O `LC_LOAD_DYLIB` / `dylib_use_command` / `dyld_shared_cache` dependency closure verification.
    CheckDeps {
        #[arg(long)]
        root: PathBuf,
        #[arg(long = "scan")]
        scan_paths: Vec<PathBuf>,
        #[arg(long)]
        dyld_cache: Option<PathBuf>,
        /// Shared cache check mode: `index` (fast, default) or `recursive` (also chase in-cache Mach-Os).
        #[arg(long, default_value = "index")]
        cache_mode: String,
        #[arg(long, default_value_t = true)]
        assume_apple_shared_cache: bool,
        #[arg(long)]
        json: bool,
    },
    /// Semi-automated Feature Pack recorder (`fs_usage` + `launchctl` + static Mach-O closure -> `feature.toml`).
    TraceFeature {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long = "requires")]
        requires: Vec<String>,
        #[arg(long)]
        smoke: PathBuf,
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long)]
        dyld_cache: Option<PathBuf>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        from_fs_usage_log: Option<PathBuf>,
        #[arg(long = "seed-bin")]
        seed_binaries: Vec<String>,
        #[arg(long)]
        overlay_major: Option<String>,
        #[arg(long)]
        out_toml: Option<PathBuf>,
        #[arg(long)]
        json: bool,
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

fn parse_source_spec(
    source: Option<PathBuf>,
    source_is_block_dev: bool,
    source_live_root: bool,
) -> Result<StageSourceSpec> {
    if source_live_root {
        return Ok(StageSourceSpec::LiveRoot);
    }
    let Some(p) = source else {
        bail!("must specify either --source-live-root or --source <PATH>");
    };
    if source_is_block_dev {
        Ok(StageSourceSpec::BlockDev(p))
    } else {
        Ok(StageSourceSpec::RawImage(p))
    }
}

fn write_optional_json<T: serde::Serialize>(meta_out: Option<&Path>, val: &T) -> Result<()> {
    let encoded = serde_json::to_vec_pretty(val)?;
    if let Some(p) = meta_out {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, &encoded)?;
    } else {
        println!("{}", String::from_utf8_lossy(&encoded));
    }
    Ok(())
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
            profile,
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
                profile,
                keep_raw,
            })?;
            if let Some(p) = meta_out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&meta_out, serde_json::to_vec_pretty(&res)?)?;
            chown_if(&meta_out, chown_uid, chown_gid);
            for p in [
                &res.preboot_raw,
                &res.core_raw,
                &res.gui_raw,
                &res.preboot_obd,
                &res.core_obd,
                &res.gui_obd,
            ]
            .into_iter()
            .flatten()
            {
                chown_if(p, chown_uid, chown_gid);
            }
        }
        Cmd::StagePreboot {
            source,
            source_is_block_dev,
            source_live_root,
            target_disk,
            target_is_block_dev,
            virtual_size_gib,
            strip_rosetta,
            meta_out,
        } => {
            let res = stage_preboot(&StagePrebootArgs {
                source: parse_source_spec(source, source_is_block_dev, source_live_root)?,
                target: StageTargetDisk {
                    path: target_disk,
                    is_block_dev: target_is_block_dev,
                },
                virtual_size_gib,
                strip_rosetta,
            })?;
            write_optional_json(meta_out.as_deref(), &res)?;
        }
        Cmd::StageCore {
            source,
            source_is_block_dev,
            source_live_root,
            target_disk,
            target_is_block_dev,
            profile,
            strip_rosetta,
            agent_bin,
            netinit_bin,
            meta_out,
        } => {
            let res = stage_core(&StageCoreArgs {
                source: parse_source_spec(source, source_is_block_dev, source_live_root)?,
                target: StageTargetDisk {
                    path: target_disk,
                    is_block_dev: target_is_block_dev,
                },
                profile,
                strip_rosetta,
                agent_bin,
                netinit_bin,
            })?;
            write_optional_json(meta_out.as_deref(), &res)?;
        }
        Cmd::StageGui {
            source,
            source_is_block_dev,
            source_live_root,
            target_disk,
            target_is_block_dev,
            profile,
            strip_rosetta,
            agent_bin,
            netinit_bin,
            user,
            password,
            meta_out,
        } => {
            let res = stage_gui(&StageGuiArgs {
                source: parse_source_spec(source, source_is_block_dev, source_live_root)?,
                target: StageTargetDisk {
                    path: target_disk,
                    is_block_dev: target_is_block_dev,
                },
                profile,
                strip_rosetta,
                agent_bin,
                netinit_bin,
                gui_user: user,
                gui_password: password,
            })?;
            write_optional_json(meta_out.as_deref(), &res)?;
        }
        Cmd::StageAddon {
            source,
            source_is_block_dev,
            source_live_root,
            target_disk,
            target_is_block_dev,
            features,
            strip_rosetta,
            meta_out,
        } => {
            let res = stage_addon(&StageAddonArgs {
                source: parse_source_spec(source, source_is_block_dev, source_live_root)?,
                target: StageTargetDisk {
                    path: target_disk,
                    is_block_dev: target_is_block_dev,
                },
                feature_paths: features,
                strip_rosetta,
            })?;
            write_optional_json(meta_out.as_deref(), &res)?;
        }
        Cmd::ApplyFeature {
            source_root,
            target_sys,
            target_data,
            features,
            macos_version,
            strip_rosetta,
        } => {
            let is_root = unsafe { libc::geteuid() } == 0;
            let dst_data = target_data.unwrap_or_else(|| target_sys.clone());
            let mut packs = Vec::with_capacity(features.len());
            for fp in &features {
                packs.push(
                    FeaturePack::load(fp)?.with_macos_major_overlay(macos_version.as_deref()),
                );
            }
            let ordered = resolve_feature_dag(&packs, &["core", "headless", "gui", "gui-base"])?;
            let mut reports = Vec::with_capacity(ordered.len());
            for pack in &ordered {
                reports.push(apply_feature_to_root(
                    &source_root,
                    &target_sys,
                    &dst_data,
                    pack,
                    is_root,
                    strip_rosetta,
                )?);
            }
            println!("{}", serde_json::to_string_pretty(&reports)?);
        }
        Cmd::LaunchdTune {
            root,
            enable,
            disable,
            user_uid,
            system_only,
            user_only,
            list,
        } => {
            if list {
                let (sys, usr) = list_launchd_overrides(&root, user_uid)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "system": sys,
                        "user": usr,
                    }))?
                );
            } else {
                let scope = match (system_only, user_only) {
                    (true, true) => bail!("--system-only and --user-only are mutually exclusive"),
                    (true, false) => LaunchdScope::SystemOnly,
                    (false, true) => LaunchdScope::UserOnly,
                    (false, false) => LaunchdScope::Both,
                };
                let res = tune_launchd(&LaunchdTuneArgs {
                    root,
                    enable,
                    disable,
                    user_uid,
                    scope,
                })?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
        }
        Cmd::CheckDeps {
            root,
            scan_paths,
            dyld_cache,
            cache_mode,
            assume_apple_shared_cache,
            json,
        } => {
            let mode = match cache_mode.trim().to_ascii_lowercase().as_str() {
                "index" => CacheCheckMode::Index,
                "recursive" => CacheCheckMode::Recursive,
                other => bail!("invalid --cache-mode '{other}' (expected 'index' or 'recursive')"),
            };
            let report = check_deps(&DepsCheckArgs {
                root_dir: root,
                scan_paths,
                dyld_cache,
                cache_mode: mode,
                assume_apple_shared_cache,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "check-deps: scanned {} Mach-O binaries ({} dyld cache images + {} trie aliases) -> {} missing required, {} missing weak, {} missing dylinkers",
                    report.scanned_binaries,
                    report.dyld_cache_images,
                    report.dyld_cache_aliases,
                    report.missing_required.len(),
                    report.missing_weak.len(),
                    report.missing_dylinkers.len()
                );
                for m in &report.missing_required {
                    if m.via_chain.is_empty() {
                        eprintln!("  [MISSING] {} -> {}", m.binary, m.dylib);
                    } else {
                        eprintln!(
                            "  [MISSING] {} -> {} (via {})",
                            m.binary,
                            m.dylib,
                            m.via_chain.join(" -> ")
                        );
                    }
                }
                for d in &report.missing_dylinkers {
                    eprintln!("  [DYLINKER] {} -> {}", d.binary, d.dylib);
                }
            }
            if !report.ok {
                std::process::exit(1);
            }
        }
        Cmd::TraceFeature {
            name,
            description,
            requires,
            smoke,
            root,
            dyld_cache,
            baseline,
            from_fs_usage_log,
            seed_binaries,
            overlay_major,
            out_toml,
            json,
        } => {
            let res = trace_feature(&TraceFeatureArgs {
                name,
                description,
                requires,
                smoke_script: smoke,
                root_dir: root,
                dyld_cache,
                baseline_feature: baseline,
                from_fs_usage_log,
                seed_binaries,
                overlay_major,
            })?;
            if let Some(ref p) = out_toml {
                if let Some(par) = p.parent() {
                    fs::create_dir_all(par)?;
                }
                fs::write(p, &res.candidate_toml)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{}", res.candidate_toml);
                if let Some(ref ov) = res.overlay_toml {
                    eprintln!("--- Suggested upgrade overlay diff ---\n{ov}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_parses_all_m1_subcommands() {
        let cases: &[&[&str]] = &[
            &[
                "nai-mkrootfs",
                "stage-preboot",
                "--source-live-root",
                "--target-disk",
                "/dev/disk2",
                "--target-is-block-dev",
            ],
            &[
                "nai-mkrootfs",
                "stage-core",
                "--source-live-root",
                "--target-disk",
                "/tmp/core.raw",
                "--agent-bin",
                "/usr/bin/nai-agent",
                "--profile",
                "images/macos/profiles/core.toml",
            ],
            &[
                "nai-mkrootfs",
                "stage-gui",
                "--source-live-root",
                "--target-disk",
                "/tmp/gui.raw",
                "--agent-bin",
                "/usr/bin/nai-agent",
                "--profile",
                "images/macos/profiles/gui-base.toml",
            ],
            &[
                "nai-mkrootfs",
                "stage-addon",
                "--source-live-root",
                "--target-disk",
                "/tmp/bldr.raw",
                "--feature",
                "images/macos/features/apfs-tools",
            ],
            &[
                "nai-mkrootfs",
                "launchd-tune",
                "--root",
                "/",
                "--disable",
                "com.apple.audio.coreaudiod",
                "--enable",
                "com.apple.diskimagesiod",
            ],
            &[
                "nai-mkrootfs",
                "check-deps",
                "--root",
                "/tmp/sysroot",
                "--json",
            ],
            &[
                "nai-mkrootfs",
                "trace-feature",
                "--name",
                "apfs-tools",
                "--smoke",
                "images/macos/features/apfs-tools/smoke.sh",
                "--baseline",
                "images/macos/features/apfs-tools",
                "--overlay-major",
                "27",
            ],
        ];
        for argv in cases {
            Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed on {argv:?}: {e}"));
        }
    }
}
