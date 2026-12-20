//! Pure-Rust macOS rootfs preparation, atomic stage primitives, and layered Minimal (Headless + GUI)
//! stripping engine.
//!
//! Zero Python runtime dependency and zero `diskutil` calls:
//! - Uses Apple's `APFS.framework` (`dlopen`), `ioreg -a -r -c IOMedia -l`, direct `mount -t apfs`,
//!   and BSD `umount` to eliminate `diskarbitrationd`/`storagekitd` stalls.
//! - Provides Stock offline `Data` volume injection (`stock::prepare_stock_raw`), monolithic
//!   `layered::build_layered`, composable atomic stages (`stage_preboot`, `stage_core`, `stage_gui`,
//!   `stage_addon`, `apply_feature_to_root`), declarative `profile.toml` / `feature.toml` loaders,
//!   `launchd_tune::tune_launchd`, and static Mach-O `deps::check_deps`.

pub mod apfs;
pub mod config;
pub mod deps;
pub mod fs;
pub mod gui_provision;
pub mod launchd_tune;
pub mod layered;
pub mod macho;
pub mod profile;
pub mod stock;
pub mod templates;
pub mod trace;

pub use deps::{
    check_deps, CacheCheckMode, DepsCheckArgs, DepsCheckReport, DyldCacheIndex, MachoDependency,
    MachoDeps, MissingDep,
};
pub use launchd_tune::{
    list_launchd_overrides, tune_launchd, LaunchdScope, LaunchdTuneArgs, LaunchdTuneResult,
};
pub use layered::{
    apply_feature_to_root, build_layered, stage_addon, stage_core, stage_gui, stage_preboot,
    FeatureApplyReport, LayeredBuildArgs, LayeredBuildResult, StageAddonArgs, StageAddonResult,
    StageCoreArgs, StageCoreResult, StageGuiArgs, StageGuiResult, StagePrebootArgs,
    StagePrebootResult, StageSourceSpec, StageTargetDisk,
};
pub use macho::extract_dyld_uuid;
pub use profile::{
    resolve_feature_dag, FeaturePack, MkrootfsProfile, ProfileBase, ResolvedProfile,
};
pub use stock::{prepare_stock_raw, StockPrepareArgs, StockPrepareResult};
pub use trace::{
    diff_feature_packs, parse_fs_usage_paths, trace_feature, FeatureDiff, TraceFeatureArgs,
    TraceFeatureResult,
};
