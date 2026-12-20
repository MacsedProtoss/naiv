//! Pure-Rust macOS rootfs preparation and layered Minimal (Headless + GUI) stripping engine.
//!
//! Zero Python runtime dependency and zero `diskutil` calls:
//! - Uses Apple's `APFS.framework` (`dlopen`), `ioreg -a -r -c IOMedia -l`, direct `mount -t apfs`,
//!   and BSD `umount` to eliminate `diskarbitrationd`/`storagekitd` stalls.
//! - Provides both Stock offline `Data` volume injection (`stock::prepare_stock_raw`) and Minimal
//!   `layered` stripping (`layered::build_layered`) for Headless (`preboot + core`) and GUI
//!   (`preboot + core + gui`).

pub mod apfs;
pub mod config;
pub mod fs;
pub mod gui_provision;
pub mod layered;
pub mod macho;
pub mod stock;
pub mod templates;

pub use layered::{build_layered, LayeredBuildArgs, LayeredBuildResult};
pub use macho::extract_dyld_uuid;
pub use stock::{prepare_stock_raw, StockPrepareArgs, StockPrepareResult};
