//! Kernel / OS boundary for `nai-agent`.
//!
//! Isolates the handful of XNU/Darwin vs POSIX/Linux system calls behind a single module
//! switch so `main.rs`, `exec.rs`, and `cp.rs` contain zero platform `#[cfg]` macros.

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_vendor = "apple")]
pub(crate) use apple::*;

#[cfg(not(target_vendor = "apple"))]
mod unix_other;
#[cfg(not(target_vendor = "apple"))]
pub(crate) use unix_other::*;
