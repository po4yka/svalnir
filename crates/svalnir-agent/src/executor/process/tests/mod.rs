//! Tests of the process executor.

#[cfg(target_os = "macos")]
mod children;
mod fake;
#[cfg(target_os = "macos")]
mod leftovers;
mod membership;
mod staging;
