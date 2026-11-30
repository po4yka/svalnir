//! Development-only scan benchmark of Svalnir.
//!
//! This crate is not a product crate: it is not published, `scripts/package.sh`
//! does not build it, and no release artifact has it. It has three parts:
//!
//! - [`fixture`]: a deterministic tree from a seed, in a directory that the
//!   generator makes and deletes.
//! - [`measure`]: one measured scan (duration, scanner calls, system calls,
//!   and the result digest), and the parity of two scan methods.
//! - The `svalnir-bench` program, which prints the measurements as JSON.
//!
//! `docs/VALIDATION.md` section 10 ("Scan benchmark and parity") gives the
//! procedure. A measurement is a characterization and has no limit.

pub mod fixture;
pub mod measure;
mod rng;
