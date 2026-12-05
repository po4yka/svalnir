//! Development-only scan benchmark of Svalnir.
//!
//! This crate is not a product crate: it is not published, `scripts/package.sh`
//! does not build it, and no release artifact has it. It has three parts:
//!
//! - [`fixture`]: a deterministic tree from a seed, in a directory that the
//!   generator makes and deletes.
//! - [`measure`]: one measured scan (duration, scanner calls, system calls,
//!   and the result digest), and the parity of two scan methods.
//! - [`suites`] and [`budget`]: the suites of the measures of
//!   `docs/VALIDATION.md` section 10, each checked against the tracked
//!   budgets file `budgets.toml`.
//! - [`sample`]: the CPU time, the wakes, the bytes written, and the
//!   memory of one running process at a fixed interval.
//! - The `svalnir-bench` program, which prints the measurements as JSON.
//!
//! `docs/VALIDATION.md` section 10 ("Scan benchmark and parity") gives the
//! procedure. A measurement of [`measure`] is a characterization and has no
//! limit. A budget of [`budget`] is a development limit, not an approved
//! limit of a release gate.

pub mod budget;
pub mod compare;
pub mod fixture;
pub mod measure;
mod rng;
pub mod sample;
pub mod suites;
