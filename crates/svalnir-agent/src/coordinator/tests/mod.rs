//! Tests of the operation coordinator.
//!
//! Each test uses a journal database and a file tree in a temporary
//! directory that it made, a controlled clock, and synthetic measurements.
//! A test removes or moves files only below that directory. The process
//! tests use a synthetic process host, and the tests of `children` signal
//! only a child process that the test started.

mod acknowledge;
mod admission;
mod application;
mod budget;
mod children;
mod cleanup;
mod crash;
mod duplicates;
// The fault points exist only in a debug build (`crate::fault`).
#[cfg(debug_assertions)]
mod fault;
mod owner;
mod protection;
mod queue;
mod rearm;
mod recording;
mod review;
mod settle;
mod stop;
mod support;
mod user_protections;
mod volatile;
mod worktree;
