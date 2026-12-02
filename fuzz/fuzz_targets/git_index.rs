//! The Git index parser of the rule `git.linked-worktree` of
//! `svalnir-agent` (`fuzzing::fuzz_index`). The index file of a worktree is
//! written by Git and by each program that the user runs in the worktree.
//!
//! Properties: no panic; each entry of an accepted file has a path with no
//! NUL; and the entries are fewer than the bytes, because each entry has a
//! fixed part of more than 40 bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use svalnir_agent::fuzzing::fuzz_index;

fuzz_target!(|data: &[u8]| {
    let Ok(paths) = fuzz_index(data) else {
        return;
    };
    assert!(paths.len().saturating_mul(40) <= data.len());
    for path in &paths {
        assert!(!path.contains(&0), "a path has a NUL");
    }
});
