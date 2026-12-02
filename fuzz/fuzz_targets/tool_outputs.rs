//! The parsers of the output and the files of other programs in
//! `svalnir-agent`: the output of `paseo ls --json`
//! (`fuzzing::fuzz_paseo_listing`) and `Package.resolved` of Swift Package
//! Manager (`fuzzing::parse_pins`).
//!
//! Properties: no panic; each busy directory of a Paseo listing is an
//! absolute path; and a second parse of the same `Package.resolved` gives
//! the same pins.
//!
//! The Paseo parser resolves each absolute listed path with a read-only
//! call on the host (`fs::canonicalize`). A path on a network mount can make
//! one input slow, which the `-timeout` limit of the run bounds.

#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use svalnir_agent::fuzzing::{fuzz_paseo_listing, parse_pins};
use svalnir_agent::rules::projects::AgentListing;

/// A home directory that does not exist, so that a path below `~` does not
/// resolve to a file of the host.
const HOME: &str = "/nonexistent-svalnir-fuzz-home";

fuzz_target!(|data: &[u8]| {
    if let AgentListing::Listed { busy } = fuzz_paseo_listing(data, Path::new(HOME)) {
        for directory in &busy {
            assert!(directory.is_absolute(), "a busy directory is not absolute");
        }
    }
    if let Ok(pins) = parse_pins(data) {
        assert_eq!(parse_pins(data).ok(), Some(pins));
    }
});
