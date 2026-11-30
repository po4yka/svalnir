//! Fixture tests of the hard-link policy of the layouts of
//! `project.dependency-directory` (`docs/CLEANUP_RULES.md` section 6, "Hard
//! links in a unit"). Each test makes a home directory with disposable
//! projects in a temporary directory; no test reads or changes a project of
//! the host.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::rule::{HardLinkPolicy, RuleRegistry as _};

use super::CONFINED_HARD_LINK_LAYOUTS;
use super::discover_tests::{World, eligible, reasons};
use super::tests::Home;
use crate::rules::{DiscoveredCandidate, EvictionDiscovery, SkipReason};

/// The content of the inner marker of the layout `cargo-target`.
const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n";

/// The size of the hard-linked file of a fixture.
const LINKED_BYTES: usize = 8192;

/// A Cargo project `name` below `Code` whose ignored `target` has the file
/// `debug/deps/app-1` and a second name of it, `debug/app`, as a build can
/// make. Returns the path of `target`.
fn linked_cargo_project(home: &Home, name: &str) -> PathBuf {
    let project: String = format!("Code/{name}");
    home.write(&format!("{project}/Cargo.toml"), b"[package]\n");
    home.write(&format!("{project}/.gitignore"), b"target/\n");
    home.repository(&project);
    home.write(&format!("{project}/target/CACHEDIR.TAG"), CACHEDIR_TAG);
    let first: PathBuf = home.write(
        &format!("{project}/target/debug/deps/app-1"),
        &[7_u8; LINKED_BYTES],
    );
    let target: PathBuf = home.path.join(&project).join("target");
    fs::hard_link(&first, target.join("debug/app")).unwrap();
    target
}

/// The candidate of the unit at `path`.
fn candidate_at<'d>(discovery: &'d EvictionDiscovery, path: &Path) -> &'d DiscoveredCandidate {
    &discovery
        .candidates
        .iter()
        .find(|candidate| candidate.candidate.candidate.path.to_path_buf() == path)
        .unwrap_or_else(|| panic!("no candidate at {}: {discovery:?}", path.display()))
        .discovered
}

/// The work bytes of the unit at `unit` by the convention of the
/// measurement: the allocated size of the unit directory, and for each
/// object below it, counted one time, the larger of its logical and its
/// allocated size. A directory has no logical size.
fn expected_work_bytes(unit: &Path) -> u64 {
    fn add(directory: &Path, seen: &mut HashSet<u64>, sum: &mut u64) {
        for entry in fs::read_dir(directory).unwrap() {
            let path: PathBuf = entry.unwrap().path();
            let metadata: fs::Metadata = fs::symlink_metadata(&path).unwrap();
            if !seen.insert(metadata.ino()) {
                continue;
            }
            let allocated: u64 = metadata.blocks() * 512;
            if metadata.is_dir() {
                *sum += allocated;
                add(&path, seen, sum);
            } else {
                *sum += allocated.max(metadata.len());
            }
        }
    }
    let mut sum: u64 = fs::symlink_metadata(unit).unwrap().blocks() * 512;
    add(unit, &mut HashSet::new(), &mut sum);
    sum
}

#[test]
fn only_the_layout_cargo_target_has_the_confined_policy() {
    let world = World::new();
    let rules = world.registry.rules();
    let rule = rules
        .iter()
        .find(|rule| rule.reference.id.as_str() == super::PROJECT_RULE_ID)
        .unwrap();
    assert_eq!(CONFINED_HARD_LINK_LAYOUTS, ["cargo-target"]);
    for support in &rule.layouts {
        let expected: HardLinkPolicy = if support.layout == "cargo-target" {
            HardLinkPolicy::Confined
        } else {
            HardLinkPolicy::Refuse
        };
        assert_eq!(support.hard_links, expected, "{}", support.layout);
    }
    assert_eq!(
        rule.hard_link_policy("cargo-target"),
        HardLinkPolicy::Confined
    );
    assert_eq!(
        rule.hard_link_policy("no-such-layout"),
        HardLinkPolicy::Refuse
    );
}

#[test]
fn a_cargo_target_whose_links_are_all_in_the_unit_is_a_candidate_counted_one_time() {
    let world = World::new();
    let target: PathBuf = linked_cargo_project(&world.home, "crate");
    let discovery = world.discover(false);
    assert!(discovery.complete, "{discovery:?}");
    assert_eq!(eligible(&discovery), std::slice::from_ref(&target));
    let measurement = &candidate_at(&discovery, &target).measurement;
    // The object of two names counts one time in the logical bytes ...
    let tag_bytes: u64 = u64::try_from(CACHEDIR_TAG.len()).unwrap();
    let linked_bytes: u64 = u64::try_from(LINKED_BYTES).unwrap();
    assert_eq!(
        measurement.logical_bytes,
        Bytes::new(tag_bytes + linked_bytes)
    );
    // ... and in the work bytes of the charge.
    assert_eq!(
        measurement.charge.work_bytes,
        Bytes::new(expected_work_bytes(&target))
    );
    // Each name is one item: `CACHEDIR.TAG`, `debug`, `debug/deps`,
    // `debug/deps/app-1`, `debug/app`, and the unit.
    assert_eq!(measurement.charge.items, EntryCount::new(6));
    // The estimate is never above the allocated bytes, which count the
    // object one time.
    assert!(measurement.estimate.bytes <= measurement.allocated_bytes);
    // The plan binding of the unit carries the policy of its layout.
    let candidate = candidate_at(&discovery, &target);
    assert_eq!(candidate.hard_links, HardLinkPolicy::Confined);
    assert_eq!(
        candidate.file_binding().hard_links,
        HardLinkPolicy::Confined
    );
}

#[test]
fn a_cargo_target_with_a_name_outside_the_unit_is_refused() {
    let world = World::new();
    let target: PathBuf = linked_cargo_project(&world.home, "crate");
    // A third name of the object, in the project and outside the unit.
    fs::hard_link(
        target.join("debug/app"),
        world.home.path.join("Code/crate/app-copy"),
    )
    .unwrap();
    let discovery = world.discover(false);
    assert!(eligible(&discovery).is_empty(), "{discovery:?}");
    assert_eq!(
        reasons(&discovery, "crate/target"),
        [SkipReason::HardLinked]
    );
}

#[test]
fn a_name_added_outside_the_unit_after_a_discovery_refuses_it_at_the_next_one() {
    let world = World::new();
    let target: PathBuf = linked_cargo_project(&world.home, "crate");
    assert_eq!(
        eligible(&world.discover(false)),
        std::slice::from_ref(&target)
    );
    fs::hard_link(
        target.join("debug/deps/app-1"),
        world.home.path.join("Code/outside-name"),
    )
    .unwrap();
    let discovery = world.discover(false);
    assert!(eligible(&discovery).is_empty(), "{discovery:?}");
    assert_eq!(
        reasons(&discovery, "crate/target"),
        [SkipReason::HardLinked]
    );
}

#[test]
fn a_layout_with_the_refuse_policy_refuses_links_that_are_all_in_the_unit() {
    let world = World::new();
    let project: PathBuf = world.home.node_project("app");
    let modules: PathBuf = project.join("node_modules");
    fs::hard_link(
        modules.join("left-pad/index.js"),
        modules.join("left-pad/second.js"),
    )
    .unwrap();
    let discovery = world.discover(false);
    assert!(eligible(&discovery).is_empty(), "{discovery:?}");
    assert_eq!(
        reasons(&discovery, "app/node_modules"),
        [SkipReason::HardLinked]
    );
}
