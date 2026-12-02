//! Fixture tests of the hard-link policy of a directory target of an
//! eviction (`docs/ACTION_CONTRACTS.md` section 7, `EvictRegenerableData`).
//! Each test makes its tree and the other names of its files in a temporary
//! directory.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use svalnir_core::action::{ActionClass, ErrorFamily, RequestEnvelope, TargetEffect};
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::rule::HardLinkPolicy;

use super::{
    Fixture, assert_removed, assert_skipped, checkpoint_injection, envelope_of, failure_code, once,
    run,
};
use crate::executor::fs::errors::code;
use crate::executor::fs::resolve::Checkpoint;

/// The size of the hard-linked file of a fixture.
const LINKED_BYTES: usize = 8192;

/// Makes `tree` with `plain.bin`, `linked.bin`, and a second name of
/// `linked.bin` at `sub/second.bin`. Returns the path of `tree`.
fn linked_tree(fixture: &Fixture) -> PathBuf {
    let tree: PathBuf = fixture.root.join("tree");
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("plain.bin"), b"plain").unwrap();
    fs::write(tree.join("linked.bin"), [5_u8; LINKED_BYTES]).unwrap();
    fs::hard_link(tree.join("linked.bin"), tree.join("sub").join("second.bin")).unwrap();
    tree
}

/// The eviction of `tree` with the hard-link policy `policy`.
fn eviction(fixture: &Fixture, policy: HardLinkPolicy) -> RequestEnvelope {
    let mut binding = fixture.binding("tree");
    binding.hard_links = policy;
    envelope_of(ActionClass::EvictRegenerableData, "tree", binding)
}

fn links(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().nlink()
}

#[test]
fn a_confined_eviction_removes_a_tree_whose_links_are_all_in_it() {
    let fixture = Fixture::new();
    let tree: PathBuf = linked_tree(&fixture);
    let allocated: u64 = fs::metadata(tree.join("linked.bin")).unwrap().blocks() * 512;
    let envelope = eviction(&fixture, HardLinkPolicy::Confined);

    let outcome = run(&fixture.executor(), &fixture.roots(), &envelope);

    assert_removed(&outcome);
    assert!(!tree.exists());
    // Each name is one removed entry: the tree, `plain.bin`, `linked.bin`,
    // `sub`, and `sub/second.bin`.
    assert_eq!(outcome.work.removed_entries, EntryCount::new(5));
    // The first name that the removal reached had a second name; the
    // object counts its allocated bytes one time, at its last name.
    assert_eq!(outcome.work.multiply_linked_entries, EntryCount::new(1));
    assert!(outcome.work.removed_allocated_bytes >= Bytes::new(allocated));
    assert!(outcome.work.exact);
    fixture.assert_outside_unchanged();
}

#[test]
fn the_refuse_policy_still_refuses_links_that_are_all_in_the_tree() {
    let fixture = Fixture::new();
    let tree: PathBuf = linked_tree(&fixture);
    let envelope = eviction(&fixture, HardLinkPolicy::Refuse);

    let outcome = run(&fixture.executor(), &fixture.roots(), &envelope);

    assert_skipped(
        &outcome,
        &ErrorFamily::Eligibility,
        code::TARGET_HARD_LINKED,
    );
    assert!(tree.join("plain.bin").exists());
    assert_eq!(links(&tree.join("linked.bin")), 2);
}

#[test]
fn a_confined_eviction_refuses_a_tree_with_a_name_outside_it_and_removes_nothing() {
    let fixture = Fixture::new();
    let tree: PathBuf = linked_tree(&fixture);
    let outside: PathBuf = fixture.root.join("kept.bin");
    fs::hard_link(tree.join("linked.bin"), &outside).unwrap();
    let envelope = eviction(&fixture, HardLinkPolicy::Confined);

    let outcome = run(&fixture.executor(), &fixture.roots(), &envelope);

    assert_skipped(
        &outcome,
        &ErrorFamily::Eligibility,
        code::TARGET_HARD_LINKED,
    );
    // The check is in the measurement: no name was removed.
    assert!(tree.join("plain.bin").exists());
    assert!(tree.join("sub").join("second.bin").exists());
    assert_eq!(links(&outside), 3);
}

#[test]
fn a_name_added_outside_the_tree_after_admission_refuses_the_step_with_nothing_removed() {
    let fixture = Fixture::new();
    let tree: PathBuf = linked_tree(&fixture);
    // The admitted step binds the confined tree. A third name appears
    // outside it when the executor revalidates the target, before the
    // measurement.
    let envelope = eviction(&fixture, HardLinkPolicy::Confined);
    let (linked, outside) = (tree.join("linked.bin"), fixture.root.join("kept.bin"));
    let added: PathBuf = outside.clone();
    let hook = once(
        move |_path: &[u8]| fs::hard_link(&linked, &added).unwrap(),
        Checkpoint::Revalidated,
    );

    let outcome = run(
        &fixture.executor_with(checkpoint_injection(hook)),
        &fixture.roots(),
        &envelope,
    );

    assert_skipped(
        &outcome,
        &ErrorFamily::Eligibility,
        code::TARGET_HARD_LINKED,
    );
    assert!(tree.join("plain.bin").exists());
    assert!(tree.join("sub").join("second.bin").exists());
    assert_eq!(links(&outside), 3);
    assert_eq!(fs::read(&outside).unwrap(), vec![5_u8; LINKED_BYTES]);
}

#[test]
fn a_name_added_outside_during_the_removal_stops_it_before_a_name_of_that_file() {
    let fixture = Fixture::new();
    let tree: PathBuf = linked_tree(&fixture);
    let envelope = eviction(&fixture, HardLinkPolicy::Confined);
    let (linked, outside) = (tree.join("linked.bin"), fixture.root.join("kept.bin"));
    let added: PathBuf = outside.clone();
    // After the measurement, before the first removal call.
    let hook = once(
        move |_path: &[u8]| fs::hard_link(&linked, &added).unwrap(),
        Checkpoint::TreeEnumerated,
    );

    let outcome = run(
        &fixture.executor_with(checkpoint_injection(hook)),
        &fixture.roots(),
        &envelope,
    );

    // The removal stopped at the first name of the file: no name of it was
    // removed, and the tree stays.
    assert_ne!(outcome.result.effect, TargetEffect::Removed);
    assert_eq!(failure_code(&outcome.result), code::TARGET_HARD_LINKED);
    assert_eq!(links(&outside), 3);
    assert!(tree.join("linked.bin").exists());
    assert!(tree.join("sub").join("second.bin").exists());
    assert_eq!(fs::read(&outside).unwrap(), vec![5_u8; LINKED_BYTES]);
    assert!(tree.exists());
}

#[test]
fn a_name_added_to_a_single_file_during_an_eviction_stops_it() {
    let fixture = Fixture::new();
    let tree: PathBuf = fixture.root.join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("only.bin"), [3_u8; 4096]).unwrap();
    let envelope = eviction(&fixture, HardLinkPolicy::Refuse);
    let (file, outside) = (tree.join("only.bin"), fixture.root.join("kept.bin"));
    let added: PathBuf = outside.clone();
    let hook = once(
        move |_path: &[u8]| fs::hard_link(&file, &added).unwrap(),
        Checkpoint::TreeEnumerated,
    );

    let outcome = run(
        &fixture.executor_with(checkpoint_injection(hook)),
        &fixture.roots(),
        &envelope,
    );

    assert_eq!(failure_code(&outcome.result), code::TARGET_HARD_LINKED);
    assert_eq!(links(&outside), 2);
    assert!(tree.join("only.bin").exists());
}

/// Makes a store file `store/pkg.bin` outside the tree and `tree` with
/// `plain.bin` and two names of the store file, `linked.bin` and
/// `sub/second.bin`, as a package manager links a package from its store.
/// Returns the path of the tree and of the store file.
fn store_linked_tree(fixture: &Fixture) -> (PathBuf, PathBuf) {
    let store: PathBuf = fixture.root.join("store");
    fs::create_dir_all(&store).unwrap();
    let stored: PathBuf = store.join("pkg.bin");
    fs::write(&stored, [7_u8; LINKED_BYTES]).unwrap();
    let tree: PathBuf = fixture.root.join("tree");
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("plain.bin"), b"plain").unwrap();
    fs::hard_link(&stored, tree.join("linked.bin")).unwrap();
    fs::hard_link(&stored, tree.join("sub").join("second.bin")).unwrap();
    (tree, stored)
}

fn allocated(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().blocks() * 512
}

/// `EXE-05`: the shared policy removes the names in the tree, the store
/// file keeps its content with fewer links, and its bytes are not removed
/// bytes.
#[test]
fn a_shared_eviction_removes_the_names_in_the_tree_and_the_store_keeps_the_object() {
    let fixture = Fixture::new();
    let (tree, stored) = store_linked_tree(&fixture);
    assert_eq!(links(&stored), 3);
    let others: u64 =
        allocated(&tree) + allocated(&tree.join("sub")) + allocated(&tree.join("plain.bin"));
    let envelope = eviction(&fixture, HardLinkPolicy::Shared);

    let outcome = run(&fixture.executor(), &fixture.roots(), &envelope);

    assert_removed(&outcome);
    assert!(!tree.exists());
    assert_eq!(fs::read(&stored).unwrap(), vec![7_u8; LINKED_BYTES]);
    assert_eq!(links(&stored), 1);
    // The two names of the store file returned no storage: they are
    // counted apart, and the removed bytes are those of the other entries.
    assert_eq!(outcome.work.multiply_linked_entries, EntryCount::new(2));
    assert_eq!(outcome.work.removed_allocated_bytes, Bytes::new(others));
    assert_eq!(outcome.work.removed_entries, EntryCount::new(5));
}

#[test]
fn the_confined_policy_still_refuses_the_tree_of_a_store() {
    let fixture = Fixture::new();
    let (tree, stored) = store_linked_tree(&fixture);
    let envelope = eviction(&fixture, HardLinkPolicy::Confined);

    let outcome = run(&fixture.executor(), &fixture.roots(), &envelope);

    assert_skipped(
        &outcome,
        &ErrorFamily::Eligibility,
        code::TARGET_HARD_LINKED,
    );
    assert!(tree.join("linked.bin").exists());
    assert_eq!(links(&stored), 3);
}

#[test]
fn a_name_added_after_the_measurement_stops_a_shared_eviction() {
    let fixture = Fixture::new();
    let (tree, stored) = store_linked_tree(&fixture);
    let envelope = eviction(&fixture, HardLinkPolicy::Shared);
    let (linked, added) = (tree.join("linked.bin"), fixture.root.join("late.bin"));
    let late: PathBuf = added.clone();
    let hook = once(
        move |_path: &[u8]| fs::hard_link(&linked, &late).unwrap(),
        Checkpoint::TreeEnumerated,
    );

    let outcome = run(
        &fixture.executor_with(checkpoint_injection(hook)),
        &fixture.roots(),
        &envelope,
    );

    assert_ne!(outcome.result.effect, TargetEffect::Removed);
    assert_eq!(failure_code(&outcome.result), code::TARGET_HARD_LINKED);
    // No name of the file was removed.
    assert!(tree.join("linked.bin").exists());
    assert!(tree.join("sub").join("second.bin").exists());
    assert_eq!(links(&stored), 4);
    assert_eq!(fs::read(&added).unwrap(), vec![7_u8; LINKED_BYTES]);
}
