//! The `[protections]` table of the policy revision in effect at
//! admission.

use svalnir_core::action::{ActionClass, ErrorFamily, Escalation};

use super::super::code;
use super::support::{
    Bench, admitted, cleanup_plan, protections_of, refusal, run, stop_plan, stored_request,
};

/// The path of `name` below the directory of the tree, as text.
fn tree_path(bench: &Bench, name: &str) -> String {
    bench
        .tree
        .root
        .join(name)
        .to_str()
        .map(str::to_owned)
        .unwrap()
}

#[test]
fn a_target_in_an_excluded_directory_is_refused_at_admission() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    // The plan was built with an empty table. The revision in effect
    // excludes the entry, its parent, and a path inside the entry in turn.
    let root: String = bench.tree.root.to_str().map(str::to_owned).unwrap();
    let excluded: [String; 3] = [tree_path(&bench, "a"), root, tree_path(&bench, "a/inside")];
    for (index, path) in excluded.iter().enumerate() {
        bench.authority.records().protections = Some(protections_of(&[path.as_str()], &[]));
        let plan = cleanup_plan(
            &format!("plan_{index}"),
            &bench.tree,
            &ActionClass::DeleteSelectedFiles,
            &["a"],
            bench.clock.now(),
        );
        bench.store(&plan);
        let mut coordinator = bench.start();
        let error = refusal(&mut coordinator, stored_request(&plan));
        assert_eq!(error.code.as_str(), code::TARGET_PROTECTED, "{path}");
        assert_eq!(error.family, ErrorFamily::Eligibility);
        assert!(coordinator.shutdown().is_ok());
    }
    assert!(file.exists());
    assert_eq!(bench.intents(), 0);
}

#[test]
fn a_table_that_does_not_cover_the_target_admits_the_plan() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    bench.tree.file("b");
    // An excluded sibling and an excluded path elsewhere do not cover the
    // entry.
    let sibling: String = tree_path(&bench, "b");
    bench.authority.records().protections = Some(protections_of(
        &[sibling.as_str(), "/svalnir-test-elsewhere"],
        &[],
    ));
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    run(&mut coordinator, &bench.clock, &operation_id);
    assert!(!file.exists());
}

#[test]
fn a_table_that_is_not_known_refuses_the_plan() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    bench.authority.records().protections = None;
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::TARGET_PROTECTION_UNKNOWN);
    assert_eq!(error.family, ErrorFamily::Evidence);
    assert!(file.exists());
}

#[test]
fn a_process_that_the_table_protects_is_refused_and_not_signaled() {
    let mut bench = Bench::new();
    let member = bench.host.spawn(4242);
    // The synthetic process runs from this application.
    bench.authority.records().protections =
        Some(protections_of(&[], &["/Applications/Example.app"]));
    let plan = stop_plan("plan_1", vec![member], Escalation::None, bench.clock.now());
    bench.store(&plan);
    let mut coordinator = bench.start();
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::TARGET_PROTECTED);
    assert_eq!(error.family, ErrorFamily::Eligibility);
    assert_eq!(bench.host.calls(), Vec::new());
    assert_eq!(bench.intents(), 0);
}

#[test]
fn a_process_that_the_table_does_not_protect_is_admitted() {
    let mut bench = Bench::new();
    let member = bench.host.spawn(4242);
    bench.authority.records().protections = Some(protections_of(&[], &["/Applications/Other.app"]));
    let plan = stop_plan("plan_1", vec![member], Escalation::None, bench.clock.now());
    bench.store(&plan);
    let mut coordinator = bench.start();
    admitted(&mut coordinator, stored_request(&plan));
}
