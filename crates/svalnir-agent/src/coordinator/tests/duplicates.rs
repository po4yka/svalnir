//! The duplicate plan through the coordinator (`docs/ACTION_CONTRACTS.md`
//! section 7, `MoveToTrash`, duplicate plan; backlog task `DUP-02`). Each
//! test makes its copies below the root of the bench and applies the plan
//! with the Trash backend of the fixture: no file of the host goes to the
//! Trash.

use std::fs;
use std::path::{Path, PathBuf};

use svalnir_core::action::{
    ActionClass, DuplicateBinding, DuplicateTarget, KeptCopy, OperationState, Plan, PlanContent,
    PlanError, TargetEffect, TargetResult,
};
use svalnir_core::digest::ContentDigest;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::DuplicateResultId;
use svalnir_core::quantity::Bytes;

use super::support::*;

/// The content of the copies of a test.
fn copy_content() -> Vec<u8> {
    (0..100_000_u32)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect()
}

/// Writes the copies `names` below the root of `bench`, each with
/// [`copy_content`].
fn copies(bench: &Bench, names: &[&str]) {
    for name in names {
        fs::write(bench.tree.root.join(name), copy_content()).unwrap();
    }
}

/// The sealed record of the target `target` of `plan` with the kept copy
/// `kept` below the root.
fn record(bench: &Bench, plan: &str, target: &str, kept: &str) -> DuplicateTarget {
    let path: PathBuf = bench.tree.root.join(kept);
    DuplicateTarget {
        target_id: svalnir_core::id::TargetId::new(format!("{plan}_target_{target}")).unwrap(),
        content: ContentDigest::of_bytes(&copy_content()),
        logical_bytes: Bytes::new(u64::try_from(copy_content().len()).unwrap()),
        kept: KeptCopy {
            path: LosslessPath::from_path(&path).unwrap(),
            object: object_of(&path),
        },
    }
}

/// The content of a duplicate plan that moves `targets`, each with its
/// kept copy, to the Trash.
fn duplicate_content(bench: &Bench, pairs: &[(&str, &str)]) -> PlanContent {
    let names: Vec<&str> = pairs.iter().map(|(target, _)| *target).collect();
    let mut content: PlanContent = cleanup_content(
        "plan_dup",
        &bench.tree,
        &ActionClass::MoveToTrash,
        &names,
        bench.clock.now(),
    );
    content.duplicates = Some(DuplicateBinding {
        result_id: DuplicateResultId::new("dup-test").unwrap(),
        targets: pairs
            .iter()
            .map(|(target, kept)| record(bench, "plan_dup", target, kept))
            .collect(),
    });
    content
}

fn duplicate_plan(bench: &Bench, pairs: &[(&str, &str)]) -> Plan {
    Plan::seal(duplicate_content(bench, pairs)).unwrap()
}

/// Applies `plan` and returns the state and the results of its targets.
fn apply(bench: &mut Bench, plan: &Plan) -> (OperationState, Vec<TargetResult>) {
    bench.store(plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(plan));
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    (
        view.operation.state().clone(),
        view.operation.target_results(),
    )
}

fn code(result: &TargetResult) -> Option<&str> {
    result.failure.as_ref().map(|failure| failure.code.as_str())
}

/// Applies the plan of `copy.bin` with the kept copy `kept.bin` after
/// `change` and returns the one result.
fn apply_after(change: impl FnOnce(&Path, &Path)) -> (Bench, TargetResult) {
    let mut bench = Bench::new();
    copies(&bench, &["kept.bin", "copy.bin"]);
    let plan: Plan = duplicate_plan(&bench, &[("copy.bin", "kept.bin")]);
    change(
        &bench.tree.root.join("copy.bin"),
        &bench.tree.root.join("kept.bin"),
    );
    let (_, results) = apply(&mut bench, &plan);
    assert_eq!(results.len(), 1);
    let result: TargetResult = results.into_iter().next().unwrap();
    (bench, result)
}

/// Writes `path` again in place: the same object and size, with one byte
/// changed.
fn change_in_place(path: &Path) {
    let mut content: Vec<u8> = fs::read(path).unwrap();
    content[50_000] ^= 0xff;
    fs::write(path, content).unwrap();
}

#[test]
fn a_copy_goes_to_the_trash_and_the_kept_copy_stays() {
    let mut bench = Bench::new();
    copies(&bench, &["kept.bin", "copy.bin"]);
    let plan: Plan = duplicate_plan(&bench, &[("copy.bin", "kept.bin")]);
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(state, OperationState::Completed, "{results:#?}");
    assert_eq!(results[0].effect, TargetEffect::Trashed);
    assert!(!bench.tree.root.join("copy.bin").exists());
    assert_eq!(
        fs::read(bench.tree.root.join("kept.bin")).unwrap(),
        copy_content()
    );
    assert!(bench.tree.trash.join("copy.bin").exists());
}

#[test]
fn a_kept_copy_that_changed_refuses_the_step() {
    let (bench, result) = apply_after(|_, kept| change_in_place(kept));
    assert_eq!(code(&result), Some("duplicate_kept_copy_changed"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_kept_copy_that_is_gone_refuses_the_step() {
    let (bench, result) = apply_after(|_, kept| fs::remove_file(kept).unwrap());
    assert_eq!(code(&result), Some("duplicate_kept_copy_absent"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_replaced_kept_copy_with_the_same_content_refuses_the_step() {
    let (bench, result) = apply_after(|_, kept| {
        fs::remove_file(kept).unwrap();
        fs::write(kept, copy_content()).unwrap();
    });
    assert_eq!(code(&result), Some("duplicate_kept_copy_replaced"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_kept_copy_that_became_a_symbolic_link_refuses_the_step() {
    let (bench, result) = apply_after(|copy, kept| {
        fs::remove_file(kept).unwrap();
        std::os::unix::fs::symlink(copy, kept).unwrap();
    });
    assert_eq!(code(&result), Some("duplicate_kept_copy_replaced"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_target_that_changed_after_the_plan_is_not_moved() {
    let (bench, result) = apply_after(|copy, _| change_in_place(copy));
    assert_eq!(code(&result), Some("duplicate_target_changed"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_replaced_target_is_not_moved() {
    let (bench, result) = apply_after(|copy, _| {
        fs::remove_file(copy).unwrap();
        fs::write(copy, copy_content()).unwrap();
    });
    assert_eq!(code(&result), Some("duplicate_target_changed"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_target_with_a_new_hard_link_is_not_moved() {
    let (bench, result) = apply_after(|copy, _| {
        fs::hard_link(copy, copy.with_file_name("link.bin")).unwrap();
    });
    assert_eq!(code(&result), Some("duplicate_target_linked"));
    assert!(bench.tree.root.join("copy.bin").exists());
}

#[test]
fn a_target_that_is_gone_is_already_absent() {
    let (_bench, result) = apply_after(|copy, _| fs::remove_file(copy).unwrap());
    assert_eq!(result.effect, TargetEffect::AlreadyAbsent);
}

#[test]
fn two_copies_of_one_group_keep_the_third() {
    let mut bench = Bench::new();
    copies(&bench, &["kept.bin", "one.bin", "two.bin"]);
    let plan: Plan = duplicate_plan(&bench, &[("one.bin", "kept.bin"), ("two.bin", "kept.bin")]);
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(state, OperationState::Completed, "{results:#?}");
    assert!(
        results
            .iter()
            .all(|result| result.effect == TargetEffect::Trashed)
    );
    assert!(bench.tree.root.join("kept.bin").exists());
}

#[test]
fn a_plan_that_keeps_a_copy_it_also_moves_is_refused_at_the_seal() {
    let bench = Bench::new();
    copies(&bench, &["one.bin", "two.bin"]);
    // Each copy is the kept copy of the other: the plan would move the last
    // copy of the group.
    let content: PlanContent =
        duplicate_content(&bench, &[("one.bin", "two.bin"), ("two.bin", "one.bin")]);
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
    // A kept copy that is the target itself is refused also.
    let content: PlanContent = duplicate_content(&bench, &[("one.bin", "one.bin")]);
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
}

#[test]
fn a_duplicate_binding_of_a_directory_target_is_refused_at_the_seal() {
    let bench = Bench::new();
    copies(&bench, &["kept.bin"]);
    fs::create_dir(bench.tree.root.join("folder")).unwrap();
    let content: PlanContent = duplicate_content(&bench, &[("folder", "kept.bin")]);
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
}

#[cfg(target_os = "macos")]
#[test]
fn a_clone_of_the_kept_copy_goes_to_the_trash_and_the_kept_copy_keeps_its_content() {
    let mut bench = Bench::new();
    copies(&bench, &["kept.bin"]);
    if !crate::duplicates::tests::clone_file(
        &bench.tree.root.join("kept.bin"),
        &bench.tree.root.join("clone.bin"),
    ) {
        // The temporary directory is not on APFS: no clone can be made.
        return;
    }
    let plan: Plan = duplicate_plan(&bench, &[("clone.bin", "kept.bin")]);
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(state, OperationState::Completed, "{results:#?}");
    assert_eq!(results[0].effect, TargetEffect::Trashed);
    assert_eq!(
        fs::read(bench.tree.root.join("kept.bin")).unwrap(),
        copy_content()
    );
}
