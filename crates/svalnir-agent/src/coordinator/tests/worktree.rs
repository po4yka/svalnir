//! The plan of one linked Git worktree through the coordinator
//! (`docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`;
//! `docs/CLEANUP_RULES.md` section 12, "Removal mode"). Each test
//! makes a disposable repository below the root of the bench, applies the
//! plan with the Trash backend of the fixture, and runs the checks of the
//! rule with the Git of the developer tools. No test reads or changes a
//! repository of the host.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use svalnir_core::action::{OperationState, Plan, TargetEffect, TargetResult, WorktreeBinding};
use svalnir_core::id::{PlanId, StepId, TargetId};
use svalnir_core::plan::{PlanContext, WorktreePlanRequest, WorktreeTarget, build_worktree_plan};
use svalnir_core::quantity::Nanoseconds;

use super::support::*;
use crate::protection::ProtectedLocations;
use crate::rules::ReviewedRules;
use crate::rules::fixture::manual_action_validated;
use crate::rules::git::GitTool;
use crate::rules::worktrees::{WorktreeHost, WorktreeLimits, WorktreeSubject};

/// Runs the Git of the developer tools in `directory`, with no
/// configuration of the host.
fn git(directory: &Path, arguments: &[&str]) {
    let tool: GitTool = GitTool::locate().expect("the developer tools of the host have Git");
    let status = Command::new(tool.executable())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .current_dir(directory)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// A repository `root/repo` with one commit and a linked worktree
/// `root/feature` on the branch `feature`, with no work, and the bench
/// with the reviewed rules in the state `manual_action_validated`.
fn bench_with_worktree() -> (Bench, PathBuf) {
    let bench = Bench::new();
    let repo: PathBuf = bench.tree.root.join("repo");
    fs::create_dir(&repo).unwrap();
    fs::write(repo.join("README"), b"start\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "start"]);
    git(
        &repo,
        &["worktree", "add", "-q", "-b", "feature", "../feature"],
    );
    // The index of the worktree gets the times of its files, so no entry
    // is racy.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    git(&bench.tree.root.join("feature"), &["status", "--porcelain"]);
    bench.authority.records().registry.0 =
        Some(ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap());
    let worktree: PathBuf = bench.tree.root.join("feature");
    (bench, worktree)
}

fn subject(path: &Path) -> WorktreeSubject {
    let registry = ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap();
    let git: GitTool = GitTool::locate().unwrap();
    let locations = ProtectedLocations::from_resolved(
        Some(PathBuf::from("/svalnir-test-no-home")),
        Some(PathBuf::from("/svalnir-test-no-state")),
    );
    registry
        .worktrees()
        .subject(
            WorktreeHost {
                principal: user(),
                locations: &locations,
                user_exclusions: &[],
                git: Ok(&git),
                default_branches: &[],
            },
            path,
            WorktreeLimits::default(),
        )
        .unwrap()
}

/// The sealed plan of the worktree at `path` as it is now.
fn worktree_plan(bench: &Bench, path: &Path) -> Plan {
    plan_for_client(bench, path, principal().role)
}

fn plan_for_client(
    bench: &Bench,
    path: &Path,
    client_role: svalnir_core::action::ClientRole,
) -> Plan {
    let subject: WorktreeSubject = subject(path);
    let mut client = principal();
    client.role = client_role;
    let registry = ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap();
    let rule = registry.worktrees().rule().reference.clone();
    let (directory, record) = subject.targets(&rule, user()).unwrap();
    let clock = evaluation_clock(bench.clock.now());
    let protections = protections_of(&[], &[]);
    let context: PlanContext<'_> = PlanContext {
        plan_id: PlanId::new("plan_worktree").unwrap(),
        principal: client,
        authority: svalnir_core::authority::AuthorityBinding {
            policy_revision: svalnir_core::id::PolicyRevisionId::new("policy_1").unwrap(),
            action_grants: Vec::new(),
            privilege_grant: None,
        },
        clock: &clock,
        created_wall: wall(bench.clock.now()),
        lifetime: Nanoseconds::new(120 * SECOND),
        protections: &protections,
        home_directory: None,
    };
    let binding: WorktreeBinding = subject.binding.clone();
    let target = |name: &str, binding| WorktreeTarget {
        target_id: TargetId::new(format!("target_{name}")).unwrap(),
        step_id: StepId::new(format!("step_{name}")).unwrap(),
        binding,
    };
    build_worktree_plan(
        &context,
        &WorktreePlanRequest {
            worktree: &binding,
            directory: directory.map(|directory| target("directory", directory.binding)),
            record: target("record", record.binding),
            execution_deadline: Nanoseconds::new(60 * SECOND),
            verification_window: Nanoseconds::new(WINDOW),
        },
    )
    .unwrap()
    .plan
    .unwrap()
}

/// The result of the target `target` of the operation.
fn result_of<'a>(results: &'a [TargetResult], target: &str) -> &'a TargetResult {
    results
        .iter()
        .find(|result| result.target_id.as_str() == target)
        .unwrap()
}

fn record_of(worktree: &Path) -> PathBuf {
    worktree
        .parent()
        .unwrap()
        .join("repo/.git/worktrees")
        .join(worktree.file_name().unwrap())
}

/// Applies `plan` and returns the results of its targets.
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

#[test]
fn a_worktree_with_no_work_goes_to_the_trash_directory_first_then_record() {
    let (mut bench, worktree) = bench_with_worktree();
    let record: PathBuf = record_of(&worktree);
    let plan: Plan = worktree_plan(&bench, &worktree);
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(state, OperationState::Completed, "{results:#?}");
    assert_eq!(
        result_of(&results, "target_directory").effect,
        TargetEffect::Trashed
    );
    assert_eq!(
        result_of(&results, "target_record").effect,
        TargetEffect::Trashed
    );
    assert!(!worktree.exists());
    assert!(!record.exists());
    // The Trash keeps the files of the work tree.
    assert!(bench.tree.trash.join("feature/README").exists());
    // The repository still has its commit and its branch.
    git(
        &bench.tree.root.join("repo"),
        &["rev-parse", "--verify", "feature"],
    );
}

#[test]
fn a_new_commit_between_the_plan_and_the_first_step_moves_nothing() {
    let (mut bench, worktree) = bench_with_worktree();
    let plan: Plan = worktree_plan(&bench, &worktree);
    fs::write(worktree.join("new.txt"), b"new\n").unwrap();
    git(&worktree, &["add", "new.txt"]);
    git(&worktree, &["commit", "-q", "-m", "after the plan"]);
    let (_, results) = apply(&mut bench, &plan);
    let directory = result_of(&results, "target_directory");
    assert_eq!(directory.effect, TargetEffect::Skipped);
    assert_eq!(code(directory), Some("worktree_changed"));
    let record = result_of(&results, "target_record");
    assert_eq!(record.effect, TargetEffect::Skipped);
    assert_eq!(code(record), Some("worktree_directory_not_moved"));
    assert!(worktree.join("new.txt").exists());
    assert!(record_of(&worktree).exists());
}

#[test]
fn a_changed_file_between_the_plan_and_the_first_step_moves_nothing() {
    let (mut bench, worktree) = bench_with_worktree();
    let plan: Plan = worktree_plan(&bench, &worktree);
    fs::write(worktree.join("README"), b"a change that no commit has\n").unwrap();
    let (_, results) = apply(&mut bench, &plan);
    assert_eq!(
        code(result_of(&results, "target_directory")),
        Some("worktree_changed")
    );
    assert!(worktree.join("README").exists());
    assert!(record_of(&worktree).exists());
}

#[test]
fn a_replaced_directory_is_not_moved() {
    let (mut bench, worktree) = bench_with_worktree();
    let plan: Plan = worktree_plan(&bench, &worktree);
    // The same content at the same path, as a new directory.
    let moved: PathBuf = bench.tree.root.join("feature-old");
    fs::rename(&worktree, &moved).unwrap();
    fs::create_dir(&worktree).unwrap();
    for name in [".git", "README"] {
        fs::copy(moved.join(name), worktree.join(name)).unwrap();
    }
    let (_, results) = apply(&mut bench, &plan);
    let directory = result_of(&results, "target_directory");
    assert_eq!(directory.effect, TargetEffect::Skipped);
    assert!(worktree.exists());
    assert!(moved.exists());
    assert!(record_of(&worktree).exists());
}

#[test]
fn a_locked_worktree_after_the_plan_moves_nothing() {
    let (mut bench, worktree) = bench_with_worktree();
    let plan: Plan = worktree_plan(&bench, &worktree);
    git(
        &bench.tree.root.join("repo"),
        &["worktree", "lock", "../feature"],
    );
    let (_, results) = apply(&mut bench, &plan);
    assert_eq!(
        code(result_of(&results, "target_directory")),
        Some("worktree_changed")
    );
    assert!(worktree.exists());
}

#[test]
fn a_new_commit_after_the_first_transfer_keeps_the_record_and_names_it() {
    let (mut bench, worktree) = bench_with_worktree();
    let repo: PathBuf = bench.tree.root.join("repo");
    // A second commit of `main`, which the branch of the worktree gets
    // after the move of its directory.
    fs::write(repo.join("other.txt"), b"other\n").unwrap();
    git(&repo, &["add", "other.txt"]);
    git(&repo, &["commit", "-q", "-m", "other"]);
    let plan: Plan = worktree_plan(&bench, &worktree);
    // The hook runs one time, after the consumption of the step of the
    // directory; it sets the hook of the next consumption, the step of the
    // record, which gives the branch of the worktree another commit.
    let slot = std::sync::Arc::clone(&bench.after_consume);
    let hook_repo: PathBuf = repo.clone();
    bench.after_consume(move || {
        let repo: PathBuf = hook_repo.clone();
        slot.lock().unwrap().0 = Some(Box::new(move || {
            git(
                &repo,
                &["update-ref", "refs/heads/feature", "refs/heads/main"],
            );
        }));
    });
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(
        result_of(&results, "target_directory").effect,
        TargetEffect::Trashed
    );
    let record = result_of(&results, "target_record");
    assert_eq!(record.effect, TargetEffect::Skipped);
    assert_eq!(code(record), Some("worktree_record_changed"));
    assert!(!worktree.exists());
    assert!(record_of(&worktree).exists());
    assert_ne!(state, OperationState::Completed);
}

#[test]
fn a_failed_second_transfer_keeps_the_record_and_names_it() {
    let (mut bench, worktree) = bench_with_worktree();
    bench.trash_mode = TrashMode::FailRecords;
    let plan: Plan = worktree_plan(&bench, &worktree);
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(
        result_of(&results, "target_directory").effect,
        TargetEffect::Trashed
    );
    assert_eq!(
        result_of(&results, "target_record").effect,
        TargetEffect::Refused
    );
    assert!(!worktree.exists());
    assert!(record_of(&worktree).exists());
    assert_ne!(state, OperationState::Completed);
}

#[test]
fn a_worktree_with_no_directory_moves_its_record_only() {
    let (mut bench, worktree) = bench_with_worktree();
    fs::remove_dir_all(&worktree).unwrap();
    let record: PathBuf = record_of(&worktree);
    let plan: Plan = worktree_plan(&bench, &record);
    assert_eq!(plan.targets.len(), 1);
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(state, OperationState::Completed, "{results:#?}");
    assert!(!record.exists());
}

#[test]
fn with_no_trusted_git_the_check_is_not_known_and_nothing_moves() {
    let (mut bench, worktree) = bench_with_worktree();
    let plan: Plan = worktree_plan(&bench, &worktree);
    bench.authority.records().worktree_git = false;
    let (_, results) = apply(&mut bench, &plan);
    assert_eq!(
        code(result_of(&results, "target_directory")),
        Some("git_unavailable")
    );
    assert!(worktree.exists());
}

#[test]
fn coding_agent_checks_each_worktree_target_at_its_own_path() {
    let (mut bench, worktree) = bench_with_worktree();
    git(
        &worktree,
        &["update-ref", "refs/remotes/origin/main", "HEAD"],
    );
    git(
        &worktree,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    let plan = plan_for_client(
        &bench,
        &worktree,
        svalnir_core::action::ClientRole::CodingAgent,
    );
    let (state, results) = apply(&mut bench, &plan);
    assert_eq!(state, OperationState::Completed, "{results:#?}");
    assert!(!worktree.exists());
    assert!(!record_of(&worktree).exists());
}
