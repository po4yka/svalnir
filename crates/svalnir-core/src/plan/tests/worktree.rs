//! Tests of the plan of one linked Git worktree (`docs/CLEANUP_RULES.md`
//! section 12, "Removal mode"): the fixed sequence of the targets,
//! the sealed binding, and each refusal of the seal.

use super::{Fixture, USER, charge, path};
use crate::action::{
    ActionClass, FileBinding, FileObjectType, PLAN_SCHEMA_VERSION, Plan, PlanContent, PlanError,
    TargetBinding, WORKTREE_RULE_ID, WorktreeBinding, WorktreeCount, WorktreeDirectory,
    WorktreeFact, WorktreeFacts, WorktreeLanded, WorktreeVerdict, WorktreeWork,
};
use crate::file::{DeviceNumber, FileObjectEvidence, InodeNumber};
use crate::id::{MountId, RootId, RuleId, RuleRevisionId, StepId, TargetId, VolumeId};
use crate::plan::{
    CleanupMode, PlanBuildError, PlanMode, WorktreePlanRequest, WorktreeTarget, build_worktree_plan,
};
use crate::quantity::Nanoseconds;
use crate::rule::RuleRef;

const SECOND: u64 = 1_000_000_000;

fn object(inode: u64) -> FileObjectEvidence {
    FileObjectEvidence {
        device: DeviceNumber::new(1),
        inode: InodeNumber::new(inode),
    }
}

fn rule() -> RuleRef {
    RuleRef {
        id: RuleId::new(WORKTREE_RULE_ID).unwrap(),
        revision: RuleRevisionId::new("r2").unwrap(),
    }
}

fn facts() -> WorktreeFacts {
    WorktreeFacts {
        locked: false,
        modules: false,
        staged_changes: WorktreeFact::Known(false),
        changed_files: WorktreeFact::Known(0),
        untracked_files: WorktreeFact::Known(WorktreeCount {
            count: 0,
            more: false,
        }),
        ignored_entries: WorktreeFact::Known(WorktreeCount {
            count: 1,
            more: false,
        }),
        unique_commits: WorktreeFact::Known(0),
        landed: WorktreeFact::Known(WorktreeLanded::Yes),
    }
}

/// The binding of the worktree `/Users/a/Code/feature` of the repository
/// `/Users/a/Code/repo`, with no work seen.
fn binding() -> WorktreeBinding {
    WorktreeBinding {
        record: path("/Users/a/Code/repo/.git/worktrees/feature"),
        record_object: object(30),
        directory: Some(WorktreeDirectory {
            path: path("/Users/a/Code/feature"),
            object: object(20),
            dot_git: object(21),
        }),
        head_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        branch: Some("feature".to_owned()),
        facts: facts(),
        verdict: WorktreeVerdict::NoWorkSeen,
        work: WorktreeWork {
            changed: Vec::new(),
            untracked: Vec::new(),
            ignored: vec![path("target")],
        },
        with_work: false,
    }
}

fn file(root: &str, root_inode: u64, entry: &str, inode: u64) -> FileBinding {
    FileBinding {
        root_id: RootId::new(format!("root_{root_inode}")).unwrap(),
        root_path: path(root),
        root_object: object(root_inode),
        relative_entry: path(entry),
        volume_id: VolumeId::new("volume_data").unwrap(),
        mount_id: MountId::new("mount_1").unwrap(),
        object_type: FileObjectType::Directory,
        owner: USER,
        object: Some(object(inode)),
        rule: Some(rule()),
        layout: Some("git-linked-worktree".to_owned()),
        charge: charge(0, 1),
        repositories: Vec::new(),
        hard_links: crate::rule::HardLinkPolicy::Refuse,
    }
}

fn directory_target() -> WorktreeTarget {
    WorktreeTarget {
        target_id: TargetId::new("target_directory").unwrap(),
        step_id: StepId::new("step_directory").unwrap(),
        binding: file("/Users/a/Code", 10, "feature", 20),
    }
}

fn record_target() -> WorktreeTarget {
    WorktreeTarget {
        target_id: TargetId::new("target_record").unwrap(),
        step_id: StepId::new("step_record").unwrap(),
        binding: file("/Users/a/Code/repo/.git/worktrees", 31, "feature", 30),
    }
}

fn request(worktree: &WorktreeBinding) -> WorktreePlanRequest<'_> {
    WorktreePlanRequest {
        worktree,
        directory: worktree.directory.as_ref().map(|_| directory_target()),
        record: record_target(),
        execution_deadline: Nanoseconds::new(300 * SECOND),
        verification_window: Nanoseconds::new(5 * SECOND),
    }
}

fn build(worktree: &WorktreeBinding) -> Result<Plan, PlanBuildError> {
    let fixture: Fixture = Fixture::new();
    build_worktree_plan(&fixture.context(), &request(worktree)).map(|outcome| {
        assert_eq!(outcome.mode, PlanMode::Cleanup(CleanupMode::Trash));
        outcome.plan.unwrap()
    })
}

#[test]
fn a_worktree_plan_moves_the_directory_then_the_record_with_the_binding_sealed() {
    let plan: Plan = build(&binding()).unwrap();
    assert_eq!(plan.schema_version, PLAN_SCHEMA_VERSION);
    assert_eq!(plan.worktree.as_ref(), Some(&binding()));
    let sequence: Vec<(&str, &ActionClass)> = plan
        .steps
        .iter()
        .map(|step| (step.target_id.as_str(), &step.action_class))
        .collect();
    assert_eq!(
        sequence,
        [
            ("target_directory", &ActionClass::MoveToTrash),
            ("target_record", &ActionClass::MoveToTrash),
        ]
    );
    // The digest covers the binding, and decoding checks it again.
    let json: String = serde_json::to_string(&plan).unwrap();
    assert_eq!(serde_json::from_str::<Plan>(&json).unwrap(), plan);
    let changed: String = json.replace(
        "0123456789abcdef0123456789abcdef01234567",
        "1123456789abcdef0123456789abcdef01234567",
    );
    assert!(serde_json::from_str::<Plan>(&changed).is_err());
}

#[test]
fn a_stored_plan_of_the_earlier_schema_version_is_refused() {
    let plan: Plan = build(&binding()).unwrap();
    let mut content: PlanContent = (*plan).clone();
    content.schema_version = 8;
    assert_eq!(Plan::seal(content).err(), Some(PlanError::SchemaVersion));
    // A JSON plan of version 8 has no worktree key, and its digest is not
    // checked before the version: it is not decoded.
    let mut value: serde_json::Value = serde_json::to_value(&plan).unwrap();
    value["content"]["schema_version"] = serde_json::json!(8);
    value["content"].as_object_mut().unwrap().remove("worktree");
    assert!(serde_json::from_value::<Plan>(value).is_err());
}

#[test]
fn a_worktree_with_no_directory_has_the_record_as_its_one_target() {
    let mut worktree: WorktreeBinding = binding();
    worktree.directory = None;
    // A worktree with no directory has no facts of a work tree.
    worktree.verdict = WorktreeVerdict::NotKnown;
    worktree.work.ignored.clear();
    let plan: Plan = build(&worktree).unwrap();
    assert_eq!(plan.targets.len(), 1);
    assert_eq!(plan.steps[0].target_id.as_str(), "target_record");
}

#[test]
fn the_seal_refuses_each_worktree_that_a_plan_cannot_have() {
    let refused = |change: &dyn Fn(&mut WorktreeBinding)| {
        let mut worktree: WorktreeBinding = binding();
        change(&mut worktree);
        build(&worktree).err()
    };
    let binding_error = Some(PlanBuildError::Plan(PlanError::Binding));
    // The verdict is not known.
    assert_eq!(
        refused(&|worktree| worktree.verdict = WorktreeVerdict::NotKnown),
        binding_error
    );
    // A commit that no branch has, or a fact of the commits that is not
    // known.
    assert_eq!(
        refused(&|worktree| worktree.facts.unique_commits = WorktreeFact::Known(1)),
        binding_error
    );
    assert_eq!(
        refused(&|worktree| {
            worktree.facts.unique_commits = WorktreeFact::Unknown("git_timeout".to_owned());
        }),
        binding_error
    );
    // A locked worktree, and a record with a `modules` directory.
    assert_eq!(
        refused(&|worktree| worktree.facts.locked = true),
        binding_error
    );
    assert_eq!(
        refused(&|worktree| worktree.facts.modules = true),
        binding_error
    );
    // A worktree with work and no explicit option.
    let with_work = |worktree: &mut WorktreeBinding| {
        worktree.verdict = WorktreeVerdict::HasWork;
        worktree.facts.untracked_files = WorktreeFact::Known(WorktreeCount {
            count: 1,
            more: false,
        });
        worktree.work.untracked = vec![path("notes.txt")];
    };
    assert_eq!(refused(&with_work), binding_error);
    // With the option, the plan is made.
    assert!(
        refused(&|worktree| {
            with_work(worktree);
            worktree.with_work = true;
        })
        .is_none()
    );
    // A list that passed its bound cannot be confirmed item by item.
    assert_eq!(
        refused(&|worktree| {
            with_work(worktree);
            worktree.with_work = true;
            worktree.facts.untracked_files = WorktreeFact::Known(WorktreeCount {
                count: 1,
                more: true,
            });
        }),
        binding_error
    );
    assert_eq!(
        refused(&|worktree| {
            with_work(worktree);
            worktree.with_work = true;
            worktree.facts.changed_files = WorktreeFact::Known(3);
        }),
        binding_error
    );
    // A commit that is not an object name.
    assert_eq!(
        refused(&|worktree| worktree.head_commit = "HEAD".to_owned()),
        binding_error
    );
}

#[test]
fn the_targets_must_be_the_directory_and_then_the_record_of_the_binding() {
    let fixture: Fixture = Fixture::new();
    let worktree: WorktreeBinding = binding();
    // The record first, then the directory.
    let mut swapped: WorktreePlanRequest<'_> = request(&worktree);
    swapped.directory = Some(record_target());
    swapped.record = directory_target();
    assert_eq!(
        build_worktree_plan(&fixture.context(), &swapped).err(),
        Some(PlanBuildError::Plan(PlanError::Binding))
    );
    // A directory target with another object.
    let mut replaced: WorktreePlanRequest<'_> = request(&worktree);
    if let Some(directory) = replaced.directory.as_mut() {
        directory.binding.object = Some(object(99));
    }
    assert_eq!(
        build_worktree_plan(&fixture.context(), &replaced).err(),
        Some(PlanBuildError::Plan(PlanError::Binding))
    );
    // A target of the rule with no worktree binding.
    let plan: Plan = build(&worktree).unwrap();
    let mut content: PlanContent = (*plan).clone();
    content.worktree = None;
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
    // A file target with no rule beside a worktree binding.
    let mut content: PlanContent = (*plan).clone();
    if let TargetBinding::File(file) = &mut content.targets[0].binding {
        file.rule = None;
        file.layout = None;
    }
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
}
