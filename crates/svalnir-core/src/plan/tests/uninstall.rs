//! Tests of the uninstall plan of one application
//! (`docs/ACTION_CONTRACTS.md` section 7, "Uninstall plan of one
//! application"): the sequence of the targets, the sealed binding, and
//! each refusal of the seal.

use super::{Fixture, USER, charge, path};
use crate::action::{
    ActionClass, FileBinding, FileObjectType, PLAN_SCHEMA_VERSION, Plan, PlanContent, PlanError,
    UninstallBinding,
};
use crate::file::{DeviceNumber, FileObjectEvidence, InodeNumber};
use crate::id::{MountId, RootId, StepId, TargetId, VolumeId};
use crate::plan::{
    PlanBuildError, SizeEstimate, UninstallPlanRequest, UninstallTarget, build_uninstall_plan,
};
use crate::quantity::{Bytes, Nanoseconds};

const SECOND: u64 = 1_000_000_000;

fn object(inode: u64) -> FileObjectEvidence {
    FileObjectEvidence {
        device: DeviceNumber::new(1),
        inode: InodeNumber::new(inode),
    }
}

fn binding() -> UninstallBinding {
    UninstallBinding {
        bundle: path("/Applications/Example.app"),
        identifier: "com.example.App".to_owned(),
        bundle_object: object(20),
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
        rule: None,
        layout: None,
        charge: charge(0, 1),
        repositories: Vec::new(),
        hard_links: crate::rule::HardLinkPolicy::Refuse,
    }
}

fn target(name: &str, binding: FileBinding) -> UninstallTarget {
    UninstallTarget {
        target_id: TargetId::new(format!("target_{name}")).unwrap(),
        step_id: StepId::new(format!("step_{name}")).unwrap(),
        binding,
        estimate: SizeEstimate {
            logical_bytes: Some(Bytes::new(10)),
            allocated_bytes: Some(Bytes::new(4096)),
            estimated_reclaimable_bytes: Some(Bytes::new(4096)),
        },
    }
}

fn targets() -> Vec<UninstallTarget> {
    vec![
        target("bundle", file("/Applications", 10, "Example.app", 20)),
        target(
            "caches",
            file("/Users/a/Library/Caches", 11, "com.example.App", 21),
        ),
    ]
}

fn build(
    uninstall: &UninstallBinding,
    targets: Vec<UninstallTarget>,
) -> Result<Plan, PlanBuildError> {
    let fixture: Fixture = Fixture::new();
    build_uninstall_plan(
        &fixture.context(),
        &UninstallPlanRequest {
            uninstall,
            targets,
            execution_deadline: Nanoseconds::new(300 * SECOND),
            verification_window: Nanoseconds::new(5 * SECOND),
        },
    )
    .map(|outcome| {
        assert!(
            outcome
                .preview
                .targets
                .iter()
                .all(|preview| preview.estimate.estimated_reclaimable_bytes.is_none())
        );
        outcome.plan.unwrap()
    })
}

#[test]
fn the_bundle_is_the_first_target_and_the_binding_is_sealed() {
    let plan: Plan = build(&binding(), targets()).unwrap();
    assert_eq!(plan.schema_version, PLAN_SCHEMA_VERSION);
    assert_eq!(plan.uninstall.as_ref(), Some(&binding()));
    assert!(plan.worktree.is_none());
    assert!(
        plan.steps
            .iter()
            .all(|step| step.action_class == ActionClass::MoveToTrash)
    );
    assert_eq!(plan.steps[0].target_id.as_str(), "target_bundle");
    let json: String = serde_json::to_string(&plan).unwrap();
    assert_eq!(serde_json::from_str::<Plan>(&json).unwrap(), plan);
    // The digest covers the binding.
    let changed: String = json.replace("com.example.App\"", "com.example.Other\"");
    assert!(serde_json::from_str::<Plan>(&changed).is_err());
}

#[test]
fn a_plan_whose_first_target_is_not_the_bundle_is_refused() {
    let mut reversed: Vec<UninstallTarget> = targets();
    reversed.reverse();
    assert_eq!(
        build(&binding(), reversed).err(),
        Some(PlanBuildError::Plan(PlanError::Binding))
    );
    // A bundle that was replaced: the sealed object differs.
    let mut replaced: UninstallBinding = binding();
    replaced.bundle_object = object(99);
    assert_eq!(
        build(&replaced, targets()).err(),
        Some(PlanBuildError::Plan(PlanError::Binding))
    );
    // An identifier that is not one name.
    let mut invalid: UninstallBinding = binding();
    invalid.identifier = "../x".to_owned();
    assert_eq!(
        build(&invalid, targets()).err(),
        Some(PlanBuildError::Plan(PlanError::Binding))
    );
    assert_eq!(
        build(&binding(), Vec::new()).err(),
        Some(PlanBuildError::Limits)
    );
}

#[test]
fn an_uninstall_plan_has_no_rule_target_and_no_worktree() {
    let mut with_rule: Vec<UninstallTarget> = targets();
    with_rule[1].binding.rule = Some(crate::rule::RuleRef {
        id: crate::id::RuleId::new("application.cache-inventory").unwrap(),
        revision: crate::id::RuleRevisionId::new("r1").unwrap(),
    });
    assert_eq!(
        build(&binding(), with_rule).err(),
        Some(PlanBuildError::Plan(PlanError::Binding))
    );
}

#[test]
fn a_stored_plan_of_the_earlier_schema_version_is_refused() {
    let plan: Plan = build(&binding(), targets()).unwrap();
    let mut content: PlanContent = (*plan).clone();
    content.schema_version = 10;
    assert_eq!(Plan::seal(content).err(), Some(PlanError::SchemaVersion));
    let mut value: serde_json::Value = serde_json::to_value(&plan).unwrap();
    value["content"]["schema_version"] = serde_json::json!(10);
    value["content"]
        .as_object_mut()
        .unwrap()
        .remove("uninstall");
    assert!(serde_json::from_value::<Plan>(value).is_err());
}

/// A review finding: the plan is never for a coding agent, also when a
/// stored plan names one.
#[test]
fn a_plan_of_a_coding_agent_is_refused() {
    let plan: Plan = build(&binding(), targets()).unwrap();
    let mut content: PlanContent = (*plan).clone();
    content.principal.role = crate::action::ClientRole::CodingAgent;
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
    // The first target must be the target of the first step.
    let mut content: PlanContent = (*plan).clone();
    content.targets.reverse();
    assert_eq!(Plan::seal(content).err(), Some(PlanError::Binding));
}
