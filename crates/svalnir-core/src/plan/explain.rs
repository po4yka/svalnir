use serde::Serialize;

use super::apply::{BoundRevisions, bound_revisions};
use super::context::{PlanBatch, PlanOutcome, SizeEstimate, TargetPreview};
use super::mode::{CleanupMode, PlanMode, StopKind, mode_of};
use super::reason::Omission;
use crate::action::{
    ActionClass, FileObjectType, OwnerOperationBound, OwnerOperationKind, Plan, PlanTarget,
    ScopeMeasurement, TargetBinding, Validity, WorkCharge,
};
use crate::digest::ContentDigest;
use crate::file::LosslessPath;
use crate::id::{
    ApplicationInstanceId, MembershipSnapshotId, PlanId, ProcessGenerationId, RootId, TargetId,
    VolumeId,
};
use crate::policy::EvaluationClock;
use crate::process::{Pid, ProcessIdentity, Uid};
use crate::quantity::{Bytes, Nanoseconds};
use crate::rule::RuleRef;
use crate::time::{MonotonicNanos, WallTime};

pub const ESTIMATE_STATEMENT: &str = "Each size is an estimate from the time of the plan. An estimate is not a promise of \
     reclaimed capacity, and the admission charge is not a size.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Consequence {
    TrashNotReclaimed,
    RestoreToOriginal,
    PermanentNoUndo,
    EvictionNoUndo,
    GracefulExit,
    ForceAfterGrace,
    ImmediateForce,
    OwnerPruneNoUndo,
    OwnerClearNoUndo,
}

impl Consequence {
    pub const fn of(mode: PlanMode) -> Self {
        match mode {
            PlanMode::Cleanup(CleanupMode::Trash) => Self::TrashNotReclaimed,
            PlanMode::Cleanup(CleanupMode::Restore) => Self::RestoreToOriginal,
            PlanMode::Cleanup(CleanupMode::Permanent) => Self::PermanentNoUndo,
            PlanMode::Cleanup(CleanupMode::Evict) => Self::EvictionNoUndo,
            PlanMode::Stop(StopKind::Graceful) => Self::GracefulExit,
            PlanMode::Stop(StopKind::ForceAfterGrace) => Self::ForceAfterGrace,
            PlanMode::Stop(StopKind::ImmediateForce) => Self::ImmediateForce,
            PlanMode::Owner(OwnerOperationKind::Prune) => Self::OwnerPruneNoUndo,
            PlanMode::Owner(OwnerOperationKind::Clear) => Self::OwnerClearNoUndo,
        }
    }

    pub const fn statement(self) -> &'static str {
        match self {
            Self::RestoreToOriginal => {
                "Move the selected items back to their original paths. Existing entries are never replaced. This action does not free space."
            }
            Self::TrashNotReclaimed => {
                "The entries move to Trash. A move to Trash is not reclaimed capacity. Svalnir \
                 does not empty Trash and does not promise that an entry can be restored."
            }
            Self::PermanentNoUndo => {
                "The entries are removed permanently. Permanent removal has no undo."
            }
            Self::EvictionNoUndo => {
                "The rule removes the entries permanently. Permanent removal has no undo. The \
                 producer must make the data again."
            }
            Self::GracefulExit => {
                "The application gets a request to exit. It can decline the request or show a \
                 dialog. No force step follows."
            }
            Self::ForceAfterGrace => {
                "The application gets a request to exit. If it runs after the grace period, it \
                 is forced to exit. Data that is not saved can be lost."
            }
            Self::ImmediateForce => {
                "The application is forced to exit with no request to exit first. Data that is \
                 not saved can be lost."
            }
            Self::OwnerPruneNoUndo => {
                "The producer removes the data that it does not use. Permanent removal has no \
                 undo. The producer selects the data, so it can remove data that appeared after \
                 the plan."
            }
            Self::OwnerClearNoUndo => {
                "The producer removes its cache data, also data that a project uses now. \
                 Permanent removal has no undo. The next build downloads or makes the data again."
            }
        }
    }

    pub const fn is_irreversible(self) -> bool {
        !matches!(
            self,
            Self::TrashNotReclaimed | Self::RestoreToOriginal | Self::GracefulExit
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExpiryView {
    pub created_wall: WallTime,
    pub created_at: MonotonicNanos,
    pub expires_at: MonotonicNanos,
    pub lifetime: Option<Nanoseconds>,
    pub expired: bool,
    pub remaining: Option<Nanoseconds>,
}

impl ExpiryView {
    fn of(plan: &Plan, clock: &EvaluationClock) -> Self {
        let validity: &Validity = &plan.validity;
        let expired: bool = plan.is_expired(clock);
        Self {
            created_wall: validity.created_wall,
            created_at: validity.created_at,
            expires_at: validity.expires_at,
            lifetime: validity
                .expires_at
                .checked_duration_since(validity.created_at),
            expired,
            remaining: if expired {
                None
            } else {
                validity.expires_at.checked_duration_since(clock.now)
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberView {
    pub generation_id: ProcessGenerationId,
    pub pid: Pid,
    pub executable: Option<LosslessPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetExplanation {
    File {
        target_id: TargetId,
        path: Option<LosslessPath>,
        root_id: RootId,
        relative_entry: LosslessPath,
        #[serde(skip_serializing_if = "Option::is_none")]
        restore: Option<Box<crate::action::RestoreBinding>>,
        volume_id: VolumeId,
        object_type: FileObjectType,
        owner: Uid,
        has_object_evidence: bool,
        rule: Option<RuleRef>,
        admission_charge: WorkCharge,
        estimate: SizeEstimate,
    },
    Application {
        target_id: TargetId,
        instance_id: ApplicationInstanceId,
        membership: MembershipSnapshotId,
        members: Vec<MemberView>,
    },
    Process {
        target_id: TargetId,
        process: MemberView,
    },
    OwnerOperation {
        target_id: TargetId,
        root_id: RootId,
        root_path: LosslessPath,
        volume_id: VolumeId,
        owner: Uid,
        rule: RuleRef,
        operation: OwnerOperationKind,
        bound: OwnerOperationBound,
        executable: LosslessPath,
        arguments: Vec<String>,
        expected_effect: String,
        measured: ScopeMeasurement,
        admission_charge: WorkCharge,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub targets: usize,
    pub admission_charge: Option<WorkCharge>,
    pub estimated_logical_bytes: Option<Bytes>,
    pub estimated_reclaimable_bytes: Option<Bytes>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanSummary {
    pub plan_id: PlanId,
    pub digest: ContentDigest,
    pub action_classes: Vec<ActionClass>,
    pub revisions: BoundRevisions,
    pub expiry: ExpiryView,
    pub execution_deadline: Nanoseconds,
    pub grace: Option<Nanoseconds>,
    pub verification_window: Nanoseconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanExplanation {
    pub mode: PlanMode,
    pub consequence: Consequence,
    pub consequence_statement: &'static str,
    pub counts_as_reclaimed_capacity: bool,
    pub estimate_statement: &'static str,
    pub plan: Option<PlanSummary>,
    pub targets: Vec<TargetExplanation>,
    pub totals: Totals,
    pub batches: Vec<PlanBatch>,
    pub omitted: Vec<Omission>,
    pub preset: Option<String>,
}

fn target_explanation(
    target: &PlanTarget,
    preview: Option<&TargetPreview>,
    reclaims: bool,
) -> TargetExplanation {
    match &target.binding {
        TargetBinding::File(file) => TargetExplanation::File {
            target_id: target.target_id.clone(),
            path: preview.and_then(|preview| preview.path.clone()),
            root_id: file.root_id.clone(),
            relative_entry: file.relative_entry.clone(),
            restore: file.restore.clone(),
            volume_id: file.volume_id.clone(),
            object_type: file.object_type.clone(),
            owner: file.owner,
            has_object_evidence: file.object.is_some(),
            rule: file.rule.clone(),
            admission_charge: file.charge,
            estimate: {
                let mut estimate: SizeEstimate = preview.map_or_default(|preview| preview.estimate);
                if !reclaims {
                    estimate.estimated_reclaimable_bytes = None;
                }
                estimate
            },
        },
        TargetBinding::Application(application) => TargetExplanation::Application {
            target_id: target.target_id.clone(),
            instance_id: application.instance_id.clone(),
            membership: application.membership.clone(),
            members: application.members.iter().map(member_view).collect(),
        },
        TargetBinding::Process(binding) => TargetExplanation::Process {
            target_id: target.target_id.clone(),
            process: member_view(&binding.process),
        },
        TargetBinding::OwnerOperation(owner) => TargetExplanation::OwnerOperation {
            target_id: target.target_id.clone(),
            root_id: owner.root_id.clone(),
            root_path: owner.root_path.clone(),
            volume_id: owner.volume_id.clone(),
            owner: owner.owner,
            rule: owner.rule.clone(),
            operation: owner.operation,
            bound: owner.bound,
            executable: owner.executable.path.clone(),
            arguments: owner.arguments.clone(),
            expected_effect: owner.expected_effect.clone(),
            measured: owner.measured,
            admission_charge: owner.charge,
        },
    }
}

fn member_view(member: &ProcessIdentity) -> MemberView {
    MemberView {
        generation_id: member.generation_id.clone(),
        pid: member.pid,
        executable: member
            .executable
            .as_ref()
            .map(|executable| executable.path.clone()),
    }
}

fn sum_estimates(
    targets: &[TargetExplanation],
    part: impl Fn(&SizeEstimate) -> Option<Bytes>,
) -> Option<Bytes> {
    let mut sum: Option<Bytes> = None;
    for target in targets {
        let TargetExplanation::File { estimate, .. } = target else {
            return None;
        };
        let value: Bytes = part(estimate)?;
        sum = Some(match sum {
            Some(sum) => sum.checked_add(value)?,
            None => value,
        });
    }
    sum
}

pub fn explain(outcome: &PlanOutcome, clock: &EvaluationClock) -> PlanExplanation {
    let mode: PlanMode = outcome
        .plan
        .as_ref()
        .and_then(|plan| mode_of(plan))
        .unwrap_or(outcome.mode);
    let consequence: Consequence = Consequence::of(mode);
    let reclaims: bool = matches!(
        mode,
        PlanMode::Cleanup(CleanupMode::Permanent | CleanupMode::Evict) | PlanMode::Owner(_)
    );
    let preview_of = |target_id: &TargetId| {
        outcome
            .preview
            .targets
            .iter()
            .find(|preview| &preview.target_id == target_id)
    };
    let targets: Vec<TargetExplanation> = outcome.plan.as_ref().map_or_else(Vec::new, |plan| {
        plan.targets
            .iter()
            .map(|target| target_explanation(target, preview_of(&target.target_id), reclaims))
            .collect()
    });
    let summary: Option<PlanSummary> = outcome.plan.as_ref().map(|plan| {
        let mut action_classes: Vec<ActionClass> = Vec::new();
        for step in &plan.steps {
            if !action_classes.contains(&step.action_class) {
                action_classes.push(step.action_class.clone());
            }
        }
        PlanSummary {
            plan_id: plan.plan_id.clone(),
            digest: plan.digest().clone(),
            action_classes,
            revisions: bound_revisions(plan),
            expiry: ExpiryView::of(plan, clock),
            execution_deadline: plan.limits.execution_deadline,
            grace: plan.limits.grace,
            verification_window: plan.limits.verification_window,
        }
    });
    let totals: Totals = Totals {
        targets: targets.len(),
        admission_charge: outcome.plan.as_ref().and_then(|plan| plan.limits.work),
        estimated_logical_bytes: sum_estimates(&targets, |estimate| estimate.logical_bytes),
        estimated_reclaimable_bytes: if reclaims {
            sum_estimates(&targets, |estimate| estimate.estimated_reclaimable_bytes)
        } else {
            None
        },
    };
    PlanExplanation {
        mode,
        consequence,
        consequence_statement: consequence.statement(),
        counts_as_reclaimed_capacity: reclaims,
        estimate_statement: ESTIMATE_STATEMENT,
        plan: summary,
        targets,
        totals,
        batches: outcome.preview.batches.clone(),
        omitted: outcome
            .preview
            .omitted
            .iter()
            .cloned()
            .map(|mut omission| {
                if !reclaims {
                    omission.estimate.estimated_reclaimable_bytes = None;
                }
                omission
            })
            .collect(),
        preset: outcome.preview.preset.clone(),
    }
}
