use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::mode::{PlanMode, mode_of};
use crate::action::{ErrorFamily, Plan, PlanApproval, PlanContent, TargetBinding};
use crate::authority::{ActionGrantRef, AuthorityBinding, PrivilegeGrantRef};
use crate::id::{ActionGrantId, PolicyRevisionId};
use crate::policy::EvaluationClock;
use crate::rule::RuleRef;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ApprovalMismatch {
    #[error("the approval names a different plan")]
    PlanId,
    #[error("the approval names a different digest")]
    Digest,
    #[error("the approval is for a different mode")]
    Mode,
}

impl ApprovalMismatch {
    pub const fn family(&self) -> ErrorFamily {
        ErrorFamily::Authority
    }
}

pub fn check_approval(
    plan: &Plan,
    approval: &PlanApproval,
    mode: PlanMode,
) -> Result<(), ApprovalMismatch> {
    if approval.plan_id != plan.plan_id {
        return Err(ApprovalMismatch::PlanId);
    }
    if &approval.digest != plan.digest() || !plan.is_bound_by(approval) {
        return Err(ApprovalMismatch::Digest);
    }
    if mode_of(plan) != Some(mode) {
        return Err(ApprovalMismatch::Mode);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ExpiryCause {
    #[error("the plan is expired")]
    Expired,
    #[error("the clock of the check is in a different clock domain or boot")]
    ClockNotComparable,
    #[error("the time of the check is before the time at which the plan was built")]
    BeforeCreation,
}

impl ExpiryCause {
    pub const fn family(&self) -> ErrorFamily {
        ErrorFamily::Limits
    }
}

pub fn check_expiry(plan: &Plan, clock: &EvaluationClock) -> Result<(), ExpiryCause> {
    if !plan.is_expired(clock) {
        return Ok(());
    }
    let validity = &plan.validity;
    if clock.clock_domain != validity.clock_domain || clock.boot_id != validity.boot_id {
        Err(ExpiryCause::ClockNotComparable)
    } else if clock.now < validity.created_at {
        Err(ExpiryCause::BeforeCreation)
    } else {
        Err(ExpiryCause::Expired)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BoundRevisions {
    pub authority: AuthorityBinding,
    pub rules: Vec<RuleRef>,
}

pub fn bound_revisions(plan: &PlanContent) -> BoundRevisions {
    let mut rules: Vec<RuleRef> = plan
        .targets
        .iter()
        .filter_map(|target| match &target.binding {
            TargetBinding::File(file) => file.rule.clone(),
            TargetBinding::OwnerOperation(owner) => Some(owner.rule.clone()),
            TargetBinding::Application(_) | TargetBinding::Process(_) => None,
        })
        .collect();
    rules.sort();
    rules.dedup();
    BoundRevisions {
        authority: plan.authority.clone(),
        rules,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CurrentRevisions<'a> {
    pub policy_revision: &'a PolicyRevisionId,
    pub action_grants: &'a [ActionGrantRef],
    pub privilege_grant: Option<&'a PrivilegeGrantRef>,
    pub rules: &'a [RuleRef],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RevisionChange {
    #[error("the effective policy revision is not the one of the plan")]
    PolicyRevision,
    #[error("the action grant {0} is not in effect with the generation of the plan")]
    ActionGrant(ActionGrantId),
    #[error("the privilege grant is not in effect with the generation of the plan")]
    PrivilegeGrant,
    #[error("the rule revision {} {} is not registered for the mode", .0.id, .0.revision)]
    Rule(RuleRef),
}

impl RevisionChange {
    pub const fn family(&self) -> ErrorFamily {
        match self {
            Self::PolicyRevision | Self::ActionGrant(_) | Self::PrivilegeGrant => {
                ErrorFamily::Authority
            }
            Self::Rule(_) => ErrorFamily::Eligibility,
        }
    }
}

pub fn check_revisions(
    plan: &PlanContent,
    current: &CurrentRevisions<'_>,
) -> Result<(), RevisionChange> {
    let bound: BoundRevisions = bound_revisions(plan);
    if &bound.authority.policy_revision != current.policy_revision {
        return Err(RevisionChange::PolicyRevision);
    }
    for grant in &bound.authority.action_grants {
        if !current.action_grants.contains(grant) {
            return Err(RevisionChange::ActionGrant(grant.grant_id.clone()));
        }
    }
    if let Some(grant) = &bound.authority.privilege_grant
        && current.privilege_grant != Some(grant)
    {
        return Err(RevisionChange::PrivilegeGrant);
    }
    for rule in bound.rules {
        if !current.rules.contains(&rule) {
            return Err(RevisionChange::Rule(rule));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApplyRefusal {
    #[error(transparent)]
    Approval(#[from] ApprovalMismatch),
    #[error(transparent)]
    Expiry(#[from] ExpiryCause),
    #[error(transparent)]
    Revision(#[from] RevisionChange),
}

impl ApplyRefusal {
    pub const fn family(&self) -> ErrorFamily {
        match self {
            Self::Approval(mismatch) => mismatch.family(),
            Self::Expiry(cause) => cause.family(),
            Self::Revision(change) => change.family(),
        }
    }
}

pub fn check_apply(
    plan: &Plan,
    approval: &PlanApproval,
    mode: PlanMode,
    clock: &EvaluationClock,
    current: &CurrentRevisions<'_>,
) -> Result<(), ApplyRefusal> {
    check_approval(plan, approval, mode)?;
    check_expiry(plan, clock)?;
    check_revisions(plan, current)?;
    Ok(())
}
