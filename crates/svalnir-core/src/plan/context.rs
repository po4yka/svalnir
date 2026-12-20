use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::mode::PlanMode;
use super::reason::Omission;
use crate::action::{
    DuplicateBinding, ErrorFamily, ExecutorRole, PLAN_SCHEMA_VERSION, Plan, PlanContent, PlanError,
    PlanLimits, PlanTarget, PlannedStep, Principal, Trigger, UninstallBinding, Validity,
    WorkCharge, WorktreeBinding,
};
use crate::authority::{ActionGrantRef, AuthorityBinding};
use crate::config::{Protections, ValidatedConfig};
use crate::file::LosslessPath;
use crate::id::{PlanId, StepId, TargetId};
use crate::policy::EvaluationClock;
use crate::quantity::{Bytes, Nanoseconds};
use crate::rule::RuleRefusal;
use crate::time::{MonotonicNanos, WallTime};

pub fn manual_plan_lifetime(config: &ValidatedConfig) -> Option<Nanoseconds> {
    Nanoseconds::try_from(config.agent().manual_plan_ttl).ok()
}

#[derive(Debug, Clone)]
pub struct PlanContext<'a> {
    pub plan_id: PlanId,
    pub principal: Principal,
    pub authority: AuthorityBinding,
    pub clock: &'a EvaluationClock,
    pub created_wall: WallTime,
    pub lifetime: Nanoseconds,
    pub protections: &'a Protections,
    pub home_directory: Option<&'a LosslessPath>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PlanBuildError {
    #[error("the selection has {count} entries; the limit is {limit}")]
    TooManyEntries { count: usize, limit: usize },
    #[error("two entries have the same target identity or step identity")]
    DuplicateIdentity,
    #[error("two entries of one root identity have different root paths or root objects")]
    RootPath,
    #[error("the evict mode has no exact rule revision: {0}")]
    Rule(#[source] RuleRefusal),
    #[error("the rule revision needs an executor that a manual plan does not have")]
    UnsupportedExecutor,
    #[error("the authority of the plan does not agree with a manual plan of the user executor")]
    Authority,
    #[error("the protection context is for a different principal")]
    Principal,
    #[error("the lifetime of the plan is zero or its expiry overflows")]
    Lifetime,
    #[error("a duration of the plan is zero or does not fit its bound")]
    Limits,
    #[error("the selected tree changed or cannot be verified against the scan")]
    ScanChanged,
    #[error("the plan content was rejected: {0}")]
    Plan(#[source] PlanError),
}

impl PlanBuildError {
    pub const fn family(&self) -> ErrorFamily {
        match self {
            Self::ScanChanged => ErrorFamily::Evidence,
            Self::DuplicateIdentity | Self::RootPath | Self::Plan(_) => ErrorFamily::Request,
            Self::Rule(_) | Self::UnsupportedExecutor => ErrorFamily::Eligibility,
            Self::Authority | Self::Principal => ErrorFamily::Authority,
            Self::TooManyEntries { .. } | Self::Lifetime | Self::Limits => ErrorFamily::Limits,
        }
    }
}

impl PlanContext<'_> {
    pub(super) fn validity(&self) -> Result<Validity, PlanBuildError> {
        if self.lifetime == Nanoseconds::ZERO {
            return Err(PlanBuildError::Lifetime);
        }
        let created_at: MonotonicNanos = self.clock.now;
        let expires_at: MonotonicNanos = created_at
            .checked_add(self.lifetime)
            .ok_or(PlanBuildError::Lifetime)?;
        Ok(Validity {
            clock_domain: self.clock.clock_domain.clone(),
            boot_id: self.clock.boot_id.clone(),
            created_at,
            expires_at,
            created_wall: self.created_wall,
        })
    }

    pub(super) fn canonical_authority(&self) -> Result<AuthorityBinding, PlanBuildError> {
        if self.authority.privilege_grant.is_some() {
            return Err(PlanBuildError::Authority);
        }
        let mut grants: Vec<ActionGrantRef> = self.authority.action_grants.clone();
        grants.sort();
        grants.dedup();
        let has_two_generations: bool = grants
            .windows(2)
            .any(|pair| matches!(pair, [left, right] if left.grant_id == right.grant_id));
        if has_two_generations {
            return Err(PlanBuildError::Authority);
        }
        Ok(AuthorityBinding {
            policy_revision: self.authority.policy_revision.clone(),
            action_grants: grants,
            privilege_grant: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomaticSeal {
    pub trigger: Trigger,
    pub action_grants: Vec<ActionGrantRef>,
}

pub(super) struct PlanParts {
    pub(super) targets: Vec<PlanTarget>,
    pub(super) steps: Vec<PlannedStep>,
    pub(super) limits: PlanLimits,
}

impl PlanContext<'_> {
    pub(super) fn seal(&self, parts: PlanParts) -> Result<Plan, PlanBuildError> {
        self.seal_content(parts, None, None, None, None)
    }

    pub(super) fn seal_automatic(
        &self,
        parts: PlanParts,
        automatic: Option<&AutomaticSeal>,
    ) -> Result<Plan, PlanBuildError> {
        self.seal_content(parts, None, None, None, automatic)
    }

    pub(super) fn seal_with_uninstall(
        &self,
        parts: PlanParts,
        uninstall: UninstallBinding,
    ) -> Result<Plan, PlanBuildError> {
        self.seal_content(parts, None, None, Some(uninstall), None)
    }

    pub(super) fn seal_with_worktree(
        &self,
        parts: PlanParts,
        worktree: WorktreeBinding,
    ) -> Result<Plan, PlanBuildError> {
        self.seal_content(parts, Some(worktree), None, None, None)
    }

    pub(super) fn seal_with_duplicates(
        &self,
        parts: PlanParts,
        duplicates: DuplicateBinding,
    ) -> Result<Plan, PlanBuildError> {
        self.seal_content(parts, None, Some(duplicates), None, None)
    }

    fn seal_content(
        &self,
        parts: PlanParts,
        worktree: Option<WorktreeBinding>,
        duplicates: Option<DuplicateBinding>,
        uninstall: Option<UninstallBinding>,
        automatic: Option<&AutomaticSeal>,
    ) -> Result<Plan, PlanBuildError> {
        let mut authority: AuthorityBinding = self.canonical_authority()?;
        if let Some(automatic) = automatic {
            authority.action_grants.clone_from(&automatic.action_grants);
        }
        let record: PlanContent = PlanContent {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: self.plan_id.clone(),
            principal: self.principal.clone(),
            trigger: automatic.map_or_else(Trigger::manual, |automatic| automatic.trigger.clone()),
            authority,
            executor: ExecutorRole::User,
            targets: parts.targets,
            steps: parts.steps,
            limits: parts.limits,
            validity: self.validity()?,
            worktree,
            duplicates,
            uninstall,
        };
        Plan::seal(record).map_err(PlanBuildError::Plan)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SizeEstimate {
    pub logical_bytes: Option<Bytes>,
    pub allocated_bytes: Option<Bytes>,
    pub estimated_reclaimable_bytes: Option<Bytes>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetPreview {
    pub target_id: TargetId,
    pub path: Option<LosslessPath>,
    pub estimate: SizeEstimate,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlanBatch {
    pub steps: Vec<StepId>,
    pub charge: WorkCharge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanPreview {
    pub targets: Vec<TargetPreview>,
    pub batches: Vec<PlanBatch>,
    pub omitted: Vec<Omission>,
    pub preset: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanOutcome {
    pub mode: PlanMode,
    pub plan: Option<Plan>,
    pub preview: PlanPreview,
}
