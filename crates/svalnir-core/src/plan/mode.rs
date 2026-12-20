use serde::{Deserialize, Serialize};

use crate::action::{ActionClass, Escalation, OwnerOperationKind, PlanContent, TargetBinding};
use crate::rule::RuleMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupMode {
    Trash,
    Permanent,
    Evict,
    Restore,
}

impl CleanupMode {
    pub const ALL: [Self; 4] = [Self::Trash, Self::Permanent, Self::Evict, Self::Restore];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trash => "trash",
            Self::Permanent => "permanent",
            Self::Evict => "evict",
            Self::Restore => "restore",
        }
    }

    pub fn from_text(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.as_str() == text)
    }

    pub const fn action_class(self) -> ActionClass {
        match self {
            Self::Trash => ActionClass::MoveToTrash,
            Self::Restore => ActionClass::RestoreFromTrash,
            Self::Permanent => ActionClass::DeleteSelectedFiles,
            Self::Evict => ActionClass::EvictRegenerableData,
        }
    }

    pub const fn rule_mode(self) -> Option<RuleMode> {
        match self {
            Self::Trash | Self::Permanent | Self::Restore => None,
            Self::Evict => Some(RuleMode::ManualEviction),
        }
    }
}

impl std::fmt::Display for CleanupMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopKind {
    Graceful,
    ForceAfterGrace,
    ImmediateForce,
}

impl StopKind {
    pub const fn escalation(self) -> Escalation {
        match self {
            Self::Graceful => Escalation::None,
            Self::ForceAfterGrace => Escalation::ForceAfterGrace,
            Self::ImmediateForce => Escalation::ImmediateForce,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "mode", rename_all = "snake_case")]
pub enum PlanMode {
    Cleanup(CleanupMode),
    Stop(StopKind),
    Owner(OwnerOperationKind),
}

pub fn mode_of(plan: &PlanContent) -> Option<PlanMode> {
    let first: &ActionClass = &plan.steps.first()?.action_class;
    if first.is_filesystem() {
        if plan.steps.iter().any(|step| &step.action_class != first) {
            return None;
        }
        let mode: CleanupMode = match first {
            ActionClass::MoveToTrash => CleanupMode::Trash,
            ActionClass::RestoreFromTrash => CleanupMode::Restore,
            ActionClass::DeleteSelectedFiles => CleanupMode::Permanent,
            ActionClass::EvictRegenerableData => CleanupMode::Evict,
            ActionClass::RunOwnerOperation => return owner_mode(plan),
            _ => return None,
        };
        return Some(PlanMode::Cleanup(mode));
    }
    if !plan
        .steps
        .iter()
        .all(|step| step.action_class.is_application_intervention())
    {
        return None;
    }
    let kind: StopKind = match plan.limits.escalation {
        Escalation::None => StopKind::Graceful,
        Escalation::ForceAfterGrace => StopKind::ForceAfterGrace,
        Escalation::ImmediateForce => StopKind::ImmediateForce,
        Escalation::Unrecognized(_) => return None,
    };
    let has = |class: &ActionClass| plan.steps.iter().any(|step| &step.action_class == class);
    let has_graceful: bool = has(&ActionClass::RequestApplicationExit);
    let has_force: bool = has(&ActionClass::ForceApplicationExit);
    let steps_agree: bool = match kind {
        StopKind::Graceful => has_graceful && !has_force,
        StopKind::ForceAfterGrace => has_graceful && has_force,
        StopKind::ImmediateForce => !has_graceful && has_force,
    };
    steps_agree.then_some(PlanMode::Stop(kind))
}

fn owner_mode(plan: &PlanContent) -> Option<PlanMode> {
    let mut kind: Option<OwnerOperationKind> = None;
    for target in &plan.targets {
        let TargetBinding::OwnerOperation(owner) = &target.binding else {
            return None;
        };
        if kind.is_some_and(|first| first != owner.operation) {
            return None;
        }
        kind = Some(owner.operation);
    }
    kind.map(PlanMode::Owner)
}
