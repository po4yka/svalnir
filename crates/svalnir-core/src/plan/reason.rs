use serde::{Deserialize, Serialize};

use super::context::SizeEstimate;
use crate::action::{ErrorFamily, WorkCharge};
use crate::file::LosslessPath;
use crate::id::TargetId;
use crate::rule::EligibilityPredicate;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[non_exhaustive]
pub enum OmissionReason {
    HardProtected,
    ExcludedPath,
    ProtectedBundleId,
    ProtectedExecutablePath,
    OtherUser,
    ObjectTypeNotSupported,
    NotInPreset,
    RuleNotSelected,
    LayoutNotSupported,
    ModeNotValidated,
    RuleExclusion,
    EligibilityNotSatisfied { predicate: EligibilityPredicate },
    MembershipNotVerified,
    ApplicationRequestUnavailable,
    NoItems,
    OverlapsSelectedEntry,
    HomeDirectoryUnknown,
    PathNotCanonical,
    ProtectionUnknown,
    OwnerUnknown,
    LinkCountUnknown,
    ExecutableUnknown,
    EligibilityUnknown { predicate: EligibilityPredicate },
    WorkChargeUnknown,
    ExceedsCandidateCeiling,
    ExceedsBatchLimit,
    ExceedsPlanLimit,
}

impl OmissionReason {
    pub const fn family(&self) -> ErrorFamily {
        match self {
            Self::HardProtected
            | Self::ExcludedPath
            | Self::ProtectedBundleId
            | Self::ProtectedExecutablePath
            | Self::OtherUser
            | Self::ObjectTypeNotSupported
            | Self::NotInPreset
            | Self::RuleNotSelected
            | Self::LayoutNotSupported
            | Self::ModeNotValidated
            | Self::RuleExclusion
            | Self::EligibilityNotSatisfied { .. }
            | Self::ApplicationRequestUnavailable
            | Self::NoItems
            | Self::OverlapsSelectedEntry => ErrorFamily::Eligibility,
            Self::MembershipNotVerified
            | Self::HomeDirectoryUnknown
            | Self::PathNotCanonical
            | Self::ProtectionUnknown
            | Self::OwnerUnknown
            | Self::LinkCountUnknown
            | Self::ExecutableUnknown
            | Self::EligibilityUnknown { .. }
            | Self::WorkChargeUnknown => ErrorFamily::Evidence,
            Self::ExceedsCandidateCeiling | Self::ExceedsBatchLimit | Self::ExceedsPlanLimit => {
                ErrorFamily::Limits
            }
        }
    }
}

pub(super) fn push_reason(reasons: &mut Vec<OmissionReason>, reason: OmissionReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Omission {
    pub target_id: TargetId,
    pub path: Option<LosslessPath>,
    pub reasons: Vec<OmissionReason>,
    pub charge: Option<WorkCharge>,
    pub estimate: SizeEstimate,
}
