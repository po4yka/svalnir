use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum DecisionReason {
    ActionNotGranted,
    HardProtected,
    UserExcluded,
    MetricUnavailable,
    MetricStale,
    TriggerNotSustained,
    TriggerCleared,
    RuleNotReady,
    RuleVersionUnapproved,
    CooldownActive,
    BudgetExhausted,
    UnknownPriorOutcome,
    JournalUnavailable,
    TargetNotEligible,
}

impl DecisionReason {
    pub const ALL: &'static [Self] = &[
        Self::ActionNotGranted,
        Self::HardProtected,
        Self::UserExcluded,
        Self::MetricUnavailable,
        Self::MetricStale,
        Self::TriggerNotSustained,
        Self::TriggerCleared,
        Self::RuleNotReady,
        Self::RuleVersionUnapproved,
        Self::CooldownActive,
        Self::BudgetExhausted,
        Self::UnknownPriorOutcome,
        Self::JournalUnavailable,
        Self::TargetNotEligible,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActionNotGranted => "ACTION_NOT_GRANTED",
            Self::HardProtected => "HARD_PROTECTED",
            Self::UserExcluded => "USER_EXCLUDED",
            Self::MetricUnavailable => "METRIC_UNAVAILABLE",
            Self::MetricStale => "METRIC_STALE",
            Self::TriggerNotSustained => "TRIGGER_NOT_SUSTAINED",
            Self::TriggerCleared => "TRIGGER_CLEARED",
            Self::RuleNotReady => "RULE_NOT_READY",
            Self::RuleVersionUnapproved => "RULE_VERSION_UNAPPROVED",
            Self::CooldownActive => "COOLDOWN_ACTIVE",
            Self::BudgetExhausted => "BUDGET_EXHAUSTED",
            Self::UnknownPriorOutcome => "UNKNOWN_PRIOR_OUTCOME",
            Self::JournalUnavailable => "JOURNAL_UNAVAILABLE",
            Self::TargetNotEligible => "TARGET_NOT_ELIGIBLE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReasonDetail {
    GuardDisabled,
    ObserveProfile,
    GrantNotAssumed,
    RuleNotApproved,
    GroupNotEligible,
    OtherUser,
    VolumeNotSelected,
    NoEligibleCandidate,
    TargetActive,

    ProductProtection,
    ProtectedDataClass,

    ProtectedBundleId,
    ProtectedExecutablePath,
    ForegroundProtected,
    ExcludedPath,

    ObservationMissing,
    ObservationUnavailable,
    ObservationUnrecognized,
    UnitMismatch,
    MetricMismatch,
    ScopeMismatch,
    CoverageIncomplete,
    ClockMismatch,
    SampleFromFuture,
    SampleTooOld,
    SampleBeforeDiscontinuity,
    PathNotCanonical,
    CorroborationMissing,
    SelectorUnresolved,
    SelectorAmbiguous,
    CapacityDomainUnverified,
    MembershipUnverified,
    MembersInconsistent,
    MembershipTooLarge,
    ForegroundUnknown,
    ApplicationListStale,
    ApplicationListCut,
    ExecutableUnknown,
    HomeDirectoryUnknown,
    ProtectionUnknown,
    OwnerUnknown,
    ActivityUnknown,
    WorkChargeUnknown,
    NoItems,
    RuleCeilingNotEvaluated,
    AmbiguousInstances,
    InventoryIncomplete,

    WindowNotQualified,
    PredicateNotTrue,
    EpisodeHeld,
    RecoveryInProgress,

    RuleNotReady,
    RuleVersionUnapproved,

    PassCooldown,
    NoEffectBackoff,
    ApplicationCooldown,
    CooldownClockUnknown,
    OperationOutstanding,

    BatchFull,
    ExceedsBatchLimit,
    ExceedsPassLimit,
    ExceedsRuleLimit,
    ExceedsIncidentLimit,
    PassCountExhausted,
    ApplicationSlotsExhausted,

    SessionNotIdle,
    SessionAgentProcess,
    SessionUnknown,
    SessionProcessInInstance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Explanation {
    pub reason: DecisionReason,
    pub detail: ReasonDetail,
}

impl Explanation {
    pub const fn new(reason: DecisionReason, detail: ReasonDetail) -> Self {
        Self { reason, detail }
    }
}

pub(super) fn push_reason(reasons: &mut Vec<Explanation>, explanation: Explanation) {
    if !reasons.contains(&explanation) {
        reasons.push(explanation);
    }
}
