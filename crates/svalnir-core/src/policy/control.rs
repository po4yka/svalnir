use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::evidence::EvaluationClock;
use super::reason::{DecisionReason, Explanation, ReasonDetail};
use crate::config::{ConfigPath, PathBase, Profile, ValidatedConfig};
use crate::file::LosslessPath;
use crate::id::{BootId, ClockDomainId};
use crate::process::Uid;
use crate::quantity::Nanoseconds;
use crate::time::MonotonicNanos;

pub const MAX_VOLUMES: usize = 256;
pub const MAX_CLEANUP_CANDIDATES: usize = 4096;
pub const MAX_APPLICATION_CANDIDATES: usize = 4096;
pub const MAX_CANDIDATE_PROCESSES: usize = 1024;
pub const MAX_CORROBORATING: usize = 64;
pub const MAX_COOLDOWNS: usize = 4096;
pub const MAX_REVISION_LABEL_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PolicyInputError {
    #[error("the input has {count} {list}; the limit is {limit}")]
    TooManyEntries {
        list: &'static str,
        count: usize,
        limit: usize,
    },
    #[error("the revision label is empty, is longer than 256 bytes, or has a control character")]
    InvalidRevisionLabel,
    #[error("the input has a repeated entry in {list}")]
    DuplicateEntry { list: &'static str },
}

pub(super) const fn check_count(
    list: &'static str,
    count: usize,
    limit: usize,
) -> Result<(), PolicyInputError> {
    if count > limit {
        return Err(PolicyInputError::TooManyEntries { list, count, limit });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PolicyId {
    DiskGuard,
    MemoryGuard,
}

impl PolicyId {
    pub const ALL: &'static [Self] = &[Self::DiskGuard, Self::MemoryGuard];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiskGuard => "disk-guard",
            Self::MemoryGuard => "memory-guard",
        }
    }

    pub fn from_text(text: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|policy| policy.as_str() == text)
    }
}

impl std::fmt::Display for PolicyId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantBasis {
    Recorded,
    Hypothetical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct AssumedGrants {
    pub basis: GrantBasis,
    pub evict_regenerable_data: bool,
    pub request_application_exit: bool,
    pub force_application_exit: bool,
}

impl AssumedGrants {
    pub const fn none(basis: GrantBasis) -> Self {
        Self {
            basis,
            evict_regenerable_data: false,
            request_application_exit: false,
            force_application_exit: false,
        }
    }

    pub const fn hypothetical_all() -> Self {
        Self {
            basis: GrantBasis::Hypothetical,
            evict_regenerable_data: true,
            request_application_exit: true,
            force_application_exit: true,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EvaluationContext<'a> {
    pub config: &'a ValidatedConfig,
    pub clock: &'a EvaluationClock,
    pub grants: AssumedGrants,
    pub principal: Uid,
    pub home_directory: Option<&'a LosslessPath>,
}

impl EvaluationContext<'_> {
    pub(super) fn authority_reasons(&self, enabled: bool, granted: bool) -> Vec<Explanation> {
        let mut reasons: Vec<Explanation> = Vec::new();
        if !granted {
            reasons.push(Explanation::new(
                DecisionReason::ActionNotGranted,
                ReasonDetail::GrantNotAssumed,
            ));
        }
        if !enabled {
            reasons.push(Explanation::new(
                DecisionReason::ActionNotGranted,
                ReasonDetail::GuardDisabled,
            ));
        }
        if self.config.agent().profile == Profile::Observe {
            reasons.push(Explanation::new(
                DecisionReason::ActionNotGranted,
                ReasonDetail::ObserveProfile,
            ));
        }
        reasons
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TriggerState {
    Normal,
    Advisory,
    Qualifying,
    Ready,
    Acting,
    Recovering,
    Held,
    Cooldown,
    Exhausted,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControllerSummary {
    Normal,
    Warning,
    Acting,
    Recovering,
    Degraded,
}

pub fn controller_summary(
    states: &[TriggerState],
    intervention_permitted: bool,
) -> ControllerSummary {
    let mut summary: ControllerSummary = ControllerSummary::Normal;
    for state in states {
        let one: ControllerSummary = match state {
            TriggerState::Normal => ControllerSummary::Normal,
            TriggerState::Advisory
            | TriggerState::Qualifying
            | TriggerState::Held
            | TriggerState::Exhausted => ControllerSummary::Warning,
            TriggerState::Ready | TriggerState::Acting | TriggerState::Cooldown => {
                if intervention_permitted {
                    ControllerSummary::Acting
                } else {
                    ControllerSummary::Warning
                }
            }
            TriggerState::Recovering => ControllerSummary::Recovering,
            TriggerState::Blocked => ControllerSummary::Degraded,
        };
        summary = severity_max(summary, one);
    }
    summary
}

fn severity_max(left: ControllerSummary, right: ControllerSummary) -> ControllerSummary {
    const fn severity(summary: ControllerSummary) -> u8 {
        match summary {
            ControllerSummary::Normal => 0,
            ControllerSummary::Warning => 1,
            ControllerSummary::Recovering => 2,
            ControllerSummary::Acting => 3,
            ControllerSummary::Degraded => 4,
        }
    }
    if severity(right) > severity(left) {
        right
    } else {
        left
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CooldownCause {
    PassPacing,
    NoEffectBackoff,
    ApplicationRelaunch,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cooldown {
    pub cause: CooldownCause,
    pub until: MonotonicNanos,
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CooldownStatus {
    Elapsed,
    Active { remaining: Nanoseconds },
    Unknown,
}

impl Cooldown {
    pub fn status(&self, clock: &EvaluationClock) -> CooldownStatus {
        if self.clock_domain != clock.clock_domain || self.boot_id != clock.boot_id {
            return CooldownStatus::Unknown;
        }
        match self.until.checked_duration_since(clock.now) {
            Some(remaining) if remaining > Nanoseconds::ZERO => {
                CooldownStatus::Active { remaining }
            }
            _ => CooldownStatus::Elapsed,
        }
    }

    pub(super) fn reason(&self, clock: &EvaluationClock) -> Option<Explanation> {
        let detail: ReasonDetail = match self.status(clock) {
            CooldownStatus::Elapsed => return None,
            CooldownStatus::Unknown => ReasonDetail::CooldownClockUnknown,
            CooldownStatus::Active { .. } => match self.cause {
                CooldownCause::PassPacing => ReasonDetail::PassCooldown,
                CooldownCause::NoEffectBackoff => ReasonDetail::NoEffectBackoff,
                CooldownCause::ApplicationRelaunch => ReasonDetail::ApplicationCooldown,
            },
        };
        Some(Explanation::new(DecisionReason::CooldownActive, detail))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionFact {
    NotProtected,
    Protected,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateDecision {
    Eligible,
    Protected,
    Skipped,
}

pub(super) fn decision_of(reasons: &[Explanation]) -> CandidateDecision {
    let protected: bool = reasons.iter().any(|explanation| {
        matches!(
            explanation.reason,
            DecisionReason::HardProtected | DecisionReason::UserExcluded
        )
    });
    if protected {
        CandidateDecision::Protected
    } else if reasons.is_empty() {
        CandidateDecision::Eligible
    } else {
        CandidateDecision::Skipped
    }
}

#[derive(Debug, Default)]
pub(super) struct PathSet {
    entries: Vec<Vec<Vec<u8>>>,
    pub(super) unresolved: bool,
}

fn fold(bytes: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_lowercase().into_bytes(),
        Err(_) => bytes.to_ascii_lowercase(),
    }
}

pub(super) fn components(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes
        .split(|byte| *byte == b'/')
        .filter(|component| !component.is_empty())
        .map(fold)
        .collect()
}

fn component_matches(left: &[u8], right: &[u8]) -> bool {
    left == right || !left.is_ascii() || !right.is_ascii()
}

pub(super) fn has_prefix(path: &[Vec<u8>], prefix: &[Vec<u8>]) -> bool {
    path.len() >= prefix.len()
        && path
            .iter()
            .zip(prefix)
            .all(|(left, right)| component_matches(left, right))
}

pub(super) fn is_canonical(path: &LosslessPath) -> bool {
    let bytes: &[u8] = path.as_bytes();
    bytes.first() == Some(&b'/')
        && bytes
            .split(|byte| *byte == b'/')
            .all(|component| component != b"." && component != b"..")
}

fn is_usable_home(bytes: &[u8]) -> bool {
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split(|byte| *byte == b'/')
            .all(|component| !component.is_empty() && component != b"." && component != b"..")
}

fn system_alias(entry: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    const LINKED: [&[u8]; 3] = [b"tmp", b"var", b"etc"];
    let first: &Vec<u8> = entry.first()?;
    if LINKED.contains(&first.as_slice()) {
        let mut alias: Vec<Vec<u8>> = vec![b"private".to_vec()];
        alias.extend(entry.iter().cloned());
        return Some(alias);
    }
    let second: &Vec<u8> = entry.get(1)?;
    if first.as_slice() == b"private" && LINKED.contains(&second.as_slice()) {
        return Some(entry[1..].to_vec());
    }
    None
}

impl PathSet {
    pub(super) fn resolve<'a>(
        paths: impl Iterator<Item = &'a ConfigPath>,
        home: Option<&LosslessPath>,
    ) -> Self {
        let home_components: Option<Vec<Vec<u8>>> = home
            .map(LosslessPath::as_bytes)
            .filter(|bytes| is_usable_home(bytes))
            .map(components);
        let mut set: Self = Self::default();
        for path in paths {
            let mut entry: Vec<Vec<u8>> = match (path.base(), &home_components) {
                (PathBase::Root, _) => Vec::new(),
                (PathBase::Home, Some(home)) => home.clone(),
                (PathBase::Home, None) => {
                    set.unresolved = true;
                    continue;
                }
            };
            entry.extend(
                path.components()
                    .map(|component| fold(component.as_bytes())),
            );
            let alias: Option<Vec<Vec<u8>>> = if matches!(path.base(), PathBase::Root) {
                system_alias(&entry)
            } else {
                None
            };
            set.entries.push(entry);
            set.entries.extend(alias);
        }
        set
    }

    pub(super) fn covers(&self, path: &LosslessPath) -> bool {
        let path: Vec<Vec<u8>> = components(path.as_bytes());
        self.entries.iter().any(|entry| has_prefix(&path, entry))
    }

    pub(super) fn overlaps(&self, path: &LosslessPath) -> bool {
        let path: Vec<Vec<u8>> = components(path.as_bytes());
        self.entries
            .iter()
            .any(|entry| has_prefix(&path, entry) || has_prefix(entry, &path))
    }
}

#[cfg(test)]
mod tests {
    use super::PathSet;
    use crate::config::ConfigPath;
    use crate::file::LosslessPath;

    fn path(text: &str) -> LosslessPath {
        LosslessPath::from_bytes(text).unwrap()
    }

    #[test]
    fn an_entry_below_a_linked_system_directory_names_both_spellings() {
        for (entry, other) in [
            ("/tmp/keep", "/private/tmp/keep/a"),
            ("/private/tmp/keep", "/tmp/keep/a"),
            ("/var/keep", "/private/var/keep/a"),
            ("/private/etc/keep", "/etc/keep/a"),
        ] {
            let list: [ConfigPath; 1] = [ConfigPath::parse(entry).unwrap()];
            let set: PathSet = PathSet::resolve(list.iter(), None);
            assert!(set.covers(&path(other)), "{entry} covers {other}");
            assert!(set.overlaps(&path(other)), "{entry} overlaps {other}");
        }
        let list: [ConfigPath; 1] = [ConfigPath::parse("/tmp/keep").unwrap()];
        let set: PathSet = PathSet::resolve(list.iter(), None);
        assert!(!set.covers(&path("/private/tmp/other")));
        assert!(!set.covers(&path("/private/keep")));
        let list: [ConfigPath; 1] = [ConfigPath::parse("~/keep").unwrap()];
        let home: LosslessPath = path("/var/home");
        let set: PathSet = PathSet::resolve(list.iter(), Some(&home));
        assert!(set.covers(&path("/var/home/keep/a")));
        assert!(!set.covers(&path("/private/var/home/keep/a")));
    }
}
