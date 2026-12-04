use serde::Serialize;

use super::finding::{Finding, FindingCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CheckId {
    Syntax,
    Schema,
    Relationships,
    RuleRegistry,
    VolumeSelectors,
    ApplicationIdentities,
    WorkerCapabilities,
    ActionGrants,
}

impl CheckId {
    pub const ALL: [Self; 8] = [
        Self::Syntax,
        Self::Schema,
        Self::Relationships,
        Self::RuleRegistry,
        Self::VolumeSelectors,
        Self::ApplicationIdentities,
        Self::WorkerCapabilities,
        Self::ActionGrants,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Schema => "schema",
            Self::Relationships => "relationships",
            Self::RuleRegistry => "rule_registry",
            Self::VolumeSelectors => "volume_selectors",
            Self::ApplicationIdentities => "application_identities",
            Self::WorkerCapabilities => "worker_capabilities",
            Self::ActionGrants => "action_grants",
        }
    }

    pub const fn is_live(self) -> bool {
        !matches!(self, Self::Syntax | Self::Schema | Self::Relationships)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CheckStatus {
    Passed,
    Failed,
    Partial,
    NotRun,
    RequiresAgent,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Partial => "partial",
            Self::NotRun => "not_run",
            Self::RequiresAgent => "requires_agent",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CheckOutcome {
    pub check: CheckId,
    pub status: CheckStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct CheckReport {
    outcomes: Vec<CheckOutcome>,
}

impl CheckReport {
    pub(super) fn from_findings(
        findings: &[Finding],
        document_parsed: bool,
        schema_complete: bool,
    ) -> Self {
        let failed = |check: CheckId| {
            findings
                .iter()
                .any(|finding| finding.code.check() == Some(check))
        };
        let cut: bool = findings
            .iter()
            .any(|finding| finding.code == FindingCode::TooManyFindings);
        let outcomes: Vec<CheckOutcome> = CheckId::ALL
            .into_iter()
            .map(|check| {
                let status: CheckStatus = if check.is_live() {
                    CheckStatus::RequiresAgent
                } else if failed(check) {
                    CheckStatus::Failed
                } else if check == CheckId::Syntax {
                    CheckStatus::Passed
                } else if !document_parsed || (check == CheckId::Relationships && !schema_complete)
                {
                    CheckStatus::NotRun
                } else if cut || (check == CheckId::Relationships && failed(CheckId::Schema)) {
                    CheckStatus::Partial
                } else {
                    CheckStatus::Passed
                };
                CheckOutcome { check, status }
            })
            .collect();
        Self { outcomes }
    }

    pub fn outcomes(&self) -> &[CheckOutcome] {
        &self.outcomes
    }

    pub fn status(&self, check: CheckId) -> CheckStatus {
        self.outcomes
            .iter()
            .find(|outcome| outcome.check == check)
            .map_or(CheckStatus::NotRun, |outcome| outcome.status)
    }

    pub fn requires_agent(&self) -> impl Iterator<Item = CheckId> + '_ {
        self.outcomes
            .iter()
            .filter(|outcome| outcome.status == CheckStatus::RequiresAgent)
            .map(|outcome| outcome.check)
    }
}
