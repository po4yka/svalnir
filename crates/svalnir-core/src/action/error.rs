use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::state::DispatchState;
use crate::encoding::wire_enum;
use crate::id::{OperationId, PlanId, StepId};

wire_enum! {
    ErrorFamily {
        Request => "request",
        Authority => "authority",
        Evidence => "evidence",
        Eligibility => "eligibility",
        Limits => "limits",
        Recording => "recording",
        Native => "native",
        Outcome => "outcome",
    }
}

wire_enum! {
    PermittedNextStep {
        CorrectRequest => "correct_request",
        ResolveAuthority => "resolve_authority",
        RefreshObservation => "refresh_observation",
        SkipTarget => "skip_target",
        RespectLimits => "respect_limits",
        StopMutation => "stop_mutation",
        ReportAndReadmit => "report_and_readmit",
        Reconcile => "reconcile",
    }
}

impl ErrorFamily {
    pub const ALL: [Self; 8] = [
        Self::Request,
        Self::Authority,
        Self::Evidence,
        Self::Eligibility,
        Self::Limits,
        Self::Recording,
        Self::Native,
        Self::Outcome,
    ];

    pub fn permitted_next_step(&self) -> PermittedNextStep {
        match self {
            Self::Request => PermittedNextStep::CorrectRequest,
            Self::Authority => PermittedNextStep::ResolveAuthority,
            Self::Evidence => PermittedNextStep::RefreshObservation,
            Self::Eligibility => PermittedNextStep::SkipTarget,
            Self::Limits => PermittedNextStep::RespectLimits,
            Self::Recording => PermittedNextStep::StopMutation,
            Self::Native => PermittedNextStep::ReportAndReadmit,
            Self::Outcome | Self::Unrecognized(_) => PermittedNextStep::Reconcile,
        }
    }
}

wire_enum! {
    ActionStage {
        Admission => "admission",
        Intent => "intent",
        Dispatch => "dispatch",
        Execution => "execution",
        Verification => "verification",
        Reconciliation => "reconciliation",
    }
}

pub const MAX_ERROR_CODE_LENGTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the error code is empty, is longer than 64 bytes, or is not lower-case snake case")]
pub struct ErrorCodeError;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ErrorCode(String);

impl ErrorCode {
    pub fn new(text: impl Into<String>) -> Result<Self, ErrorCodeError> {
        let text: String = text.into();
        let is_permitted =
            |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
        if text.is_empty() || text.len() > MAX_ERROR_CODE_LENGTH || !text.bytes().all(is_permitted)
        {
            return Err(ErrorCodeError);
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ErrorCode {
    type Error = ErrorCodeError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(text)
    }
}

impl From<ErrorCode> for String {
    fn from(code: ErrorCode) -> Self {
        code.0
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Error)]
#[error("{family} error {code} at {stage}")]
pub struct ActionError {
    pub code: ErrorCode,
    pub family: ErrorFamily,
    pub stage: ActionStage,
    pub dispatch: DispatchState,
    pub plan_id: Option<PlanId>,
    pub operation_id: Option<OperationId>,
    pub step_id: Option<StepId>,
}

impl ActionError {
    pub fn permitted_next_step(&self) -> PermittedNextStep {
        match self.dispatch {
            DispatchState::NotSubmitted => self.family.permitted_next_step(),
            _ => PermittedNextStep::Reconcile,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{ActionError, ActionStage, ErrorCode, ErrorFamily, PermittedNextStep};
    use crate::action::state::DispatchState;
    use crate::id::PlanId;

    #[test]
    fn each_family_has_its_spelling_and_its_next_step() {
        let expected = [
            ("request", PermittedNextStep::CorrectRequest),
            ("authority", PermittedNextStep::ResolveAuthority),
            ("evidence", PermittedNextStep::RefreshObservation),
            ("eligibility", PermittedNextStep::SkipTarget),
            ("limits", PermittedNextStep::RespectLimits),
            ("recording", PermittedNextStep::StopMutation),
            ("native", PermittedNextStep::ReportAndReadmit),
            ("outcome", PermittedNextStep::Reconcile),
        ];
        for (family, (text, step)) in ErrorFamily::ALL.iter().zip(expected) {
            let json = format!("\"{text}\"");
            assert_eq!(serde_json::to_string(family).unwrap(), json);
            assert_eq!(&serde_json::from_str::<ErrorFamily>(&json).unwrap(), family);
            assert_eq!(family.permitted_next_step(), step);
        }
    }

    #[test]
    fn an_unknown_family_needs_reconciliation() {
        let family: ErrorFamily = serde_json::from_str("\"quota\"").unwrap();
        assert!(!family.is_recognized());
        assert_ne!(family, ErrorFamily::Request);
        assert_eq!(family.permitted_next_step(), PermittedNextStep::Reconcile);
        assert_eq!(serde_json::to_string(&family).unwrap(), "\"quota\"");
        let step: PermittedNextStep = serde_json::from_str("\"retry\"").unwrap();
        assert!(!step.is_recognized());
        let stage: ActionStage = serde_json::from_str("\"cleanup\"").unwrap();
        assert!(!stage.is_recognized());
    }

    #[test]
    fn an_error_code_is_lower_case_snake_case() {
        assert_eq!(
            ErrorCode::new("plan_expired").unwrap().as_str(),
            "plan_expired"
        );
        assert!(ErrorCode::new("e2").is_ok());
        for bad in ["", "PLAN_EXPIRED", "plan expired", "plan-expired", "план"] {
            assert!(ErrorCode::new(bad).is_err(), "{bad}");
        }
        assert!(ErrorCode::new("a".repeat(64)).is_ok());
        assert!(ErrorCode::new("a".repeat(65)).is_err());
        assert!(serde_json::from_str::<ErrorCode>("\"bad code\"").is_err());
    }

    fn example(family: ErrorFamily, dispatch: DispatchState) -> ActionError {
        ActionError {
            code: ErrorCode::new("plan_expired").unwrap(),
            family,
            stage: ActionStage::Admission,
            dispatch,
            plan_id: Some(PlanId::new("plan_1").unwrap()),
            operation_id: None,
            step_id: None,
        }
    }

    #[test]
    fn an_error_round_trips() {
        let error = example(ErrorFamily::Limits, DispatchState::NotSubmitted);
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            json!({
                "code": "plan_expired",
                "family": "limits",
                "stage": "admission",
                "dispatch": "not_submitted",
                "plan_id": "plan_1",
                "operation_id": null,
                "step_id": null,
            })
        );
        assert_eq!(serde_json::from_value::<ActionError>(value).unwrap(), error);
        assert_eq!(error.to_string(), "limits error plan_expired at admission");
    }

    #[test]
    fn a_submitted_call_needs_reconciliation_in_each_family() {
        for family in &ErrorFamily::ALL {
            let before = example(family.clone(), DispatchState::NotSubmitted);
            assert_eq!(before.permitted_next_step(), family.permitted_next_step());
            for dispatch in [
                DispatchState::Submitted,
                DispatchState::SubmissionUncertain,
                DispatchState::from_wire("queued"),
            ] {
                let after = example(family.clone(), dispatch);
                assert_eq!(after.permitted_next_step(), PermittedNextStep::Reconcile);
            }
        }
    }
}
