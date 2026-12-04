use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::encoding::wire_enum;

wire_enum! {
    PlanState {
        Prepared => "Prepared",
    }
}

wire_enum! {
    OperationState {
        Admitted => "Admitted",
        Completed => "Completed",
        Partial => "Partial",
        Incomplete => "Incomplete",
        NoAction => "NoAction",
        Failed => "Failed",
        UnknownOutcome => "UnknownOutcome",
    }
}

wire_enum! {
    StepState {
        Admitted => "Admitted",
        IntentCommitted => "IntentCommitted",
        DispatchConsumed => "DispatchConsumed",
        Verifying => "Verifying",
        Completed => "Completed",
        Partial => "Partial",
        Incomplete => "Incomplete",
        NoAction => "NoAction",
        Failed => "Failed",
        UnknownOutcome => "UnknownOutcome",
    }
}

wire_enum! {
    DispatchState {
        NotSubmitted => "not_submitted",
        Submitted => "submitted",
        SubmissionUncertain => "submission_uncertain",
    }
}

wire_enum! {
    Durability {
        Durable => "durable",
        Volatile => "volatile",
        PersistenceFailed => "persistence_failed",
    }
}

impl OperationState {
    pub const ALL: [Self; 7] = [
        Self::Admitted,
        Self::Completed,
        Self::Partial,
        Self::Incomplete,
        Self::NoAction,
        Self::Failed,
        Self::UnknownOutcome,
    ];

    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Partial | Self::Incomplete | Self::NoAction | Self::Failed
        )
    }

    pub fn can_transition_to(&self, next: &Self) -> bool {
        match self {
            Self::Admitted => next.is_settled() || matches!(next, Self::UnknownOutcome),
            Self::UnknownOutcome => next.is_settled(),
            _ => false,
        }
    }

    pub fn transition(&self, next: Self) -> Result<Self, TransitionError> {
        if self.can_transition_to(&next) {
            Ok(next)
        } else {
            Err(TransitionError::NotPermitted {
                from: self.as_str().to_owned(),
                to: next.as_str().to_owned(),
            })
        }
    }
}

impl StepState {
    pub const ALL: [Self; 10] = [
        Self::Admitted,
        Self::IntentCommitted,
        Self::DispatchConsumed,
        Self::Verifying,
        Self::Completed,
        Self::Partial,
        Self::Incomplete,
        Self::NoAction,
        Self::Failed,
        Self::UnknownOutcome,
    ];

    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Partial | Self::Incomplete | Self::NoAction | Self::Failed
        )
    }

    pub fn can_transition_to(&self, next: &Self) -> bool {
        match self {
            Self::Admitted => matches!(next, Self::IntentCommitted | Self::NoAction | Self::Failed),
            Self::IntentCommitted => {
                matches!(next, Self::DispatchConsumed | Self::NoAction | Self::Failed)
            }
            Self::DispatchConsumed => {
                matches!(
                    next,
                    Self::Verifying | Self::NoAction | Self::UnknownOutcome
                )
            }
            Self::Verifying => matches!(
                next,
                Self::Completed
                    | Self::Partial
                    | Self::Incomplete
                    | Self::Failed
                    | Self::UnknownOutcome
            ),
            Self::UnknownOutcome => next.is_settled(),
            _ => false,
        }
    }

    fn accepts_dispatch(&self, dispatch: &DispatchState) -> bool {
        use DispatchState::{NotSubmitted, SubmissionUncertain, Submitted};
        match self {
            Self::Admitted | Self::IntentCommitted | Self::DispatchConsumed | Self::NoAction => {
                matches!(dispatch, NotSubmitted)
            }
            Self::Verifying => matches!(dispatch, Submitted),
            Self::Completed | Self::Partial | Self::Incomplete | Self::UnknownOutcome => {
                matches!(dispatch, Submitted | SubmissionUncertain)
            }
            Self::Failed => matches!(dispatch, NotSubmitted | Submitted),
            Self::Unrecognized(_) => false,
        }
    }

    fn accepts_durability(&self, durability: &Durability) -> bool {
        match self {
            Self::IntentCommitted => matches!(durability, Durability::Durable),
            Self::Admitted | Self::DispatchConsumed => {
                matches!(durability, Durability::Durable | Durability::Volatile)
            }
            Self::Unrecognized(_) => false,
            _ => durability.is_recognized(),
        }
    }
}

impl DispatchState {
    pub fn is_possibly_submitted(&self) -> bool {
        matches!(self, Self::Submitted | Self::SubmissionUncertain)
    }

    fn can_become(&self, next: &Self) -> bool {
        match self {
            Self::NotSubmitted | Self::SubmissionUncertain => next.is_recognized(),
            Self::Submitted => matches!(next, Self::Submitted),
            Self::Unrecognized(_) => false,
        }
    }
}

impl Durability {
    pub fn is_durable(&self) -> bool {
        matches!(self, Self::Durable)
    }

    fn can_become(&self, next: &Self) -> bool {
        match self {
            Self::Durable => matches!(next, Self::Durable | Self::PersistenceFailed),
            Self::Volatile => matches!(next, Self::Volatile),
            Self::PersistenceFailed => matches!(next, Self::PersistenceFailed),
            Self::Unrecognized(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransitionError {
    #[error("the transition from `{from}` to `{to}` is not permitted")]
    NotPermitted { from: String, to: String },
    #[error("the dispatch state `{dispatch}` is not permitted for the state `{state}`")]
    Dispatch { state: String, dispatch: String },
    #[error("the durability `{durability}` is not permitted for the state `{state}`")]
    Durability { state: String, durability: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "StepProgressWire")]
pub struct StepProgress {
    state: StepState,
    dispatch: DispatchState,
    durability: Durability,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepProgressWire {
    state: StepState,
    dispatch: DispatchState,
    durability: Durability,
}

impl TryFrom<StepProgressWire> for StepProgress {
    type Error = TransitionError;

    fn try_from(wire: StepProgressWire) -> Result<Self, Self::Error> {
        let progress = Self {
            state: wire.state,
            dispatch: wire.dispatch,
            durability: wire.durability,
        };
        if progress.is_recognized() {
            check_combination(&progress.state, &progress.dispatch, &progress.durability)?;
        }
        Ok(progress)
    }
}

fn check_combination(
    state: &StepState,
    dispatch: &DispatchState,
    durability: &Durability,
) -> Result<(), TransitionError> {
    if !state.accepts_dispatch(dispatch) {
        return Err(TransitionError::Dispatch {
            state: state.as_str().to_owned(),
            dispatch: dispatch.as_str().to_owned(),
        });
    }
    if !state.accepts_durability(durability) {
        return Err(TransitionError::Durability {
            state: state.as_str().to_owned(),
            durability: durability.as_str().to_owned(),
        });
    }
    Ok(())
}

impl StepProgress {
    pub fn admitted(durability: Durability) -> Result<Self, TransitionError> {
        if !matches!(durability, Durability::Durable | Durability::Volatile) {
            return Err(TransitionError::Durability {
                state: StepState::Admitted.as_str().to_owned(),
                durability: durability.as_str().to_owned(),
            });
        }
        Ok(Self {
            state: StepState::Admitted,
            dispatch: DispatchState::NotSubmitted,
            durability,
        })
    }

    pub fn state(&self) -> &StepState {
        &self.state
    }

    pub fn dispatch(&self) -> &DispatchState {
        &self.dispatch
    }

    pub fn durability(&self) -> &Durability {
        &self.durability
    }

    pub fn is_recognized(&self) -> bool {
        self.state.is_recognized()
            && self.dispatch.is_recognized()
            && self.durability.is_recognized()
    }

    pub fn advance(
        &self,
        state: StepState,
        dispatch: DispatchState,
        durability: Durability,
    ) -> Result<Self, TransitionError> {
        let volatile_consumption: bool = matches!(self.state, StepState::Admitted)
            && matches!(state, StepState::DispatchConsumed)
            && matches!(self.durability, Durability::Volatile);
        let volatile_intent: bool = matches!(self.durability, Durability::Volatile)
            && matches!(state, StepState::IntentCommitted);
        if volatile_intent || !(self.state.can_transition_to(&state) || volatile_consumption) {
            return Err(TransitionError::NotPermitted {
                from: self.state.as_str().to_owned(),
                to: state.as_str().to_owned(),
            });
        }
        let first_submission: bool = matches!(self.dispatch, DispatchState::NotSubmitted)
            && dispatch.is_possibly_submitted();
        let consumed: bool = matches!(self.state, StepState::DispatchConsumed);
        if !self.dispatch.can_become(&dispatch) || (first_submission && !consumed) {
            return Err(TransitionError::Dispatch {
                state: state.as_str().to_owned(),
                dispatch: dispatch.as_str().to_owned(),
            });
        }
        if !self.durability.can_become(&durability) {
            return Err(TransitionError::Durability {
                state: state.as_str().to_owned(),
                durability: durability.as_str().to_owned(),
            });
        }
        check_combination(&state, &dispatch, &durability)?;
        Ok(Self {
            state,
            dispatch,
            durability,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        DispatchState, Durability, OperationState, PlanState, StepProgress, StepState,
        TransitionError,
    };

    use DispatchState::{NotSubmitted, SubmissionUncertain, Submitted};

    fn permitted_step_transitions() -> Vec<(StepState, StepState)> {
        use StepState::{
            Admitted, Completed, DispatchConsumed, Failed, Incomplete, IntentCommitted, NoAction,
            Partial, UnknownOutcome, Verifying,
        };
        vec![
            (Admitted, IntentCommitted),
            (Admitted, NoAction),
            (Admitted, Failed),
            (IntentCommitted, DispatchConsumed),
            (IntentCommitted, NoAction),
            (IntentCommitted, Failed),
            (DispatchConsumed, Verifying),
            (DispatchConsumed, NoAction),
            (DispatchConsumed, UnknownOutcome),
            (Verifying, Completed),
            (Verifying, Partial),
            (Verifying, Incomplete),
            (Verifying, Failed),
            (Verifying, UnknownOutcome),
            (UnknownOutcome, Completed),
            (UnknownOutcome, Partial),
            (UnknownOutcome, Incomplete),
            (UnknownOutcome, NoAction),
            (UnknownOutcome, Failed),
        ]
    }

    #[test]
    fn each_step_transition_is_permitted_or_rejected_as_specified() {
        let permitted = permitted_step_transitions();
        let mut count = 0;
        for from in &StepState::ALL {
            for to in &StepState::ALL {
                let expected = permitted.contains(&(from.clone(), to.clone()));
                assert_eq!(from.can_transition_to(to), expected, "{from} -> {to}");
                count += usize::from(expected);
            }
        }
        assert_eq!(count, permitted.len());
        assert_eq!(count, 19);
    }

    #[test]
    fn each_operation_transition_is_permitted_or_rejected_as_specified() {
        use OperationState::{
            Admitted, Completed, Failed, Incomplete, NoAction, Partial, UnknownOutcome,
        };
        let settled = [Completed, Partial, Incomplete, NoAction, Failed];
        for from in &OperationState::ALL {
            for to in &OperationState::ALL {
                let expected = match from {
                    Admitted => settled.contains(to) || *to == UnknownOutcome,
                    UnknownOutcome => settled.contains(to),
                    _ => false,
                };
                assert_eq!(from.can_transition_to(to), expected, "{from} -> {to}");
                assert_eq!(from.transition(to.clone()).is_ok(), expected);
            }
        }
        assert_eq!(
            Completed.transition(Admitted),
            Err(TransitionError::NotPermitted {
                from: "Completed".to_owned(),
                to: "Admitted".to_owned(),
            })
        );
        assert!(!UnknownOutcome.is_settled());
        assert!(!Admitted.is_settled());
    }

    #[test]
    fn an_unknown_state_goes_nowhere_and_nothing_goes_to_it() {
        let step: StepState = serde_json::from_str("\"Suspended\"").unwrap();
        let operation: OperationState = serde_json::from_str("\"Suspended\"").unwrap();
        assert!(!step.is_recognized() && !step.is_settled());
        assert!(!operation.is_recognized() && !operation.is_settled());
        assert_ne!(operation, OperationState::Completed);
        for known in &StepState::ALL {
            assert!(!step.can_transition_to(known));
            assert!(!known.can_transition_to(&step));
        }
        for known in &OperationState::ALL {
            assert!(!operation.can_transition_to(known));
            assert!(!known.can_transition_to(&operation));
        }
        assert!(!OperationState::from_wire("completed").is_recognized());
        assert!(!PlanState::from_wire("prepared").is_recognized());
        assert_eq!(
            serde_json::to_string(&PlanState::Prepared).unwrap(),
            "\"Prepared\""
        );
    }

    #[test]
    fn each_state_value_round_trips() {
        for state in &StepState::ALL {
            let json = serde_json::to_string(state).unwrap();
            assert_eq!(json, format!("\"{state}\""));
            assert_eq!(&serde_json::from_str::<StepState>(&json).unwrap(), state);
        }
        for state in &OperationState::ALL {
            let json = serde_json::to_string(state).unwrap();
            assert_eq!(
                &serde_json::from_str::<OperationState>(&json).unwrap(),
                state
            );
        }
        for (value, text) in [
            (NotSubmitted, "\"not_submitted\""),
            (Submitted, "\"submitted\""),
            (SubmissionUncertain, "\"submission_uncertain\""),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), text);
            assert_eq!(serde_json::from_str::<DispatchState>(text).unwrap(), value);
        }
        for (value, text) in [
            (Durability::Durable, "\"durable\""),
            (Durability::Volatile, "\"volatile\""),
            (Durability::PersistenceFailed, "\"persistence_failed\""),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), text);
            assert_eq!(serde_json::from_str::<Durability>(text).unwrap(), value);
        }
        let dispatch: DispatchState = serde_json::from_str("\"queued\"").unwrap();
        assert!(!dispatch.is_recognized() && !dispatch.is_possibly_submitted());
        let durability: Durability = serde_json::from_str("\"replicated\"").unwrap();
        assert!(!durability.is_recognized() && !durability.is_durable());
    }

    #[test]
    fn the_normal_path_advances_with_durable_records() {
        let durable = Durability::Durable;
        let step = StepProgress::admitted(durable.clone()).unwrap();
        let step = step
            .advance(StepState::IntentCommitted, NotSubmitted, durable.clone())
            .unwrap();
        let step = step
            .advance(StepState::DispatchConsumed, NotSubmitted, durable.clone())
            .unwrap();
        let step = step
            .advance(StepState::Verifying, Submitted, durable.clone())
            .unwrap();
        let done = step
            .advance(StepState::Completed, Submitted, durable.clone())
            .unwrap();
        assert_eq!(done.state(), &StepState::Completed);
        assert_eq!(done.dispatch(), &Submitted);
        assert!(done.durability().is_durable());
        let degraded = step
            .advance(
                StepState::Completed,
                Submitted,
                Durability::PersistenceFailed,
            )
            .unwrap();
        assert_eq!(degraded.durability(), &Durability::PersistenceFailed);
        assert!(
            done.advance(StepState::Verifying, Submitted, durable)
                .is_err()
        );
    }

    #[test]
    fn a_dispatch_state_must_agree_with_the_state() {
        let durable = Durability::Durable;
        let admitted = StepProgress::admitted(durable.clone()).unwrap();
        let committed = admitted
            .advance(StepState::IntentCommitted, NotSubmitted, durable.clone())
            .unwrap();
        assert!(matches!(
            admitted.advance(StepState::IntentCommitted, Submitted, durable.clone()),
            Err(TransitionError::Dispatch { .. })
        ));
        let consumed = committed
            .advance(StepState::DispatchConsumed, NotSubmitted, durable.clone())
            .unwrap();
        for dispatch in [NotSubmitted, SubmissionUncertain] {
            assert!(
                consumed
                    .advance(StepState::Verifying, dispatch, durable.clone())
                    .is_err()
            );
        }
        assert!(
            consumed
                .advance(StepState::NoAction, Submitted, durable.clone())
                .is_err()
        );
        consumed
            .advance(StepState::NoAction, NotSubmitted, durable.clone())
            .unwrap();
        let unknown = consumed
            .advance(
                StepState::UnknownOutcome,
                SubmissionUncertain,
                durable.clone(),
            )
            .unwrap();
        assert!(
            consumed
                .advance(StepState::UnknownOutcome, NotSubmitted, durable.clone())
                .is_err()
        );
        unknown
            .advance(StepState::NoAction, NotSubmitted, durable.clone())
            .unwrap();
        unknown
            .advance(StepState::Completed, Submitted, durable.clone())
            .unwrap();
        for state in [
            StepState::Completed,
            StepState::Partial,
            StepState::Incomplete,
        ] {
            unknown
                .advance(state, SubmissionUncertain, durable.clone())
                .unwrap();
        }
        for early in [&admitted, &committed] {
            for dispatch in [Submitted, SubmissionUncertain] {
                assert!(matches!(
                    early.advance(StepState::Failed, dispatch, durable.clone()),
                    Err(TransitionError::Dispatch { .. })
                ));
            }
            early
                .advance(StepState::Failed, NotSubmitted, durable.clone())
                .unwrap();
        }
        let verifying = consumed
            .advance(StepState::Verifying, Submitted, durable.clone())
            .unwrap();
        let lost = verifying
            .advance(StepState::UnknownOutcome, Submitted, durable.clone())
            .unwrap();
        assert!(matches!(
            lost.advance(StepState::NoAction, NotSubmitted, durable.clone()),
            Err(TransitionError::Dispatch { .. })
        ));
        assert!(
            verifying
                .advance(StepState::Failed, NotSubmitted, durable)
                .is_err()
        );
    }

    #[test]
    fn a_volatile_record_is_never_reported_as_durable_intent() {
        let volatile = Durability::Volatile;
        let admitted = StepProgress::admitted(volatile.clone()).unwrap();
        let consumed = admitted
            .advance(StepState::DispatchConsumed, NotSubmitted, volatile.clone())
            .unwrap();
        assert_eq!(consumed.durability(), &Durability::Volatile);
        for durability in [volatile.clone(), Durability::Durable] {
            assert!(matches!(
                admitted.advance(StepState::IntentCommitted, NotSubmitted, durability),
                Err(TransitionError::NotPermitted { .. })
            ));
        }
        assert!(matches!(
            consumed.advance(StepState::Verifying, Submitted, Durability::Durable),
            Err(TransitionError::Durability { .. })
        ));
        let verifying = consumed
            .advance(StepState::Verifying, Submitted, volatile.clone())
            .unwrap();
        verifying
            .advance(StepState::Completed, Submitted, volatile.clone())
            .unwrap();
        let durable = StepProgress::admitted(Durability::Durable).unwrap();
        assert!(matches!(
            durable.advance(
                StepState::DispatchConsumed,
                NotSubmitted,
                Durability::Durable
            ),
            Err(TransitionError::NotPermitted { .. })
        ));
        assert!(matches!(
            durable.advance(StepState::NoAction, NotSubmitted, volatile),
            Err(TransitionError::Durability { .. })
        ));
        let committed = durable
            .advance(
                StepState::IntentCommitted,
                NotSubmitted,
                Durability::Durable,
            )
            .unwrap();
        assert!(matches!(
            committed.advance(
                StepState::DispatchConsumed,
                NotSubmitted,
                Durability::PersistenceFailed
            ),
            Err(TransitionError::Durability { .. })
        ));
        committed
            .advance(
                StepState::Failed,
                NotSubmitted,
                Durability::PersistenceFailed,
            )
            .unwrap();
        assert!(StepProgress::admitted(Durability::PersistenceFailed).is_err());
        let failed_admission = json!({
            "state": "Admitted", "dispatch": "not_submitted", "durability": "persistence_failed"
        });
        assert!(serde_json::from_value::<StepProgress>(failed_admission).is_err());
        assert!(StepProgress::admitted(Durability::from_wire("other")).is_err());
    }

    #[test]
    fn a_record_whose_write_failed_does_not_become_durable() {
        let consumed = StepProgress::admitted(Durability::Durable)
            .unwrap()
            .advance(
                StepState::IntentCommitted,
                NotSubmitted,
                Durability::Durable,
            )
            .unwrap()
            .advance(
                StepState::DispatchConsumed,
                NotSubmitted,
                Durability::Durable,
            )
            .unwrap();
        let verifying = consumed
            .advance(
                StepState::Verifying,
                Submitted,
                Durability::PersistenceFailed,
            )
            .unwrap();
        assert_eq!(verifying.durability(), &Durability::PersistenceFailed);
        assert!(matches!(
            verifying.advance(StepState::Completed, Submitted, Durability::Durable),
            Err(TransitionError::Durability { .. })
        ));
        verifying
            .advance(
                StepState::Completed,
                Submitted,
                Durability::PersistenceFailed,
            )
            .unwrap();
    }

    #[test]
    fn a_progress_record_round_trips_and_rejects_a_bad_combination() {
        let step = StepProgress::admitted(Durability::Durable).unwrap();
        let value = serde_json::to_value(&step).unwrap();
        assert_eq!(
            value,
            json!({ "state": "Admitted", "dispatch": "not_submitted", "durability": "durable" })
        );
        assert_eq!(serde_json::from_value::<StepProgress>(value).unwrap(), step);

        for bad in [
            json!({ "state": "Completed", "dispatch": "not_submitted", "durability": "durable" }),
            json!({ "state": "NoAction", "dispatch": "submitted", "durability": "durable" }),
            json!({ "state": "IntentCommitted", "dispatch": "not_submitted", "durability": "volatile" }),
            json!({ "state": "Admitted", "dispatch": "not_submitted" }),
            json!({ "state": "Admitted", "dispatch": "not_submitted", "durability": "durable", "x": 1 }),
        ] {
            assert!(
                serde_json::from_value::<StepProgress>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_progress_record_with_an_unknown_value_cannot_advance() {
        let value =
            json!({ "state": "Suspended", "dispatch": "not_submitted", "durability": "durable" });
        let step: StepProgress = serde_json::from_value(value.clone()).unwrap();
        assert!(!step.is_recognized());
        assert!(!step.state().is_settled());
        assert_eq!(serde_json::to_value(&step).unwrap(), value);
        for state in &StepState::ALL {
            for dispatch in [NotSubmitted, Submitted, SubmissionUncertain] {
                assert!(
                    step.advance(state.clone(), dispatch, Durability::Durable)
                        .is_err()
                );
            }
        }
        let unknown_dispatch: StepProgress = serde_json::from_value(
            json!({ "state": "Verifying", "dispatch": "queued", "durability": "durable" }),
        )
        .unwrap();
        assert!(
            unknown_dispatch
                .advance(StepState::Completed, Submitted, Durability::Durable)
                .is_err()
        );
        let known = StepProgress::admitted(Durability::Durable).unwrap();
        assert!(
            known
                .advance(
                    StepState::from_wire("Suspended"),
                    NotSubmitted,
                    Durability::Durable
                )
                .is_err()
        );
    }
}
