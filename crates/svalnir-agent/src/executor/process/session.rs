//! The check of the session facts of a leftover immediately before a
//! signal.
//!
//! Owning specifications: `docs/RESOURCE_MODEL.md` section 11 and
//! `docs/ACTION_CONTRACTS.md` section 8. A process target with sealed
//! session facts is a leftover of a closed coding-agent session. Before
//! each signal, the executor reads the marker, the parent chain, and the
//! leftover condition again from a new session snapshot. A fact that is
//! different, or that is not known, gives no signal.

use svalnir_core::process::ProcessIdentity;
use svalnir_core::session::{
    AgentLiveness, ProcessKey, SessionAttribution, SessionFacts, SessionReport, attribute_sessions,
};

use crate::platform::process::{ProcessSource, session_snapshot};

/// The result of the check of the session facts of one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SessionCheck {
    /// The facts are the sealed facts of a leftover.
    Same,
    /// A fact is different: for example the process is attached again, a
    /// live agent of its kind started, or its markers changed.
    Changed,
    /// A fact is not known.
    Unknown,
    /// The report has no process with a marker for this generation: the
    /// process exited, or its marker reading is not known. The identity
    /// check tells the two apart; neither permits a signal.
    NotInReport,
}

/// Checks the session facts of `member` against the sealed facts `sealed`
/// with a new session snapshot of `source`.
pub(super) fn check_leftover<S: ProcessSource>(
    source: &S,
    member: &ProcessIdentity,
    sealed: &SessionFacts,
) -> SessionCheck {
    let report: SessionReport = attribute_sessions(&session_snapshot(source));
    let key: ProcessKey = ProcessKey {
        pid: member.pid,
        start_time: member.start_time,
    };
    let Some(current) = report.process(&key) else {
        return SessionCheck::NotInReport;
    };
    let facts: SessionFacts = SessionFacts::of(current);
    let idle_session: bool = sealed.attribution == SessionAttribution::Attached && !sealed.leftover;
    if facts == *sealed && (facts.is_leftover() || idle_session) {
        return SessionCheck::Same;
    }
    if current.markers != sealed.markers {
        return SessionCheck::Changed;
    }
    match current.attribution {
        SessionAttribution::Unknown => SessionCheck::Unknown,
        SessionAttribution::Attached => SessionCheck::Changed,
        SessionAttribution::Detached => {
            let liveness_unknown: bool = current
                .markers
                .kinds()
                .iter()
                .any(|kind| report.liveness.get(kind) == Some(&AgentLiveness::Unknown));
            if liveness_unknown || !report.complete {
                SessionCheck::Unknown
            } else {
                SessionCheck::Changed
            }
        }
    }
}
