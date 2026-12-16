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
pub(super) fn check_session<S: ProcessSource>(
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
    if let Some(idle) = &sealed.idle
        && current.attribution == SessionAttribution::Attached
    {
        if current.agent != Some(idle.agent)
            || current.markers != sealed.markers
            || current.leftover
        {
            return SessionCheck::Changed;
        }
        let home = crate::platform::account::process_account_source()
            .home_directory()
            .ok()
            .flatten();
        let reading =
            crate::platform::process::read_session_record(home.as_deref(), idle.kind, idle.agent);
        let (Some(record), Ok(now)) = (reading.record(), source.wall_now()) else {
            return SessionCheck::Unknown;
        };
        return if idle.still_idle(idle.agent, record, now) {
            SessionCheck::Same
        } else {
            SessionCheck::Changed
        };
    }
    if facts == *sealed && facts.is_leftover() {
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
