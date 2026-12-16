use std::collections::BTreeMap;

use svalnir_core::id::MembershipSnapshotId;
use svalnir_core::policy::{
    ForegroundStatus, ProtectionContext, SessionProcessCandidate, process_target_protection,
};
use svalnir_core::session::{
    ProcessKey, RecordReading, SessionAttribution, SessionFacts, SessionReport,
};

use super::{ForegroundState, ProcessRecord, ProcessSnapshot};

pub fn idle_session_candidates(
    snapshot: &ProcessSnapshot,
    report: &SessionReport,
    records: &BTreeMap<ProcessKey, RecordReading>,
    protection: &ProtectionContext<'_>,
) -> Vec<SessionProcessCandidate> {
    report
        .processes
        .iter()
        .filter(|process| process.attribution == SessionAttribution::Attached)
        .filter_map(|process| {
            let agent: ProcessKey = process.agent?;
            let session = report
                .sessions
                .iter()
                .find(|session| session.agent == Some(agent))?;
            let record: &ProcessRecord = snapshot.records.iter().find(|record| {
                record.identity.pid == process.process.pid
                    && record.identity.start_time == process.process.start_time
            })?;
            let generation: &str = record.identity.generation_id.as_str();
            let candidate_id: MembershipSnapshotId = MembershipSnapshotId::new(format!(
                "ses-{}",
                generation.get(..100).unwrap_or(generation)
            ))
            .ok()?;
            Some(SessionProcessCandidate {
                candidate_id,
                kind: session.kind,
                facts: SessionFacts {
                    idle: records
                        .get(&agent)
                        .and_then(RecordReading::record)
                        .and_then(|record| {
                            svalnir_core::session::IdleSessionEvidence::observe(
                                agent,
                                session.kind,
                                record,
                                snapshot.captured_at,
                            )
                        }),
                    ..SessionFacts::of(process)
                },
                state: session.state,
                agent_process: process.process == agent,
                foreground: match record.foreground {
                    ForegroundState::Foreground => ForegroundStatus::Foreground,
                    ForegroundState::Background => ForegroundStatus::Background,
                    ForegroundState::Unknown => ForegroundStatus::Unknown,
                },
                footprint: record.metrics.footprint.clone(),
                hard_protection: process_target_protection(&record.identity, protection, None),
                process: record.identity.clone(),
            })
        })
        .collect()
}
