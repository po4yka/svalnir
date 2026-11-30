//! Tests of the session marker reading with a synthetic source.

use svalnir_core::observation::{MetricKind, Reading, UnavailableReason, Unit};
use svalnir_core::process::{ProcessIdentity, Uid};
use svalnir_core::session::{AgentKind, SessionMarker, SessionMarkers};

use super::fake::{FakeSource, USER, info, pid, usage};
use super::source::{QueryFailure, RawProcessInfo};
use super::{ProcessCollector, SESSION_MARKER_METRIC, read_session_markers};

fn environment(strings: &[&str]) -> Vec<String> {
    strings.iter().map(|string| (*string).to_owned()).collect()
}

fn source_with(process: i32, strings: Result<Vec<String>, QueryFailure>) -> FakeSource {
    let mut source: FakeSource =
        FakeSource::new().with_process(info(process, 100), "/opt/tool/bin/server", usage(10, 20));
    source.environments.insert(pid(process), strings);
    source
}

fn identity_of(collector: &ProcessCollector<FakeSource>, process: i32) -> ProcessIdentity {
    collector
        .collect()
        .unwrap()
        .find_pid(pid(process))
        .unwrap()
        .identity
        .clone()
}

#[test]
fn a_process_with_a_marker_gives_its_kind_and_no_value() {
    let collector = source_with(
        40,
        Ok(environment(&[
            "PATH=/usr/bin",
            "GEMINI_CLI=1",
            "SECRET=hidden",
        ])),
    )
    .collector();
    let identity: ProcessIdentity = identity_of(&collector, 40);
    let observation = collector.collect_session_markers(&identity).unwrap();
    assert_eq!(observation.metric_id.as_str(), SESSION_MARKER_METRIC);
    assert_eq!(observation.unit, Unit::State);
    assert_eq!(observation.kind, MetricKind::State);
    assert_eq!(
        observation.reading,
        Reading::Available(SessionMarkers {
            markers: vec![SessionMarker {
                kind: AgentKind::GeminiCli,
                session_identifier: false,
            }],
        })
    );
    let json: String = serde_json::to_string(&observation).unwrap();
    for absent in ["SECRET", "PATH", "/usr/bin", "GEMINI_CLI"] {
        assert!(!json.contains(absent), "{absent}: {json}");
    }
}

#[test]
fn a_process_with_no_marker_gives_an_empty_set() {
    let collector =
        source_with(41, Ok(environment(&["PATH=/usr/bin", "CLAUDECODE=1"]))).collector();
    let identity: ProcessIdentity = identity_of(&collector, 41);
    let observation = collector.collect_session_markers(&identity).unwrap();
    assert_eq!(
        observation.reading,
        Reading::Available(SessionMarkers::default())
    );
}

#[test]
fn a_refused_query_or_a_cut_buffer_is_unknown_and_not_no_marker() {
    for (failure, reason) in [
        (
            QueryFailure::PermissionDenied,
            UnavailableReason::PermissionDenied,
        ),
        (
            QueryFailure::AccessDenied,
            UnavailableReason::PermissionDenied,
        ),
        (
            QueryFailure::Inconsistent,
            UnavailableReason::InconsistentData,
        ),
    ] {
        let collector = source_with(42, Err(failure)).collector();
        let identity: ProcessIdentity = identity_of(&collector, 42);
        let observation = collector.collect_session_markers(&identity).unwrap();
        assert_eq!(observation.reading, Reading::Unavailable(reason));
    }
}

#[test]
fn a_process_of_another_user_is_not_queried() {
    let source: FakeSource = source_with(43, Ok(environment(&["GEMINI_CLI=1"])));
    let reading = read_session_markers(
        &source,
        pid(43),
        info(43, 100).start_time,
        Uid::new(USER + 1),
    );
    assert_eq!(
        reading,
        Reading::Unavailable(UnavailableReason::PermissionDenied)
    );
}

#[test]
fn a_reused_pid_gives_no_markers() {
    // The process has a different start time at the first read, and is
    // replaced after the query at the second.
    let replaced: RawProcessInfo = info(44, 200);
    for sequence in [
        vec![Ok(replaced), Ok(replaced)],
        vec![Ok(info(44, 100)), Ok(replaced)],
    ] {
        let mut source: FakeSource = FakeSource::new().with_info_sequence(pid(44), sequence);
        source
            .environments
            .insert(pid(44), Ok(environment(&["GEMINI_CLI=1"])));
        let reading =
            read_session_markers(&source, pid(44), info(44, 100).start_time, Uid::new(USER));
        assert_eq!(
            reading,
            Reading::Unavailable(UnavailableReason::IdentityChanged)
        );
    }
}

#[test]
fn a_process_that_exits_during_the_query_gives_no_markers() {
    let mut source: FakeSource = FakeSource::new()
        .with_info_sequence(pid(45), vec![Ok(info(45, 100)), Err(QueryFailure::Gone)]);
    source
        .environments
        .insert(pid(45), Ok(environment(&["GEMINI_CLI=1"])));
    let reading = read_session_markers(&source, pid(45), info(45, 100).start_time, Uid::new(USER));
    assert_eq!(
        reading,
        Reading::Unavailable(UnavailableReason::ResourceGone)
    );
}

#[test]
fn a_session_snapshot_has_the_processes_of_the_user_with_parents_and_markers() {
    use super::session_snapshot;
    use svalnir_core::session::{SessionAttribution, attribute_sessions};

    let mut agent: RawProcessInfo = info(50, 100);
    agent.parent_pid = Some(pid(1));
    let mut child: RawProcessInfo = info(51, 200);
    child.parent_pid = Some(pid(50));
    let mut other: RawProcessInfo = info(52, 300);
    other.effective_uid = Uid::new(USER + 1);
    let mut source: FakeSource = FakeSource::new()
        .with_process(agent, "/opt/tool/claude/bin/claude", usage(1, 1))
        .with_process(child, "/bin/zsh", usage(1, 1))
        .with_process(other, "/opt/tool/bin/other", usage(1, 1));
    source.environments.insert(pid(50), Ok(environment(&[])));
    source
        .environments
        .insert(pid(51), Ok(environment(&["CLAUDE_CODE_CHILD_SESSION=1"])));
    source
        .environments
        .insert(pid(52), Ok(environment(&["CLAUDE_CODE_CHILD_SESSION=1"])));
    let snapshot = session_snapshot(&source);
    assert!(snapshot.complete);
    let pids: Vec<i32> = snapshot
        .processes
        .iter()
        .map(|process| process.pid.get())
        .collect();
    assert_eq!(pids, vec![50, 51]);
    assert_eq!(snapshot.processes[1].parent_pid, Some(pid(50)));
    let report = attribute_sessions(&snapshot);
    assert_eq!(report.processes.len(), 1);
    assert_eq!(
        report.processes[0].attribution,
        SessionAttribution::Attached
    );
    assert_eq!(
        report.processes[0].markers.kinds(),
        vec![AgentKind::ClaudeCode]
    );
}

#[test]
fn a_denied_identity_query_makes_the_session_snapshot_not_complete() {
    use super::session_snapshot;

    let source: FakeSource =
        FakeSource::new().with_info_sequence(pid(60), vec![Err(QueryFailure::PermissionDenied)]);
    let snapshot = session_snapshot(&source);
    assert!(!snapshot.complete);
    assert_eq!(snapshot.processes.len(), 0);
}
