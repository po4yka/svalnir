use super::record::parse_process_start_for_test;
use super::{
    MAX_RECORD_BYTES, ProcessKey, RecordForm, RecordUnavailable, SessionStatus, parse_record,
    project_name,
};
use crate::file::LosslessPath;
use crate::process::{Pid, ProcessStartTime};

const START_SECONDS: u64 = 1_796_142_799;

fn agent(pid: i32, seconds: u64) -> ProcessKey {
    ProcessKey {
        pid: Pid::new(pid).unwrap_or_else(|error| panic!("{error}")),
        start_time: ProcessStartTime::new(seconds * 1_000_000 + 748_000),
    }
}

fn record(pid: i32, start: &str, status: &str) -> String {
    format!(
        r#"{{"pid":{pid},"sessionId":"0b0f9a2e-1c2d-4e5f-8a9b-0c1d2e3f4a5b","cwd":"/Users/fixture/Projects/alpha","startedAt":1796142799748,"procStart":"{start}","version":"9.9.9","kind":"interactive","name":"a title that the parser does not keep",{status}"statusUpdatedAt":1796142800000}}"#
    )
}

#[test]
fn the_start_time_form_gives_utc_seconds_and_refuses_other_forms() {
    assert_eq!(
        parse_process_start_for_test("Tue Dec  1 16:33:19 2026"),
        Some(1_796_142_799)
    );
    assert_eq!(
        parse_process_start_for_test("Thu Jan  1 00:00:00 1970"),
        Some(0)
    );
    for text in [
        "Wed Dec  1 16:33:19 2026",
        "Mon Feb 31 00:00:00 2026",
        "Tue Dec  1 16:33 2026",
        "2026-12-01T16:33:19Z",
        "Tue Dec  1 24:00:00 2026",
        "",
    ] {
        assert_eq!(parse_process_start_for_test(text), None, "{text}");
    }
}

#[test]
fn a_valid_record_of_the_generation_gives_its_four_fields() {
    let text: String = record(16_723, "Tue Dec  1 16:33:19 2026", r#""status":"idle","#);
    let parsed = parse_record(
        RecordForm::ClaudeCodeV1,
        text.as_bytes(),
        agent(16_723, START_SECONDS),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(parsed.session_id, "0b0f9a2e-1c2d-4e5f-8a9b-0c1d2e3f4a5b");
    assert_eq!(
        parsed.working_directory.as_utf8(),
        Some("/Users/fixture/Projects/alpha")
    );
    assert_eq!(parsed.status, SessionStatus::Idle);
    assert_eq!(
        parsed.status_since.map(crate::time::WallTime::unix_seconds),
        Some(1_796_142_800)
    );
    assert_eq!(
        project_name(&parsed.working_directory).as_deref(),
        Some("alpha")
    );
    let json: String = serde_json::to_string(&parsed).unwrap_or_else(|error| panic!("{error}"));
    assert!(!json.contains("title"), "{json}");
    assert!(!json.contains("9.9.9"), "{json}");
}

#[test]
fn the_status_is_busy_idle_another_text_or_absent() {
    for (field, expected) in [
        (r#""status":"busy","#, SessionStatus::Busy),
        (
            r#""status":"waiting_input","#,
            SessionStatus::Other("waiting_input".to_owned()),
        ),
        ("", SessionStatus::Absent),
    ] {
        let text: String = record(16_723, "Tue Dec  1 16:33:19 2026", field);
        let parsed = parse_record(
            RecordForm::ClaudeCodeV1,
            text.as_bytes(),
            agent(16_723, START_SECONDS),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.status, expected);
        if expected == SessionStatus::Absent {
            assert_eq!(parsed.status_since, None);
        }
    }
}

#[test]
fn a_record_of_another_generation_is_stale() {
    let text: String = record(16_723, "Tue Dec  1 16:33:19 2026", "");
    assert_eq!(
        parse_record(
            RecordForm::ClaudeCodeV1,
            text.as_bytes(),
            agent(16_723, START_SECONDS + 3600),
        ),
        Err(RecordUnavailable::Stale)
    );
    assert_eq!(
        parse_record(
            RecordForm::ClaudeCodeV1,
            text.as_bytes(),
            agent(16_724, START_SECONDS),
        ),
        Err(RecordUnavailable::Stale)
    );
}

#[test]
fn a_malformed_or_large_file_is_unavailable() {
    let key: ProcessKey = agent(16_723, START_SECONDS);
    for text in [
        "not json".to_owned(),
        "[]".to_owned(),
        r#"{"pid":16723}"#.to_owned(),
        record(16_723, "yesterday", ""),
        record(16_723, "Tue Dec  1 16:33:19 2026", r#""status":17,"#),
        record(16_723, "Tue Dec  1 16:33:19 2026", r#""status":"a\nb","#),
        record(16_723, "Tue Dec  1 16:33:19 2026", "").replace("\"cwd\":\"/", "\"cwd\":\""),
        record(16_723, "Tue Dec  1 16:33:19 2026", "")
            .replace("0b0f9a2e-1c2d-4e5f-8a9b-0c1d2e3f4a5b", "../../etc"),
    ] {
        assert_eq!(
            parse_record(RecordForm::ClaudeCodeV1, text.as_bytes(), key),
            Err(RecordUnavailable::Malformed),
            "{text}"
        );
    }
    let large: Vec<u8> = vec![b' '; usize::try_from(MAX_RECORD_BYTES).unwrap_or(0) + 1];
    assert_eq!(
        parse_record(RecordForm::ClaudeCodeV1, &large, key),
        Err(RecordUnavailable::TooLarge)
    );
}

#[test]
fn the_project_name_is_the_last_component() {
    let name = |text: &str| {
        project_name(
            &LosslessPath::from_bytes(text.as_bytes().to_vec())
                .unwrap_or_else(|error| panic!("{error}")),
        )
    };
    assert_eq!(name("/Users/a/Projects/beta/").as_deref(), Some("beta"));
    assert_eq!(name("/").as_deref(), None);
}

#[test]
fn idle_evidence_requires_the_same_continuous_interval_and_session() {
    use super::IdleSessionEvidence;
    use crate::time::WallTime;
    let key = agent(16_723, START_SECONDS);
    let text = record(16_723, "Tue Dec  1 16:33:19 2026", r#""status":"idle","#);
    let mut live = parse_record(RecordForm::ClaudeCodeV1, text.as_bytes(), key)
        .unwrap_or_else(|error| panic!("{error}"));
    let now = WallTime::from_unix(1_796_150_000, 0).unwrap_or_else(|error| panic!("{error}"));
    let Some(evidence) =
        IdleSessionEvidence::observe(key, super::AgentKind::ClaudeCode, &live, now)
    else {
        panic!("missing idle evidence")
    };
    assert!(evidence.still_idle(key, &live, now));
    assert!(!evidence.still_idle(agent(16_723, START_SECONDS + 1), &live, now));
    assert!(!evidence.still_idle(key, &live, evidence.since));
    live.status = SessionStatus::Busy;
    assert!(!evidence.still_idle(key, &live, now));
    live.status = SessionStatus::Idle;
    live.status_since = Some(now);
    assert!(!evidence.still_idle(key, &live, now));
    live.status_since = Some(evidence.since);
    live.session_id.push('x');
    assert!(!evidence.still_idle(key, &live, now));
}
