mod attribution;
#[cfg(test)]
mod attribution_tests;
mod record;
#[cfg(test)]
mod record_tests;

pub use attribution::{
    AgentLiveness, AttributedProcess, MAX_PARENT_CHAIN, ProcessKey, Session, SessionAttribution,
    SessionId, SessionIdError, SessionProcess, SessionReport, SessionSnapshot, SessionState,
    attribute_sessions,
};
pub use record::{
    MAX_RECORD_BYTES, RecordForm, RecordReading, RecordSource, RecordUnavailable, SessionRecord,
    SessionStatus, parse_record, project_name,
};

use serde::{Deserialize, Serialize};

use crate::observation::{ObservationValue, Unit};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    ClaudeCode,
    GeminiCli,
}

impl AgentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::GeminiCli => "gemini_cli",
        }
    }

    pub fn entry(self) -> &'static AgentEntry {
        match self {
            Self::ClaudeCode => &AGENT_TABLE[0],
            Self::GeminiCli => &AGENT_TABLE[1],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentEntry {
    pub kind: AgentKind,
    pub marker_names: &'static [&'static str],
    pub session_identifier_names: &'static [&'static str],
    pub command_names: &'static [&'static str],
    pub interpreter_names: &'static [&'static str],
    pub source: &'static str,
    pub record: Option<RecordSource>,
}

pub const AGENT_TABLE: [AgentEntry; 2] = [
    AgentEntry {
        kind: AgentKind::ClaudeCode,
        marker_names: &["CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_SESSION_ID"],
        session_identifier_names: &["CLAUDE_CODE_SESSION_ID"],
        command_names: &["claude"],
        interpreter_names: &["node"],
        source: "https://code.claude.com/docs/en/env-vars",
        record: Some(RecordSource {
            folder: &[".claude", "sessions"],
            form: RecordForm::ClaudeCodeV1,
        }),
    },
    AgentEntry {
        kind: AgentKind::GeminiCli,
        marker_names: &["GEMINI_CLI"],
        session_identifier_names: &[],
        command_names: &["gemini"],
        interpreter_names: &["node"],
        source: "https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/shell.md",
        record: None,
    },
];

pub fn marker_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = Vec::new();
    for entry in &AGENT_TABLE {
        for name in entry.marker_names {
            if !names.contains(name) {
                names.push(name);
            }
        }
    }
    names
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMarker {
    pub kind: AgentKind,
    pub session_identifier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMarkers {
    pub markers: Vec<SessionMarker>,
}

impl SessionMarkers {
    pub fn from_names<'a>(present: impl IntoIterator<Item = &'a str>) -> Self {
        let present: Vec<&str> = present.into_iter().collect();
        let markers: Vec<SessionMarker> = AGENT_TABLE
            .iter()
            .filter(|entry| entry.marker_names.iter().any(|name| present.contains(name)))
            .map(|entry| SessionMarker {
                kind: entry.kind,
                session_identifier: entry
                    .session_identifier_names
                    .iter()
                    .any(|name| present.contains(name)),
            })
            .collect();
        Self { markers }
    }

    pub fn of(&self, kind: AgentKind) -> Option<&SessionMarker> {
        self.markers.iter().find(|marker| marker.kind == kind)
    }

    pub fn kinds(&self) -> Vec<AgentKind> {
        self.markers.iter().map(|marker| marker.kind).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.markers.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdleSessionEvidence {
    pub agent: ProcessKey,
    pub kind: AgentKind,
    pub session_digest: crate::digest::ContentDigest,
    pub since: crate::time::WallTime,
    pub observed_at: crate::time::WallTime,
}

impl IdleSessionEvidence {
    pub fn observe(
        agent: ProcessKey,
        kind: AgentKind,
        record: &SessionRecord,
        observed_at: crate::time::WallTime,
    ) -> Option<Self> {
        let since = record.status_since?;
        if record.status != SessionStatus::Idle || since > observed_at {
            return None;
        }
        Some(Self {
            agent,
            kind,
            session_digest: crate::digest::ContentDigest::of_bytes(record.session_id.as_bytes()),
            since,
            observed_at,
        })
    }

    pub fn duration(&self) -> Option<crate::quantity::Nanoseconds> {
        let nanos = |time: crate::time::WallTime| {
            i128::from(time.unix_seconds()) * 1_000_000_000
                + i128::from(time.subsecond_nanoseconds())
        };
        u64::try_from(nanos(self.observed_at) - nanos(self.since))
            .ok()
            .map(crate::quantity::Nanoseconds::new)
    }

    pub fn still_idle(
        &self,
        agent: ProcessKey,
        record: &SessionRecord,
        now: crate::time::WallTime,
    ) -> bool {
        now >= self.observed_at
            && Self::observe(agent, self.kind, record, self.observed_at).as_ref() == Some(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFacts {
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub idle: Option<IdleSessionEvidence>,
    pub markers: SessionMarkers,
    pub attribution: SessionAttribution,
    pub leftover: bool,
}

impl SessionFacts {
    pub fn is_leftover(&self) -> bool {
        self.idle.is_none()
            && !self.markers.is_empty()
            && self.attribution == SessionAttribution::Detached
            && self.leftover
    }

    pub fn of(process: &AttributedProcess) -> Self {
        Self {
            idle: None,
            markers: process.markers.clone(),
            attribution: process.attribution,
            leftover: process.leftover,
        }
    }
}

impl ObservationValue for SessionMarkers {
    fn accepts_unit(unit: &Unit) -> bool {
        matches!(unit, Unit::State)
    }
}

#[cfg(test)]
mod tests {
    use super::{AGENT_TABLE, AgentKind, SessionMarker, SessionMarkers, marker_names};

    #[test]
    fn the_table_is_in_the_order_of_the_kinds_and_each_entry_is_consistent() {
        for (index, entry) in AGENT_TABLE.iter().enumerate() {
            assert_eq!(entry.kind.entry(), &AGENT_TABLE[index]);
            assert_ne!(entry.marker_names.len(), 0);
            assert_ne!(entry.command_names.len(), 0);
            for name in entry.session_identifier_names {
                assert!(entry.marker_names.contains(name));
            }
            assert!(entry.source.starts_with("https://"));
        }
        assert!(AGENT_TABLE.len() > 1, "the table has more than one agent");
    }

    #[test]
    fn markers_come_from_the_names_of_the_table_only() {
        let markers: SessionMarkers =
            SessionMarkers::from_names(["PATH", "GEMINI_CLI", "CLAUDECODE", "HOME"]);
        assert_eq!(
            markers.markers,
            vec![SessionMarker {
                kind: AgentKind::GeminiCli,
                session_identifier: false,
            }]
        );
        assert_eq!(
            SessionMarkers::from_names(["CLAUDECODE", "gemini_cli"]),
            SessionMarkers::default()
        );
    }

    #[test]
    fn a_session_identifier_name_is_recorded_without_its_value() {
        let markers: SessionMarkers =
            SessionMarkers::from_names(["CLAUDE_CODE_SESSION_ID", "GEMINI_CLI"]);
        assert_eq!(
            markers.of(AgentKind::ClaudeCode),
            Some(&SessionMarker {
                kind: AgentKind::ClaudeCode,
                session_identifier: true,
            })
        );
        assert_eq!(
            markers.kinds(),
            vec![AgentKind::ClaudeCode, AgentKind::GeminiCli]
        );
        let child: SessionMarkers = SessionMarkers::from_names(["CLAUDE_CODE_CHILD_SESSION"]);
        assert_eq!(
            child
                .of(AgentKind::ClaudeCode)
                .map(|marker| marker.session_identifier),
            Some(false)
        );
    }

    #[test]
    fn each_marker_name_is_listed_once() {
        let names: Vec<&str> = marker_names();
        assert_eq!(
            names,
            vec![
                "CLAUDE_CODE_CHILD_SESSION",
                "CLAUDE_CODE_SESSION_ID",
                "GEMINI_CLI"
            ]
        );
    }

    #[test]
    fn the_json_form_has_the_kind_and_no_value() {
        let markers: SessionMarkers = SessionMarkers::from_names(["CLAUDE_CODE_SESSION_ID"]);
        assert_eq!(
            serde_json::to_value(&markers).unwrap(),
            serde_json::json!({"markers": [{"kind": "claude_code", "session_identifier": true}]})
        );
    }
}
