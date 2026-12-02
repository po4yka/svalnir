//! Coding-agent sessions: the agent table, the session marker of a process
//! generation, and the session attribution of a process snapshot
//! ([`attribute_sessions`]).
//!
//! Owning specification: `docs/RESOURCE_MODEL.md` section 11, "Coding-agent
//! sessions". A coding agent gives an environment variable, the session
//! marker, to each process that it starts. The collector of the agent
//! library compares the names of the environment strings of one process
//! with the marker names of [`AGENT_TABLE`] only. It keeps, returns, and
//! logs no other string and no value: a [`SessionMarkers`] value has the
//! agent kinds and, for each kind, whether a name of a session identifier
//! was present. It never has the identifier itself.
//!
//! Each name of the table comes from the documentation of its agent, which
//! [`AgentEntry::source`] names. The specification records the same names
//! with their sources.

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

/// A coding agent that the table supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    /// Claude Code.
    ClaudeCode,
    /// Gemini CLI.
    GeminiCli,
}

impl AgentKind {
    /// The stable text of the kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::GeminiCli => "gemini_cli",
        }
    }

    /// The entry of the kind in [`AGENT_TABLE`].
    pub fn entry(self) -> &'static AgentEntry {
        match self {
            Self::ClaudeCode => &AGENT_TABLE[0],
            Self::GeminiCli => &AGENT_TABLE[1],
        }
    }
}

/// One supported coding agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentEntry {
    /// The kind of the agent.
    pub kind: AgentKind,
    /// The names of the environment variables that the agent gives to the
    /// processes that it starts. The presence of one name is the marker of
    /// the kind; the value is not read.
    pub marker_names: &'static [&'static str],
    /// The marker names whose value is the identifier of a session. Each
    /// one is also in [`marker_names`](Self::marker_names).
    pub session_identifier_names: &'static [&'static str],
    /// The documented names of the command of the agent. A process whose
    /// executable path has a component with one of these names is an agent
    /// process generation of the kind.
    pub command_names: &'static [&'static str],
    /// The executable file names of an interpreter that a documented
    /// install of the agent runs through. Such a process with no marker of
    /// the kind can be an agent process generation that the path does not
    /// show, so it makes the liveness of the kind unknown.
    pub interpreter_names: &'static [&'static str],
    /// The documentation that gives the names.
    pub source: &'static str,
    /// The session record of the agent, when a source reads it
    /// (`docs/RESOURCE_MODEL.md` section 11). `None`: no record is read for
    /// the kind.
    pub record: Option<RecordSource>,
}

/// The supported coding agents, in the order of [`AgentKind`].
///
/// Claude Code also sets `CLAUDECODE`, but its documentation says that IDE
/// extensions set that variable in their integrated terminals too, so it is
/// not a marker of a process that Claude Code started.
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

/// Each marker name of the table, once, in the order of the table.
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

/// The session marker of one agent kind in the environment of a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMarker {
    /// The kind of the agent.
    pub kind: AgentKind,
    /// A name of a session identifier of the kind was present. The value
    /// is not read.
    pub session_identifier: bool,
}

/// The session markers of one process generation: one entry for each
/// agent kind with a marker name in its environment, sorted by kind. An
/// empty list means that the environment was read in full and has no
/// marker name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMarkers {
    /// The markers, sorted by kind, one for each kind.
    pub markers: Vec<SessionMarker>,
}

impl SessionMarkers {
    /// The markers of the environment variable names `present`. A name that
    /// is not a marker name of the table is ignored.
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

    /// The marker of `kind`, when the process has one.
    pub fn of(&self, kind: AgentKind) -> Option<&SessionMarker> {
        self.markers.iter().find(|marker| marker.kind == kind)
    }

    /// The kinds with a marker, sorted.
    pub fn kinds(&self) -> Vec<AgentKind> {
        self.markers.iter().map(|marker| marker.kind).collect()
    }

    /// The process has no marker.
    pub fn is_empty(&self) -> bool {
        self.markers.is_empty()
    }
}

/// The session facts of a process target that a stop plan seals: the
/// markers of the process, its attribution, and whether it was a leftover
/// at the reading of the plan (`docs/RESOURCE_MODEL.md` section 11). The
/// executor reads them again immediately before each signal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFacts {
    /// The markers: the agent kinds, never a value.
    pub markers: SessionMarkers,
    /// The attribution.
    pub attribution: SessionAttribution,
    /// The process was a leftover of a closed session.
    pub leftover: bool,
}

impl SessionFacts {
    /// The facts of a leftover: at least one marker, `detached`, and the
    /// leftover condition true. Only such facts permit the limit of the rule
    /// "System executable" for a manual stop.
    pub fn is_leftover(&self) -> bool {
        !self.markers.is_empty()
            && self.attribution == SessionAttribution::Detached
            && self.leftover
    }

    /// The facts of an attributed process of a report.
    pub fn of(process: &AttributedProcess) -> Self {
        Self {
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
