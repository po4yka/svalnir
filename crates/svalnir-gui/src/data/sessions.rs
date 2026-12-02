//! The coding-agent sessions of the Applications screen (`SES-07`): one card
//! for each session of the session report of the agent library, with the
//! session record of an open session and the processes with a marker.
//!
//! The attribution is evidence for a person before a stop
//! (`docs/RESOURCE_MODEL.md` section 11). It is not a membership of an
//! application group, and the sum of the footprints of a session is not the
//! memory that a stop returns.

use super::model::Measured;
use std::{collections::BTreeMap, time::SystemTime};
use svalnir_core::session::{
    AgentKind, ProcessKey, RecordReading, SessionAttribution, SessionReport, SessionState,
    SessionStatus, project_name,
};

/// The display name of an agent kind.
#[must_use]
pub const fn kind_label(kind: AgentKind) -> &'static str {
    match kind {
        AgentKind::ClaudeCode => "Claude Code",
        AgentKind::GeminiCli => "Gemini CLI",
    }
}

/// The record line of a session card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordLine {
    /// A closed or an unknown set: no agent, so no record.
    NotApplicable,
    /// The record of the agent of an open session.
    Status {
        /// The status text: "busy", "idle", another text, or "no status".
        text: String,
        /// The agent works on a request: an end of the session loses the
        /// work in progress.
        busy: bool,
        /// When the status was set.
        since: Option<SystemTime>,
    },
    /// The open session has no record that is evidence; the text says why.
    Missing(String),
}

/// One process with a marker of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcessRow {
    /// The process ID.
    pub pid: i32,
    /// The last component of the executable path, when the inventory has it.
    pub name: Option<String>,
    /// "attached", "detached", or "unknown".
    pub attribution: &'static str,
    /// The process is a leftover of a closed session.
    pub leftover: bool,
    /// The bundle identifier of the application that macOS attributes the
    /// process to. A stop of leftovers does not stop such a process.
    pub application: Option<String>,
    /// The inventory of the reading has the process with the same start
    /// time.
    pub in_inventory: bool,
    /// The physical footprint.
    pub footprint: Measured<u64>,
}

impl SessionProcessRow {
    /// A leftover that a stop of leftovers can bind: in the inventory and
    /// with no application association. A protection can still leave it
    /// out of the plan.
    #[must_use]
    pub const fn stoppable(&self) -> bool {
        self.leftover && self.in_inventory && self.application.is_none()
    }

    /// Why a stop of leftovers does not bind this leftover, when it does
    /// not.
    #[must_use]
    pub fn not_stopped_reason(&self) -> Option<String> {
        if !self.leftover {
            return None;
        }
        if let Some(application) = &self.application {
            return Some(format!("attributed to application {application}"));
        }
        (!self.in_inventory).then(|| "not in the process inventory of this reading".to_owned())
    }
}

/// One session card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCard {
    /// The session identity of `processes sessions`, for example
    /// `ses-claude_code-closed`.
    pub id: String,
    /// The kind of the agent.
    pub kind: AgentKind,
    /// The state of the session.
    pub state: SessionState,
    /// The project name of the record, when an open session has one.
    pub project: Option<String>,
    /// The working directory of the record, for display.
    pub directory: Option<String>,
    /// The record line.
    pub record: RecordLine,
    /// The process ID of the agent of an open session.
    pub agent: Option<i32>,
    /// The processes with a marker.
    pub processes: Vec<SessionProcessRow>,
    /// The sum of the measured footprints of the processes.
    pub footprint: Measured<u64>,
    /// The number of processes with no footprint value; the sum does not
    /// include them.
    pub unmeasured: usize,
}

impl SessionCard {
    /// The title of the card: the project name, else the working directory,
    /// else the agent and the state.
    #[must_use]
    pub fn title(&self) -> String {
        if let Some(project) = &self.project {
            return project.clone();
        }
        if let Some(directory) = &self.directory {
            return directory.clone();
        }
        match self.state {
            SessionState::Closed => format!("Closed sessions of {}", kind_label(self.kind)),
            SessionState::Unknown => format!("Sessions of {} not known", kind_label(self.kind)),
            SessionState::Open => match self.agent {
                Some(pid) => format!("{} session, agent PID {pid}", kind_label(self.kind)),
                None => format!("{} session", kind_label(self.kind)),
            },
        }
    }

    /// The number of leftovers that a stop of leftovers can bind.
    #[must_use]
    pub fn stoppable(&self) -> usize {
        self.processes
            .iter()
            .filter(|process| process.stoppable())
            .count()
    }

    /// The session is open and its record says that the agent is busy.
    #[must_use]
    pub const fn busy(&self) -> bool {
        matches!(self.record, RecordLine::Status { busy: true, .. })
    }
}

/// The sessions of one reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionsSnapshot {
    /// When the reading was taken.
    pub captured_at: SystemTime,
    /// The cards: closed sessions first, then open ones with the longest
    /// idle first, then unknown ones ([`order_cards`]).
    pub cards: Vec<SessionCard>,
    /// The processes of the user whose marker or start time is not known.
    pub unreadable: usize,
    /// The session snapshot had each process of the user.
    pub complete: bool,
    /// The label of the source.
    pub source: &'static str,
}

impl SessionsSnapshot {
    /// The number of leftovers of all closed sessions that a stop of
    /// leftovers can bind.
    #[must_use]
    pub fn stoppable(&self) -> usize {
        self.cards
            .iter()
            .filter(|card| card.state == SessionState::Closed)
            .map(SessionCard::stoppable)
            .sum()
    }
}

impl super::records::Captured for SessionsSnapshot {
    fn captured_at(&self) -> SystemTime {
        self.captured_at
    }
}

/// The idle time of an open card at `now`: an idle status and its time.
fn idle_since(card: &SessionCard) -> Option<SystemTime> {
    match &card.record {
        RecordLine::Status {
            text, since, busy, ..
        } if !busy && text == "idle" => *since,
        _ => None,
    }
}

/// Orders the cards: closed sessions first, then open ones (the longest
/// idle first, then the open sessions with no idle time), then unknown
/// ones. Each group keeps the order of the identities.
pub fn order_cards(cards: &mut [SessionCard]) {
    cards.sort_by(|left, right| {
        let rank = |card: &SessionCard| match card.state {
            SessionState::Closed => 0_u8,
            SessionState::Open => 1,
            SessionState::Unknown => 2,
        };
        rank(left).cmp(&rank(right)).then_with(|| {
            // An earlier start of the idle status is a longer idle time; a
            // card with no idle time comes after each idle one.
            match (idle_since(left), idle_since(right)) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
            .then_with(|| left.id.cmp(&right.id))
        })
    });
}

/// The record line and the directory of one reading of a session record.
fn record_line(reading: Option<&RecordReading>) -> (RecordLine, Option<String>, Option<String>) {
    match reading {
        None => (
            RecordLine::Missing("The session record was not read.".to_owned()),
            None,
            None,
        ),
        Some(RecordReading::NoSource) => (
            RecordLine::Missing("This agent has no session record source.".to_owned()),
            None,
            None,
        ),
        Some(RecordReading::Absent) => (
            RecordLine::Missing("The agent has no session record.".to_owned()),
            None,
            None,
        ),
        Some(RecordReading::Unavailable { reason }) => (
            RecordLine::Missing(format!("The session record is not available: {reason}.")),
            None,
            None,
        ),
        Some(RecordReading::Present { record }) => (
            RecordLine::Status {
                text: record.status.text().to_owned(),
                busy: record.status == SessionStatus::Busy,
                since: record.status_since.map(super::live_records::system_time),
            },
            project_name(&record.working_directory),
            Some(record.working_directory.display_label()),
        ),
    }
}

/// The inventory facts of one process for a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryFacts {
    /// The last component of the executable path.
    pub name: Option<String>,
    /// The bundle identifier of an application association.
    pub application: Option<String>,
    /// The physical footprint.
    pub footprint: Measured<u64>,
}

/// The snapshot of the sessions of `report`, with the inventory facts of
/// each process (`inventory`, keyed by generation) and the session record of
/// each open session (`records`, keyed by the agent).
#[must_use]
pub fn session_rows(
    captured_at: SystemTime,
    report: &SessionReport,
    inventory: &BTreeMap<ProcessKey, InventoryFacts>,
    records: &BTreeMap<ProcessKey, RecordReading>,
    source: &'static str,
) -> SessionsSnapshot {
    let mut cards: Vec<SessionCard> = report
        .sessions
        .iter()
        .map(|session| {
            let processes: Vec<SessionProcessRow> = session
                .processes
                .iter()
                .filter_map(|key| report.process(key))
                .map(|process| {
                    let facts: Option<&InventoryFacts> = inventory.get(&process.process);
                    SessionProcessRow {
                        pid: process.process.pid.get(),
                        name: facts.and_then(|facts| facts.name.clone()),
                        attribution: match process.attribution {
                            SessionAttribution::Attached => "attached",
                            SessionAttribution::Detached => "detached",
                            SessionAttribution::Unknown => "unknown",
                        },
                        leftover: process.leftover,
                        application: facts.and_then(|facts| facts.application.clone()),
                        in_inventory: facts.is_some(),
                        footprint: facts.map_or_else(
                            || {
                                Measured::Unavailable(
                                    "the process is not in the inventory of this reading"
                                        .to_owned(),
                                )
                            },
                            |facts| facts.footprint.clone(),
                        ),
                    }
                })
                .collect();
            let measured: Vec<u64> = processes
                .iter()
                .filter_map(|row| row.footprint.value().copied())
                .collect();
            let (record, project, directory) = match session.state {
                SessionState::Open => {
                    record_line(session.agent.as_ref().and_then(|agent| records.get(agent)))
                }
                _ => (RecordLine::NotApplicable, None, None),
            };
            SessionCard {
                id: session.id.to_string(),
                kind: session.kind,
                state: session.state,
                project,
                directory,
                record,
                agent: session.agent.map(|agent| agent.pid.get()),
                footprint: if measured.is_empty() {
                    Measured::Unavailable(
                        "no process of the session has a footprint value".to_owned(),
                    )
                } else {
                    Measured::Value(measured.iter().sum())
                },
                unmeasured: processes.len() - measured.len(),
                processes,
            }
        })
        .collect();
    order_cards(&mut cards);
    SessionsSnapshot {
        captured_at,
        cards,
        unreadable: report.unreadable,
        complete: report.complete,
        source,
    }
}

/// The label of the live source.
const SOURCE: &str = "in-process collection";

/// Reads the sessions of the current user in this process: one inventory,
/// one session snapshot of the same collector, and the session record of
/// each open session below the home directory of the account record.
///
/// # Errors
///
/// Returns the reason when the inventory cannot be read.
pub(crate) fn read_sessions(
    host: &svalnir_agent::observe::Host,
) -> Result<SessionsSnapshot, String> {
    use svalnir_agent::platform::process::{ProcessRecord, session_records};
    use svalnir_core::process::ProcessAssociation;
    let collector = super::live_records::process_collector(host)?;
    let snapshot = collector.collect().map_err(|error| error.to_string())?;
    let report: SessionReport = svalnir_agent::observe::session_report(collector.source());
    let home = svalnir_agent::platform::account::verify_process_home().ok();
    let records: BTreeMap<ProcessKey, RecordReading> = session_records(&report, home.as_deref());
    let inventory: BTreeMap<ProcessKey, InventoryFacts> = snapshot
        .records
        .iter()
        .map(|record: &ProcessRecord| {
            (
                ProcessKey {
                    pid: record.identity.pid,
                    start_time: record.identity.start_time,
                },
                InventoryFacts {
                    name: record.display_label(),
                    application: match &record.identity.association {
                        ProcessAssociation::Application {
                            bundle_identifier, ..
                        } => Some(bundle_identifier.clone()),
                        _ => None,
                    },
                    footprint: super::live_records::observed_bytes(&record.metrics.footprint),
                },
            )
        })
        .collect();
    Ok(session_rows(
        super::live_records::system_time(snapshot.captured_at),
        &report,
        &inventory,
        &records,
        SOURCE,
    ))
}

/// One process row of a fixture card.
fn fixture_row(
    pid: i32,
    name: &str,
    attribution: &'static str,
    leftover: bool,
    megabytes: Option<u64>,
) -> SessionProcessRow {
    SessionProcessRow {
        pid,
        name: Some(name.to_owned()),
        attribution,
        leftover,
        application: None,
        in_inventory: true,
        footprint: megabytes.map_or_else(
            || Measured::Unavailable("the process exited during the reading".to_owned()),
            |megabytes| Measured::Value(megabytes * 1_000_000),
        ),
    }
}

/// One fixture card, with the sum of the footprints of its processes.
fn fixture_card(
    id: &str,
    kind: AgentKind,
    state: SessionState,
    project: Option<&str>,
    record: RecordLine,
    agent: Option<i32>,
    processes: Vec<SessionProcessRow>,
) -> SessionCard {
    let measured: Vec<u64> = processes
        .iter()
        .filter_map(|row| row.footprint.value().copied())
        .collect();
    SessionCard {
        id: id.to_owned(),
        kind,
        state,
        project: project.map(str::to_owned),
        directory: project.map(|name| format!("/Users/fixture/Projects/{name}")),
        record,
        agent,
        unmeasured: processes.len() - measured.len(),
        footprint: if measured.is_empty() {
            Measured::Unavailable("no process of the session has a footprint value".to_owned())
        } else {
            Measured::Value(measured.iter().sum())
        },
        processes,
    }
}

/// The sessions of a fixture scenario. Values are not measurements. The
/// healthy scenario has a closed set with three leftovers (one attributed
/// to an application, which a stop does not stop), two idle open sessions,
/// a busy open session, and an unknown set; the agent-absent scenario has
/// no session; the unavailable scenario has no reading.
///
/// # Errors
///
/// Returns the reason for the unavailable scenario.
pub(crate) fn fixture(
    scenario: super::fixture::FixtureScenario,
    now: SystemTime,
) -> Result<SessionsSnapshot, String> {
    use super::fixture::FixtureScenario;
    use std::time::Duration;
    if scenario == FixtureScenario::Unavailable {
        return Err("the session reading is not available in this fixture".to_owned());
    }
    let ago = |minutes: u64| now.checked_sub(Duration::from_mins(minutes));
    let row = fixture_row;
    let card = fixture_card;
    let mut cards: Vec<SessionCard> = Vec::new();
    if scenario != FixtureScenario::AgentAbsent {
        let mut attributed = row(5120, "node", "detached", true, Some(96));
        attributed.application = Some("com.example.terminal".to_owned());
        cards.push(card(
            "ses-claude_code-closed",
            AgentKind::ClaudeCode,
            SessionState::Closed,
            None,
            RecordLine::NotApplicable,
            None,
            vec![
                row(4811, "node", "detached", true, Some(412)),
                row(4870, "esbuild", "detached", true, Some(38)),
                attributed,
            ],
        ));
        cards.push(card(
            "ses-claude_code-3120-1796100000000000",
            AgentKind::ClaudeCode,
            SessionState::Open,
            Some("harbor-api"),
            RecordLine::Status {
                text: "idle".to_owned(),
                busy: false,
                since: ago(95),
            },
            Some(3120),
            vec![row(3188, "python3", "attached", false, Some(210))],
        ));
        cards.push(card(
            "ses-claude_code-3420-1796103000000000",
            AgentKind::ClaudeCode,
            SessionState::Open,
            Some("ledger-web"),
            RecordLine::Status {
                text: "idle".to_owned(),
                busy: false,
                since: ago(12),
            },
            Some(3420),
            vec![
                row(3466, "node", "attached", false, Some(640)),
                row(3471, "node", "attached", false, None),
            ],
        ));
        cards.push(card(
            "ses-claude_code-3900-1796106000000000",
            AgentKind::ClaudeCode,
            SessionState::Open,
            Some("svalnir"),
            RecordLine::Status {
                text: "busy".to_owned(),
                busy: true,
                since: ago(2),
            },
            Some(3900),
            vec![row(3955, "cargo", "attached", false, Some(1250))],
        ));
        cards.push(card(
            "ses-gemini_cli-unknown",
            AgentKind::GeminiCli,
            SessionState::Unknown,
            None,
            RecordLine::NotApplicable,
            None,
            vec![row(6011, "node", "unknown", false, Some(74))],
        ));
    }
    order_cards(&mut cards);
    let captured_at: SystemTime = if scenario == FixtureScenario::Stale {
        now.checked_sub(Duration::from_mins(12)).unwrap_or(now)
    } else {
        now
    };
    Ok(SessionsSnapshot {
        captured_at,
        cards,
        unreadable: 2,
        complete: true,
        source: "fixture",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn card(id: &str, state: SessionState, record: RecordLine) -> SessionCard {
        SessionCard {
            id: id.to_owned(),
            kind: AgentKind::ClaudeCode,
            state,
            project: None,
            directory: None,
            record,
            agent: None,
            processes: Vec::new(),
            footprint: Measured::Unavailable("x".to_owned()),
            unmeasured: 0,
        }
    }

    fn status(text: &str, since_secs: Option<u64>) -> RecordLine {
        RecordLine::Status {
            text: text.to_owned(),
            busy: text == "busy",
            since: since_secs.map(|secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
        }
    }

    #[test]
    fn closed_come_first_then_the_longest_idle_then_unknown() {
        let mut cards = vec![
            card("u", SessionState::Unknown, RecordLine::NotApplicable),
            card("o-busy", SessionState::Open, status("busy", Some(10))),
            card("o-idle-new", SessionState::Open, status("idle", Some(500))),
            card("c", SessionState::Closed, RecordLine::NotApplicable),
            card("o-idle-old", SessionState::Open, status("idle", Some(100))),
            card(
                "o-missing",
                SessionState::Open,
                RecordLine::Missing("no".to_owned()),
            ),
        ];
        order_cards(&mut cards);
        let ids: Vec<&str> = cards.iter().map(|card| card.id.as_str()).collect();
        assert_eq!(
            ids,
            ["c", "o-idle-old", "o-idle-new", "o-busy", "o-missing", "u"]
        );
    }

    #[test]
    fn a_leftover_attributed_to_an_application_is_not_stoppable_and_says_why() {
        let row = SessionProcessRow {
            pid: 7,
            name: Some("node".to_owned()),
            attribution: "detached",
            leftover: true,
            application: Some("com.example.terminal".to_owned()),
            in_inventory: true,
            footprint: Measured::Value(1),
        };
        assert!(!row.stoppable());
        assert_eq!(
            row.not_stopped_reason().as_deref(),
            Some("attributed to application com.example.terminal")
        );
        let gone = SessionProcessRow {
            application: None,
            in_inventory: false,
            ..row.clone()
        };
        assert!(!gone.stoppable());
        let plain = SessionProcessRow {
            application: None,
            ..row
        };
        assert!(plain.stoppable());
        assert_eq!(plain.not_stopped_reason(), None);
    }

    #[test]
    fn the_title_prefers_the_project_then_the_directory() {
        let mut open = card("o", SessionState::Open, status("idle", None));
        open.agent = Some(42);
        assert_eq!(open.title(), "Claude Code session, agent PID 42");
        open.directory = Some("/Users/a/p/alpha".to_owned());
        assert_eq!(open.title(), "/Users/a/p/alpha");
        open.project = Some("alpha".to_owned());
        assert_eq!(open.title(), "alpha");
        let closed = card("c", SessionState::Closed, RecordLine::NotApplicable);
        assert_eq!(closed.title(), "Closed sessions of Claude Code");
    }
}
