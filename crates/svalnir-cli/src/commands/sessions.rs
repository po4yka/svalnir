//! `processes sessions`: the coding-agent sessions of the current user and
//! the processes that they started (`docs/INTERFACES.md` section 4,
//! `docs/RESOURCE_MODEL.md` section 11).
//!
//! The command reads the host in this process and changes nothing. It reads
//! the names of the environment strings of each process of the user and
//! compares them with the marker names of the agent table only: the output
//! has the agent kind of a marker and never a value, an environment string,
//! or an argument. A process label is the last component of the executable
//! path.
//!
//! The attribution is evidence for a person before a manual stop. It is not
//! a policy input and not a membership in an application group.

use std::collections::BTreeMap;

use serde::Serialize;
use svalnir_agent::platform::process::{
    DEFAULT_MAX_DESCRIPTORS, DEFAULT_MAX_PORTS, ListeningPorts, ProcessContext, ProcessRecord,
    ProcessSnapshot,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ProcessGenerationId;
use svalnir_core::observation::Observation;
use svalnir_core::process::{Pid, ProcessAssociation};
use svalnir_core::quantity::Bytes;
use svalnir_core::session::{
    AgentKind, AgentLiveness, AttributedProcess, ProcessKey, RecordReading, Session,
    SessionAttribution, SessionMarkers, SessionReport, SessionState, project_name,
};
use svalnir_core::time::WallTime;

use super::{CommandFailure, Invocation};
use crate::cli::{ProcessesSessionsArgs, SessionStateFilter};
use crate::host::ScopeCoverage;
use crate::output::{ErrorBody, ExitStatus, Kind};
use crate::text::{escape, observed, observed_bytes, put_line, table, unavailable};

/// The statement about the attribution in each result.
pub(crate) const SESSION_NOTE: &str = "A session marker is an environment variable that a coding agent gives to the processes that it starts; only its name is read. The attribution is evidence for a person before a stop. It is not a policy input, and the footprint sum of a session is not the memory that a stop returns.";

/// The statement about a leftover in each result.
const LEFTOVER_NOTE: &str = "A leftover is a detached process with a marker of a kind with no live agent. A detached process of a kind whose agent is alive, or whose liveness is not known, is not a leftover.";

/// The context of one listed process.
#[derive(Debug, Clone, Serialize)]
struct ContextView {
    /// The reason the collector made no context sample.
    not_collected: Option<String>,
    working_directory: Option<Observation<LosslessPath>>,
    listening_tcp_ports: Option<Observation<ListeningPorts>>,
}

/// One process with a marker.
#[derive(Debug, Clone, Serialize)]
struct ProcessView {
    /// The identity for `processes show --target`, when the inventory of
    /// this invocation has the generation.
    target_id: Option<ProcessGenerationId>,
    pid: Pid,
    /// The last component of the executable path. Presentation data only.
    label: Option<String>,
    /// The agent kinds of the markers, never a value.
    markers: SessionMarkers,
    attribution: SessionAttribution,
    leftover: bool,
    /// The bundle identifier of the application that macOS attributes the
    /// process to, for example through its responsible process. A stop of
    /// leftovers does not stop such a process.
    application: Option<String>,
    footprint: Option<Observation<Bytes>>,
    /// With `--context` only.
    context: Option<ContextView>,
}

/// The agent process generation of an open session.
#[derive(Debug, Clone, Serialize)]
struct AgentView {
    target_id: Option<ProcessGenerationId>,
    pid: Pid,
    label: Option<String>,
}

/// One session.
#[derive(Debug, Clone, Serialize)]
struct SessionView {
    session_id: String,
    kind: AgentKind,
    state: SessionState,
    agent: Option<AgentView>,
    /// The session record of the agent of an open session
    /// (`docs/RESOURCE_MODEL.md` section 11, "Session record"); `null` for
    /// a closed or an unknown set.
    record: Option<RecordReading>,
    /// The last component of the working directory of the record.
    project: Option<String>,
    processes: Vec<ProcessView>,
    /// The agent process generation, for the records.
    #[serde(skip)]
    agent_key: Option<ProcessKey>,
}

/// The liveness of the agent of one kind.
#[derive(Debug, Clone, Serialize)]
struct LivenessView {
    kind: AgentKind,
    liveness: AgentLiveness,
}

/// The result of `processes sessions`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SessionsView {
    state: &'static str,
    captured_at: WallTime,
    sessions: Vec<SessionView>,
    leftover_count: usize,
    liveness: Vec<LivenessView>,
    /// Processes of the user whose marker or start time is not known.
    unreadable_processes: usize,
    context_included: bool,
    note: &'static str,
    leftover_note: &'static str,
    pub(crate) coverage: ScopeCoverage,
}

const fn filter_text(filter: SessionStateFilter) -> &'static str {
    match filter {
        SessionStateFilter::Closed => "closed",
        SessionStateFilter::Open => "open",
        SessionStateFilter::Unknown => "unknown",
        SessionStateFilter::All => "all",
    }
}

const fn selected(filter: SessionStateFilter, state: SessionState) -> bool {
    matches!(
        (filter, state),
        (SessionStateFilter::All, _)
            | (SessionStateFilter::Closed, SessionState::Closed)
            | (SessionStateFilter::Open, SessionState::Open)
            | (SessionStateFilter::Unknown, SessionState::Unknown)
    )
}

/// The display order: closed, open, then unknown.
const fn state_rank(state: SessionState) -> u8 {
    match state {
        SessionState::Closed => 0,
        SessionState::Open => 1,
        SessionState::Unknown => 2,
    }
}

fn record_of<'a>(snapshot: &'a ProcessSnapshot, key: &ProcessKey) -> Option<&'a ProcessRecord> {
    snapshot
        .find_pid(key.pid)
        .filter(|record| record.identity.start_time == key.start_time)
}

const fn liveness_text(liveness: AgentLiveness) -> &'static str {
    match liveness {
        AgentLiveness::Alive => "alive",
        AgentLiveness::NotAlive => "not alive",
        AgentLiveness::Unknown => "unknown",
    }
}

/// The listed processes: the processes of the selected sessions, once.
pub(crate) fn listed_processes(
    report: &SessionReport,
    filter: SessionStateFilter,
) -> Vec<ProcessKey> {
    let mut keys: Vec<ProcessKey> = report
        .sessions
        .iter()
        .filter(|session| selected(filter, session.state))
        .flat_map(|session| session.processes.iter().copied())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

impl SessionsView {
    pub(crate) fn new(
        snapshot: &ProcessSnapshot,
        report: &SessionReport,
        filter: SessionStateFilter,
        contexts: Option<&BTreeMap<ProcessKey, Result<ProcessContext, String>>>,
    ) -> Self {
        let mut coverage = ScopeCoverage::new();
        if !report.complete {
            coverage.missing("session snapshot (a process of the user could not be read)");
        }
        let process_view = |attributed: &AttributedProcess| {
            let record: Option<&ProcessRecord> = record_of(snapshot, &attributed.process);
            ProcessView {
                target_id: record.map(|record| record.identity.generation_id.clone()),
                pid: attributed.process.pid,
                label: record.and_then(ProcessRecord::display_label),
                markers: attributed.markers.clone(),
                attribution: attributed.attribution,
                leftover: attributed.leftover,
                application: record.and_then(|record| match &record.identity.association {
                    ProcessAssociation::Application {
                        bundle_identifier, ..
                    } => Some(bundle_identifier.clone()),
                    _ => None,
                }),
                footprint: record.map(|record| record.metrics.footprint.clone()),
                context: contexts.map(|contexts| match contexts.get(&attributed.process) {
                    Some(Ok(context)) => ContextView {
                        not_collected: None,
                        working_directory: Some(context.working_directory.clone()),
                        listening_tcp_ports: Some(context.listening_ports.clone()),
                    },
                    Some(Err(reason)) => ContextView {
                        not_collected: Some(reason.clone()),
                        working_directory: None,
                        listening_tcp_ports: None,
                    },
                    None => ContextView {
                        not_collected: Some("not_in_inventory".to_owned()),
                        working_directory: None,
                        listening_tcp_ports: None,
                    },
                }),
            }
        };
        let mut chosen: Vec<&Session> = report
            .sessions
            .iter()
            .filter(|session| selected(filter, session.state))
            .collect();
        chosen.sort_by_key(|session| (state_rank(session.state), session.id));
        let sessions: Vec<SessionView> = chosen
            .into_iter()
            .map(|session| SessionView {
                session_id: session.id.to_string(),
                kind: session.kind,
                state: session.state,
                agent: session.agent.map(|agent| {
                    let record: Option<&ProcessRecord> = record_of(snapshot, &agent);
                    AgentView {
                        target_id: record.map(|record| record.identity.generation_id.clone()),
                        pid: agent.pid,
                        label: record.and_then(ProcessRecord::display_label),
                    }
                }),
                record: None,
                project: None,
                agent_key: session.agent,
                processes: session
                    .processes
                    .iter()
                    .filter_map(|key| report.process(key))
                    .map(process_view)
                    .collect(),
            })
            .collect();
        Self {
            state: filter_text(filter),
            captured_at: snapshot.captured_at,
            sessions,
            leftover_count: report
                .processes
                .iter()
                .filter(|process| process.leftover)
                .count(),
            liveness: report
                .liveness
                .iter()
                .map(|(kind, liveness)| LivenessView {
                    kind: *kind,
                    liveness: *liveness,
                })
                .collect(),
            unreadable_processes: report.unreadable,
            context_included: contexts.is_some(),
            note: SESSION_NOTE,
            leftover_note: LEFTOVER_NOTE,
            coverage,
        }
    }

    /// The view with the session record of the agent of each open session.
    pub(crate) fn with_records(mut self, records: &BTreeMap<ProcessKey, RecordReading>) -> Self {
        for session in &mut self.sessions {
            let Some(reading) = session.agent_key.and_then(|key| records.get(&key)) else {
                continue;
            };
            session.project = reading
                .record()
                .and_then(|record| project_name(&record.working_directory));
            session.record = Some(reading.clone());
        }
        self
    }

    pub(crate) fn render(&self) -> String {
        let mut out = String::new();
        put_line!(
            out,
            "Coding-agent sessions of the current user ({}), at {}",
            self.state,
            self.captured_at
        );
        let liveness: Vec<String> = self
            .liveness
            .iter()
            .map(|entry| format!("{} {}", entry.kind.as_str(), liveness_text(entry.liveness)))
            .collect();
        put_line!(out, "Agents: {}.", liveness.join(", "));
        put_line!(out, "Leftovers: {}.", self.leftover_count);
        if self.sessions.is_empty() {
            put_line!(out, "\nNo session in this state.");
        }
        for session in &self.sessions {
            out.push('\n');
            let agent: String = session.agent.as_ref().map_or_else(String::new, |agent| {
                format!(
                    ", agent PID {} ({})",
                    agent.pid.get(),
                    agent
                        .label
                        .as_deref()
                        .map_or_else(|| "-".to_owned(), escape)
                )
            });
            put_line!(
                out,
                "Session {}: {}, {}{}",
                session.session_id,
                session.kind.as_str(),
                session.state.as_str(),
                agent
            );
            if let Some(record) = &session.record {
                put_line!(out, "  {}", record_text(record, session.project.as_deref()));
            }
            if session.processes.is_empty() {
                put_line!(out, "  No process with a marker.");
                continue;
            }
            let rows: Vec<Vec<String>> = session
                .processes
                .iter()
                .map(|process| {
                    vec![
                        process.pid.get().to_string(),
                        process
                            .label
                            .as_deref()
                            .map_or_else(|| "-".to_owned(), escape),
                        process.attribution.as_str().to_owned(),
                        if process.leftover { "yes" } else { "no" }.to_owned(),
                        process
                            .footprint
                            .as_ref()
                            .map_or_else(|| "-".to_owned(), observed_bytes),
                        process
                            .target_id
                            .as_ref()
                            .map_or_else(|| "-".to_owned(), |id| id.as_str().to_owned()),
                    ]
                })
                .collect();
            out.push_str(&table(
                &[
                    "PID",
                    "NAME",
                    "ATTRIBUTION",
                    "LEFTOVER",
                    "FOOTPRINT",
                    "TARGET ID",
                ],
                &[true, false, false, false, true, false],
                &rows,
            ));
            for process in session.processes.iter().filter(|process| process.leftover) {
                render_not_stopped(&mut out, process);
            }
            for process in &session.processes {
                if let Some(context) = &process.context {
                    render_context(&mut out, process.pid, context);
                }
            }
        }
        out.push('\n');
        if self.unreadable_processes > 0 {
            put_line!(
                out,
                "The marker or the start time of {} processes of the user is not known.",
                self.unreadable_processes
            );
        }
        put_line!(out, "{LEFTOVER_NOTE}");
        put_line!(out, "{SESSION_NOTE}");
        out.push_str(&self.coverage.text_line());
        out
    }
}

/// The line of the session record of an open session.
fn record_text(reading: &RecordReading, project: Option<&str>) -> String {
    match reading {
        RecordReading::NoSource => "No session record source for this agent.".to_owned(),
        RecordReading::Absent => "No session record.".to_owned(),
        RecordReading::Unavailable { reason } => {
            format!("Session record not available ({}).", reason.code())
        }
        RecordReading::Present { record } => {
            let since: String = record
                .status_since
                .map_or_else(String::new, |time| format!(" since {time}"));
            format!(
                "Project {}, status {}{since}, directory {}, session ID {}.",
                project.map_or_else(|| "-".to_owned(), escape),
                escape(record.status.text()),
                record.working_directory.display_label(),
                escape(&record.session_id)
            )
        }
    }
}

/// The line of a leftover that a stop of leftovers does not stop: one that
/// macOS attributes to an application, and one that the inventory of this
/// invocation does not have.
fn render_not_stopped(out: &mut String, process: &ProcessView) {
    if let Some(application) = &process.application {
        put_line!(
            out,
            "  PID {}: attributed to application {}; a stop of leftovers does not stop it.",
            process.pid.get(),
            escape(application)
        );
    } else if process.target_id.is_none() {
        put_line!(
            out,
            "  PID {}: not in the process inventory of this invocation; a stop of leftovers does not stop it.",
            process.pid.get()
        );
    }
}

fn render_context(out: &mut String, pid: Pid, context: &ContextView) {
    let (Some(directory), Some(ports)) = (&context.working_directory, &context.listening_tcp_ports)
    else {
        let reason: &str = context.not_collected.as_deref().unwrap_or("unknown");
        put_line!(
            out,
            "  PID {}: context not collected ({}).",
            pid.get(),
            escape(reason)
        );
        return;
    };
    let ports_text: String = match ports.value() {
        None => unavailable(&ports.reading),
        Some(set) if set.ports.is_empty() => "none".to_owned(),
        Some(set) => {
            let list: Vec<String> = set.ports.iter().map(|port| port.port.to_string()).collect();
            let truncated: &str = if set.truncated { " (truncated)" } else { "" };
            format!("{}{truncated}", list.join(", "))
        }
    };
    put_line!(
        out,
        "  PID {}: directory {}; listening TCP ports {}.",
        pid.get(),
        observed(directory, LosslessPath::display_label),
        ports_text
    );
}

/// The readings of one invocation: the inventory, the session report, the
/// session record of each open session, and, with `--context`, the context
/// of each listed process.
type Reading = (
    ProcessSnapshot,
    SessionReport,
    BTreeMap<ProcessKey, RecordReading>,
    Option<BTreeMap<ProcessKey, Result<ProcessContext, String>>>,
);

/// Reads the inventory, the session report, and, with `context`, the
/// context of each listed process.
#[cfg(target_os = "macos")]
fn collect(filter: SessionStateFilter, context: bool) -> Result<Reading, ErrorBody> {
    use svalnir_agent::platform::process::ContextLimits;

    use crate::host::{Host, collector_unavailable};

    let host: Host = Host::open()?;
    let collector = host.process_collector()?;
    let snapshot: ProcessSnapshot = collector
        .collect()
        .map_err(|error| collector_unavailable(&error.to_string()))?;
    let report: SessionReport = svalnir_agent::observe::session_report(collector.source());
    let home = svalnir_agent::platform::account::verify_process_home().ok();
    let records = svalnir_agent::platform::process::session_records(&report, home.as_deref());
    let contexts = context.then(|| {
        let limits = ContextLimits {
            max_descriptors: DEFAULT_MAX_DESCRIPTORS,
            max_ports: DEFAULT_MAX_PORTS,
        };
        listed_processes(&report, filter)
            .into_iter()
            .filter_map(|key| {
                let record: &ProcessRecord = record_of(&snapshot, &key)?;
                let context = collector
                    .collect_context(&record.identity, limits)
                    .map_err(|error| error.to_string());
                Some((key, context))
            })
            .collect()
    });
    Ok((snapshot, report, records, contexts))
}

#[cfg(not(target_os = "macos"))]
fn collect(_filter: SessionStateFilter, _context: bool) -> Result<Reading, ErrorBody> {
    Err(crate::host::unsupported_platform("processes"))
}

pub(crate) fn sessions(
    arguments: &ProcessesSessionsArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let (snapshot, report, records, contexts) = collect(arguments.state, arguments.context)?;
    let view = SessionsView::new(&snapshot, &report, arguments.state, contexts.as_ref())
        .with_records(&records);
    invocation.emit(Kind::Snapshot, &view, SessionsView::render)?;
    Ok(super::resources::snapshot_status(&view.coverage))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use svalnir_core::file::LosslessPath;
    use svalnir_core::observation::{Reading, UnavailableReason};
    use svalnir_core::process::{Pid, ProcessStartTime, Uid};
    use svalnir_core::session::{
        ProcessKey, SessionMarkers, SessionProcess, SessionReport, SessionSnapshot,
        attribute_sessions,
    };

    use super::SessionsView;
    use crate::cli::SessionStateFilter;
    use crate::test_support::{START_MICROSECONDS, process_context, process_snapshot};

    fn process(pid: i32, parent: i32, start: u64, path: &str, names: &[&str]) -> SessionProcess {
        SessionProcess {
            pid: Pid::new(pid).unwrap(),
            start_time: Some(ProcessStartTime::new(start)),
            parent_pid: Some(Pid::new(parent).unwrap()),
            uid: Uid::new(501),
            executable: Some(LosslessPath::from_bytes(path).unwrap()),
            markers: Reading::Available(SessionMarkers::from_names(names.iter().copied())),
        }
    }

    /// Process 300 of the inventory fixture is a leftover of Gemini CLI,
    /// and process 201 is a process of an open Claude Code session whose
    /// agent is process 400.
    fn report() -> SessionReport {
        attribute_sessions(&SessionSnapshot {
            principal: Uid::new(501),
            launchd_markers: Reading::Available(SessionMarkers::default()),
            processes: vec![
                process(
                    300,
                    1,
                    START_MICROSECONDS,
                    "/usr/local/bin/daemon",
                    &["GEMINI_CLI"],
                ),
                process(400, 1, START_MICROSECONDS - 10, "/opt/claude/claude", &[]),
                process(
                    201,
                    400,
                    START_MICROSECONDS,
                    "/Applications/Editor.app/Contents/Helpers/helper",
                    &["CLAUDE_CODE_SESSION_ID"],
                ),
                {
                    let mut hidden = process(500, 1, 1, "/bin/zsh", &[]);
                    hidden.markers = Reading::Unavailable(UnavailableReason::PermissionDenied);
                    hidden
                },
            ],
            complete: true,
        })
    }

    /// Process 300 is a leftover with no application, process 201 is a
    /// leftover that the inventory attributes to the editor application,
    /// and process 600 is a leftover that the inventory does not have.
    fn report_with_attributed_leftovers() -> SessionReport {
        attribute_sessions(&SessionSnapshot {
            principal: Uid::new(501),
            launchd_markers: Reading::Available(SessionMarkers::default()),
            processes: vec![
                process(
                    300,
                    1,
                    START_MICROSECONDS,
                    "/usr/local/bin/daemon",
                    &["GEMINI_CLI"],
                ),
                process(
                    201,
                    1,
                    START_MICROSECONDS,
                    "/Applications/Editor.app/Contents/Helpers/helper",
                    &["GEMINI_CLI"],
                ),
                process(
                    600,
                    1,
                    START_MICROSECONDS,
                    "/usr/bin/watcher",
                    &["GEMINI_CLI"],
                ),
            ],
            complete: true,
        })
    }

    #[test]
    fn a_leftover_of_an_application_or_not_in_the_inventory_is_named() {
        use svalnir_agent::client::{LeftoverSelection, select_leftovers};

        let snapshot = process_snapshot();
        let report: SessionReport = report_with_attributed_leftovers();
        let view = SessionsView::new(&snapshot, &report, SessionStateFilter::Closed, None);
        let text: String = view.render();
        assert!(text.contains("Leftovers: 3."), "{text}");
        assert!(
            text.contains(
                "PID 201: attributed to application com.example.editor; a stop of leftovers does not stop it."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "PID 600: not in the process inventory of this invocation; a stop of leftovers does not stop it."
            ),
            "{text}"
        );
        assert!(!text.contains("PID 300:"), "{text}");
        let json = serde_json::to_value(&view).unwrap();
        let processes = json["sessions"][0]["processes"].as_array().unwrap();
        let application = |pid: i64| {
            processes
                .iter()
                .find(|process| process["pid"] == pid)
                .map(|process| process["application"].clone())
                .unwrap()
        };
        assert_eq!(application(201), "com.example.editor");
        assert!(application(300).is_null());
        assert!(application(600).is_null());

        // The selection of a stop binds only the leftover with no
        // application, and names the two others.
        let selected = select_leftovers(&snapshot, &report, LeftoverSelection::AllClosed).unwrap();
        let bound: Vec<i32> = selected
            .leftovers
            .iter()
            .map(|leftover| leftover.record.identity.pid.get())
            .collect();
        assert_eq!(bound, vec![300]);
        let lines: Vec<String> = crate::commands::stop::not_bound_lines(&selected, &[]);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with("PID 201 (helper): attributed to application com.example.editor"),
            "{lines:?}"
        );
        assert!(
            lines[1].starts_with("PID 600: not in the process inventory"),
            "{lines:?}"
        );
    }

    #[test]
    fn closed_is_the_default_and_lists_the_leftovers() {
        let view = SessionsView::new(
            &process_snapshot(),
            &report(),
            SessionStateFilter::Closed,
            None,
        );
        let text: String = view.render();
        assert!(
            text.contains("Session ses-gemini_cli-closed: gemini_cli, closed"),
            "{text}"
        );
        assert!(
            text.contains("daemon") && text.contains("pg-300-"),
            "{text}"
        );
        assert!(!text.contains("ses-claude_code"), "{text}");
        assert!(text.contains("Leftovers: 1."), "{text}");
        assert!(
            text.contains("claude_code alive, gemini_cli not alive"),
            "{text}"
        );
        assert!(
            text.contains("of 1 processes of the user is not known"),
            "{text}"
        );
        assert_eq!(view.coverage.required_scope, "complete");
    }

    #[test]
    fn all_lists_closed_then_open_sessions() {
        let view = SessionsView::new(
            &process_snapshot(),
            &report(),
            SessionStateFilter::All,
            None,
        );
        let text: String = view.render();
        let closed: usize = text.find("ses-gemini_cli-closed").unwrap();
        let open: usize = text.find("ses-claude_code-400-").unwrap();
        assert!(closed < open, "{text}");
        assert!(text.contains("attached"), "{text}");
    }

    #[test]
    fn the_json_form_has_kinds_and_no_argument_or_environment() {
        let view = SessionsView::new(
            &process_snapshot(),
            &report(),
            SessionStateFilter::All,
            None,
        );
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["state"], "all");
        assert_eq!(json["leftover_count"], 1);
        assert_eq!(json["sessions"][0]["session_id"], "ses-gemini_cli-closed");
        assert_eq!(json["sessions"][0]["state"], "closed");
        let leftover = &json["sessions"][0]["processes"][0];
        assert_eq!(
            leftover["target_id"],
            format!("pg-300-{START_MICROSECONDS}")
        );
        assert_eq!(leftover["label"], "daemon");
        assert_eq!(leftover["attribution"], "detached");
        assert_eq!(leftover["leftover"], true);
        assert_eq!(
            leftover["markers"],
            serde_json::json!({"markers": [{"kind": "gemini_cli", "session_identifier": false}]})
        );
        assert_eq!(
            leftover["footprint"]["metric_id"],
            "process.footprint_bytes"
        );
        assert!(leftover["context"].is_null());
        let open = &json["sessions"][1];
        assert_eq!(open["state"], "open");
        assert_eq!(open["agent"]["pid"], 400);
        assert!(open["agent"]["target_id"].is_null());
        assert_eq!(
            open["processes"][0]["markers"]["markers"][0]["session_identifier"],
            true
        );
        let text: String = json.to_string();
        // The notes name the environment; no string of it is in the output.
        for absent in ["argv", "arguments", "GEMINI_CLI", "CLAUDE_CODE", "PATH="] {
            assert!(!text.contains(absent), "{absent}: {text}");
        }
    }

    #[test]
    fn context_adds_the_directory_and_the_ports_of_a_listed_process() {
        let snapshot = process_snapshot();
        let mut contexts = BTreeMap::new();
        contexts.insert(
            ProcessKey {
                pid: Pid::new(201).unwrap(),
                start_time: ProcessStartTime::new(START_MICROSECONDS),
            },
            Ok(process_context()),
        );
        let view = SessionsView::new(
            &snapshot,
            &report(),
            SessionStateFilter::All,
            Some(&contexts),
        );
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["context_included"], true);
        let open = &json["sessions"][1]["processes"][0];
        assert_eq!(
            open["context"]["working_directory"]["metric_id"],
            "process.working_directory"
        );
        let closed = &json["sessions"][0]["processes"][0];
        assert_eq!(closed["context"]["not_collected"], "not_in_inventory");
        let text: String = view.render();
        assert!(text.contains("listening TCP ports"), "{text}");
    }

    #[test]
    fn a_snapshot_that_is_not_complete_makes_the_scope_partial() {
        let mut report = report();
        report.complete = false;
        let view = SessionsView::new(
            &process_snapshot(),
            &report,
            SessionStateFilter::Closed,
            None,
        );
        assert_ne!(view.coverage.required_scope, "complete");
    }

    /// `SES-05`: the record of the agent of an open session shows with its
    /// project name and status, and a stale record shows its reason.
    #[test]
    fn an_open_session_shows_its_record_and_project() {
        use svalnir_core::session::{
            RecordReading, RecordUnavailable, SessionRecord, SessionState, SessionStatus,
        };
        let snapshot = process_snapshot();
        let report: SessionReport = report();
        let agent: ProcessKey = report
            .sessions
            .iter()
            .find(|session| session.state == SessionState::Open)
            .and_then(|session| session.agent)
            .unwrap_or_else(|| panic!("the fixture has an open session"));
        let mut records: BTreeMap<ProcessKey, RecordReading> = BTreeMap::new();
        records.insert(
            agent,
            RecordReading::Present {
                record: SessionRecord {
                    session_id: "abc-1".to_owned(),
                    working_directory: LosslessPath::from_bytes("/Users/u/p/alpha").unwrap(),
                    status: SessionStatus::Idle,
                    status_since: None,
                },
            },
        );
        let view = SessionsView::new(&snapshot, &report, SessionStateFilter::Open, None)
            .with_records(&records);
        let json: serde_json::Value = serde_json::to_value(&view).unwrap();
        let session = &json["sessions"][0];
        assert_eq!(session["project"], "alpha", "{json}");
        assert_eq!(session["record"]["state"], "present", "{json}");
        assert_eq!(
            session["record"]["record"]["status"]["status"], "idle",
            "{json}"
        );
        let text: String = view.render();
        assert!(text.contains("Project alpha, status idle"), "{text}");
        records.insert(
            agent,
            RecordReading::Unavailable {
                reason: RecordUnavailable::Stale,
            },
        );
        let stale = SessionsView::new(&snapshot, &report, SessionStateFilter::Open, None)
            .with_records(&records);
        assert!(
            stale
                .render()
                .contains("Session record not available (stale)."),
            "{}",
            stale.render()
        );
    }
}
