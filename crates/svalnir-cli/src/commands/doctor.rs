//! `doctor`: the capability report of this process, the notification
//! capability and the catalog invalidation capability of the agent from
//! its status record, and the latest permanent start error of the agent.
//!
//! A denied or unknown capability is a successful diagnostic, so the exit
//! status is 0 for each verdict (`docs/INTERFACES.md` section 8).
//!
//! `doctor --report` gives the same facts, the versions, and the agent state
//! as one redacted text ([`svalnir_agent::client::report`]): the home
//! directory is `~`, and the account name and the host name are
//! placeholders. The command sends nothing.

use serde::Serialize;
use svalnir_agent::capability::{self, CapabilityReport, WorkerRole};
use svalnir_agent::client::location::BuildProfile;
use svalnir_agent::client::report;
use svalnir_agent::notify::NotificationStatus;
use svalnir_agent::observe::{self, AgentCapabilityReading, Freshness, RecordReading};
use svalnir_agent::runtime::invalidation::CatalogWatchStatus;
use svalnir_core::time::WallTime;

use super::start_failure::StartFailureView;
use super::{CommandFailure, Invocation};
use crate::cli::DoctorArgs;
use crate::output::{ExitStatus, Kind};
use crate::text::{escape, put_line, table};
use svalnir_agent::client::state::StateVersions;

/// Renders the report as text.
pub(crate) fn render(report: &CapabilityReport) -> String {
    let mut out = String::new();
    put_line!(
        out,
        "Capability report: {}",
        report.summary.verdict.as_str()
    );
    put_line!(out, "{}", escape(&report.scope_note));
    if let Some(executable) = &report.subject.executable {
        put_line!(out, "Executable: {}", executable.display_label());
    }
    out.push('\n');
    let rows: Vec<Vec<String>> = report
        .capabilities
        .iter()
        .map(|entry| {
            vec![
                entry.id.as_str().to_owned(),
                entry.requirement.as_str().to_owned(),
                escape(entry.state.as_str()),
                escape(&entry.detail),
            ]
        })
        .collect();
    out.push_str(&table(
        &["CAPABILITY", "CLASS", "STATE", "DETAIL"],
        &[false, false, false, false],
        &rows,
    ));
    let hints: Vec<String> = report
        .capabilities
        .iter()
        .filter_map(|entry| {
            entry
                .remediation
                .as_ref()
                .map(|hint| format!("  {}: {}", entry.id.as_str(), escape(hint)))
        })
        .collect();
    if !hints.is_empty() {
        out.push_str("\nNext steps\n");
        for hint in hints {
            put_line!(out, "{hint}");
        }
    }
    // The table has no path. A directory row shows which directory the
    // probe examined: the state directory can be other than the default.
    let directories: Vec<String> = report
        .capabilities
        .iter()
        .filter(|entry| {
            matches!(
                entry.id,
                capability::CapabilityId::UserStateDirectory
                    | capability::CapabilityId::UserLogDirectory
            )
        })
        .filter_map(|entry| {
            entry
                .evidence
                .facts
                .iter()
                .find(|fact| fact.name == "path")
                .map(|fact| format!("  {}: {}", entry.id.as_str(), escape(&fact.value)))
        })
        .collect();
    if !directories.is_empty() {
        out.push_str("\nExamined directories\n");
        for directory in directories {
            put_line!(out, "{directory}");
        }
    }
    let not_available = |ids: &[capability::CapabilityId]| -> String {
        ids.iter()
            .map(|id| id.as_str())
            .collect::<Vec<&str>>()
            .join(", ")
    };
    if !report.summary.required_not_available.is_empty() {
        put_line!(
            out,
            "\nRequired and not available: {}",
            not_available(&report.summary.required_not_available)
        );
    }
    if !report.summary.optional_not_available.is_empty() {
        put_line!(
            out,
            "\nOptional and not available: {}",
            not_available(&report.summary.optional_not_available)
        );
    }
    out
}

/// The notification capability of the agent, as its status record has
/// it. A client process does not post notifications, so this capability
/// is of the agent process only.
#[derive(Debug, Serialize)]
#[serde(tag = "reading", rename_all = "snake_case")]
enum AgentNotificationsView {
    /// The state directory has no journal, or no status record.
    NoStatus,
    /// The journal or the status record cannot be read.
    Unreadable { reason: String },
    /// The status record has no notification capability.
    NotRecorded { freshness: Freshness },
    /// The capability.
    Recorded {
        freshness: Freshness,
        #[serde(flatten)]
        notifications: NotificationStatus,
    },
}

/// The capability summary of the agent from its status record. The read
/// makes no state directory and no journal.
fn read_agent_capabilities(
    invocation: &Invocation<'_>,
) -> (AgentCapabilityReading, Option<AgentAccessView>) {
    let journal = match super::session::open_existing_journal(invocation.environment) {
        Ok(Some(journal)) => journal,
        Ok(None) => return (AgentCapabilityReading::NoStatus, None),
        Err(error) => {
            return (
                AgentCapabilityReading::Unreadable {
                    reason: error.message,
                },
                None,
            );
        }
    };
    let now: WallTime =
        WallTime::try_from(std::time::SystemTime::now()).unwrap_or(WallTime::UNIX_EPOCH);
    let status = observe::read_status(&journal, now);
    let reading = observe::agent_capabilities(&status);
    let access = status
        .recorded()
        .filter(|record| record.status.is_current_agent(&journal, now))
        .and_then(|_| AgentAccessView::current(&reading, now));
    (reading, access)
}

impl AgentNotificationsView {
    fn of(reading: &AgentCapabilityReading) -> Self {
        match reading {
            AgentCapabilityReading::NoStatus => Self::NoStatus,
            AgentCapabilityReading::Unreadable { reason } => Self::Unreadable {
                reason: reason.clone(),
            },
            AgentCapabilityReading::NotRecorded { freshness } => Self::NotRecorded {
                freshness: *freshness,
            },
            AgentCapabilityReading::Recorded { summary, freshness } => {
                match &summary.notifications {
                    Some(notifications) => Self::Recorded {
                        freshness: *freshness,
                        notifications: notifications.clone(),
                    },
                    None => Self::NotRecorded {
                        freshness: *freshness,
                    },
                }
            }
        }
    }

    fn render(&self, out: &mut String) {
        out.push_str(
            "Agent notifications (agent.notifications, from the status record of the agent)\n",
        );
        match self {
            Self::NoStatus => out.push_str(
                "  No status record of the agent: no agent ran on this state directory.\n",
            ),
            Self::Unreadable { reason } => {
                put_line!(
                    out,
                    "  The status record cannot be read: {}",
                    escape(reason)
                );
            }
            Self::NotRecorded { .. } => {
                out.push_str("  The status record has no notification capability of the agent.\n");
            }
            Self::Recorded {
                freshness,
                notifications,
            } => {
                put_line!(
                    out,
                    "  State: {} ({})",
                    escape(notifications.state.as_str()),
                    freshness_text(freshness)
                );
                put_line!(out, "  {}", escape(&notifications.detail));
                let counts = &notifications.counts;
                put_line!(
                    out,
                    "  Notices of this agent lifetime: {} posted, {} not authorized, {} failed, {} dropped, {} rate limited, {} coalesced, {} not shown (a kind that the center does not show)",
                    counts.posted,
                    counts.not_authorized,
                    counts.failed,
                    counts.dropped,
                    counts.rate_limited,
                    counts.coalesced,
                    counts.not_presented
                );
            }
        }
    }
}

/// The `FSEvents` invalidation of the candidate catalog of the agent, as its
/// status record has it. Only the agent has a candidate source.
#[derive(Debug, Serialize)]
#[serde(tag = "reading", rename_all = "snake_case")]
enum AgentCatalogWatchView {
    /// The state directory has no journal, or no status record.
    NoStatus,
    /// The journal or the status record cannot be read.
    Unreadable { reason: String },
    /// The status record has no catalog invalidation capability.
    NotRecorded { freshness: Freshness },
    /// The capability.
    Recorded {
        freshness: Freshness,
        #[serde(flatten)]
        watch: CatalogWatchStatus,
    },
}

impl AgentCatalogWatchView {
    fn of(reading: &AgentCapabilityReading) -> Self {
        match reading {
            AgentCapabilityReading::NoStatus => Self::NoStatus,
            AgentCapabilityReading::Unreadable { reason } => Self::Unreadable {
                reason: reason.clone(),
            },
            AgentCapabilityReading::NotRecorded { freshness } => Self::NotRecorded {
                freshness: *freshness,
            },
            AgentCapabilityReading::Recorded { summary, freshness } => {
                match &summary.catalog_watch {
                    Some(watch) => Self::Recorded {
                        freshness: *freshness,
                        watch: watch.clone(),
                    },
                    None => Self::NotRecorded {
                        freshness: *freshness,
                    },
                }
            }
        }
    }

    fn render(&self, out: &mut String) {
        out.push_str(
            "Agent catalog invalidation (agent.catalog_watch, from the status record of the agent)\n",
        );
        match self {
            Self::NoStatus => out.push_str(
                "  No status record of the agent: no agent ran on this state directory.\n",
            ),
            Self::Unreadable { reason } => {
                put_line!(
                    out,
                    "  The status record cannot be read: {}",
                    escape(reason)
                );
            }
            Self::NotRecorded { .. } => {
                out.push_str(
                    "  The status record has no catalog invalidation capability of the agent.\n",
                );
            }
            Self::Recorded { freshness, watch } => {
                put_line!(
                    out,
                    "  State: {} ({})",
                    escape(watch.state.as_str()),
                    freshness_text(freshness)
                );
                put_line!(out, "  {}", escape(&watch.detail));
                let counts = &watch.counts;
                put_line!(
                    out,
                    "  Stream of {} approved roots: {} events, {} dirty regions, {} full reconciliations{}, {} invalidations",
                    watch.roots,
                    counts.events,
                    counts.regions,
                    counts.reconciliations,
                    counts
                        .last_reconcile_reason
                        .map_or_else(String::new, |reason| format!(
                            " (latest: {})",
                            reason.as_str()
                        )),
                    counts.invalidations
                );
            }
        }
    }
}

fn freshness_text(freshness: &Freshness) -> &'static str {
    match freshness {
        Freshness::Current { .. } => "current status record",
        Freshness::Stale { .. } => "stale status record: the agent does not write now",
        Freshness::Stopped => "the agent stopped",
        Freshness::Unknown => "the age of the status record is not known",
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct AgentAccessView {
    state: &'static str,
    checked_at: WallTime,
}

impl AgentAccessView {
    fn current(reading: &AgentCapabilityReading, now: WallTime) -> Option<Self> {
        let AgentCapabilityReading::Recorded {
            summary,
            freshness: Freshness::Current { .. },
        } = reading
        else {
            return None;
        };
        let (state, checked_at) = summary.full_disk_access(now)?;
        Some(Self { state, checked_at })
    }
}

/// The result of `doctor`: the capability report of this process, the
/// notification capability and the catalog invalidation capability of the
/// agent, and the latest permanent start error of the agent.
#[derive(Debug, Serialize)]
struct DoctorView {
    #[serde(flatten)]
    report: CapabilityReport,
    agent_full_disk_access: Option<AgentAccessView>,
    agent_notifications: AgentNotificationsView,
    agent_catalog_watch: AgentCatalogWatchView,
    agent_start_failure: StartFailureView,
    /// The versions of the stored databases of the state directory. `None`
    /// when the state directory is not known.
    state_versions: Option<StateVersions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paseo_agents: Option<&'static str>,
}

fn render_view(view: &DoctorView) -> String {
    let mut out: String = render(&view.report);
    out.push('\n');
    if let Some(check) = &view.agent_full_disk_access {
        put_line!(
            out,
            "Agent Full Disk Access probe: {} (checked {})",
            check.state,
            check.checked_at
        );
        match check.state {
            "denied" => out.push_str("  Check Full Disk Access for the installed svalnir-agent. Restart it and verify the agent result again.\n"),
            "available" => out.push_str("  This result covers only the protected locations the agent could test.\n"),
            _ => out.push_str("  The probe could not establish access.\n"),
        }
    } else {
        out.push_str("Agent Full Disk Access: no current probe result.\n");
    }
    out.push('\n');
    view.agent_notifications.render(&mut out);
    out.push('\n');
    view.agent_catalog_watch.render(&mut out);
    out.push('\n');
    view.agent_start_failure.render(&mut out);
    if let Some(versions) = &view.state_versions {
        out.push('\n');
        super::state::render_versions(&mut out, versions);
    }
    if let Some(hint) = view.paseo_agents {
        out.push('\n');
        put_line!(out, "paseo_agents: {hint}");
    }
    out
}

/// The result of `doctor --report`: the redacted text.
#[derive(Debug, Serialize)]
struct ReportView {
    report: String,
}

/// The versions and the agent state from the status record, as the lines
/// of the report.
fn status_lines(invocation: &Invocation<'_>) -> (String, String) {
    let mut versions: Vec<String> = vec![format!(
        "svalnir {} ({} build)",
        env!("CARGO_PKG_VERSION"),
        BuildProfile::CURRENT.name()
    )];
    let mut agent: Vec<String> = Vec::new();
    let reading = match super::session::open_existing_journal(invocation.environment) {
        Ok(Some(journal)) => {
            let now: WallTime =
                WallTime::try_from(std::time::SystemTime::now()).unwrap_or(WallTime::UNIX_EPOCH);
            observe::read_status(&journal, now)
        }
        Ok(None) => RecordReading::Absent,
        Err(error) => RecordReading::Unreadable {
            reason: error.message,
        },
    };
    match reading {
        RecordReading::Absent => {
            versions.push(String::from("svalnir-agent: unknown (no status record)"));
            agent.push(String::from(
                "No status record: no agent wrote one in this state directory.",
            ));
        }
        RecordReading::Unreadable { reason } => {
            versions.push(String::from(
                "svalnir-agent: unknown (the status record cannot be read)",
            ));
            agent.push(format!("The status record cannot be read: {reason}"));
        }
        RecordReading::Recorded(reading) => {
            let status = &reading.status;
            versions.push(format!("svalnir-agent {}", status.agent_version));
            agent.push(format!(
                "Run state: {:?}; {}",
                status.state,
                freshness_text(&reading.freshness)
            ));
            agent.push(format!(
                "Policy revision: {}",
                status
                    .policy
                    .revision
                    .as_ref()
                    .map_or_else(|| "none (observation only)".to_owned(), ToString::to_string)
            ));
            if let Some(problem) = &status.policy.problem {
                agent.push(format!("Policy problem: {problem}"));
            }
            if let Some(summary) = &status.capabilities {
                agent.push(format!("Capability verdict: {}", summary.verdict));
                if !summary.required_not_available.is_empty() {
                    agent.push(format!(
                        "Required and not available: {}",
                        summary.required_not_available.join(", ")
                    ));
                }
            }
            if !status.degraded.is_empty() {
                agent.push(format!("Degraded: {}", status.degraded.join(", ")));
            }
            agent.push(format!(
                "Unclean stops: {}; restart backoff: {}",
                status.unclean_stops,
                if status.restart_backoff { "yes" } else { "no" }
            ));
        }
    }
    // The strings of the status record can have terminal control
    // characters; the text form escapes them, as the other lines of
    // `doctor` do.
    let escaped = |lines: Vec<String>| -> String {
        lines
            .iter()
            .map(|line| escape(line))
            .collect::<Vec<String>>()
            .join("\n")
    };
    (escaped(versions), escaped(agent))
}

pub(crate) fn run(
    arguments: &DoctorArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    // The state-directory entry is for the directory that this invocation
    // uses. With no usable state directory, the entry is for the default
    // directory, and a warning says why: each other command refuses then.
    let report: CapabilityReport = match invocation.environment.state_directory() {
        Ok(state_directory) => capability::diagnose_in(WorkerRole::Cli, &state_directory),
        Err(error) => {
            invocation.warnings.push(crate::output::Warning {
                code: error.code.clone(),
                message: format!(
                    "{}; the row `user.state_directory` is for the default directory, which the other commands do not use",
                    error.message
                ),
            });
            capability::diagnose(WorkerRole::Cli)
        }
    };
    let (agent, agent_full_disk_access) = read_agent_capabilities(invocation);
    let view = DoctorView {
        report,
        agent_full_disk_access,
        agent_notifications: AgentNotificationsView::of(&agent),
        agent_catalog_watch: AgentCatalogWatchView::of(&agent),
        agent_start_failure: StartFailureView::read(invocation.environment),
        state_versions: invocation
            .environment
            .state_directory()
            .ok()
            .map(|directory| StateVersions::read(&directory)),
        paseo_agents: super::inspect::proposal_config(invocation.environment)
            .ok()
            .and_then(|config| {
                super::inspect::paseo_hint(&config, invocation.environment.home.as_deref())
            }),
    };
    if arguments.report {
        let (versions, agent) = status_lines(invocation);
        // The end of the two log files of the agent, read only.
        let log: String = invocation.environment.agent_log_path().map_or_else(
            || "The log path is not known: the home directory is not known.".to_owned(),
            |log| report::agent_log_section(&log),
        );
        let text: String = report::render(
            &[
                ("Versions", versions),
                ("Agent status", agent),
                ("Doctor", render_view(&view)),
                ("Agent log", log),
            ],
            &invocation.environment.seams.host_identity(),
        );
        let report_view = ReportView { report: text };
        invocation.emit(Kind::Report, &report_view, |view| view.report.clone())?;
        return Ok(ExitStatus::Success);
    }
    invocation.emit(Kind::Report, &view, render_view)?;
    Ok(ExitStatus::Success)
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::test_support::capability_report;

    #[test]
    fn doctor_uses_only_fresh_agent_access_evidence() {
        use super::{AgentAccessView, AgentCapabilityReading, Freshness};
        use svalnir_agent::capability::{CapabilityId, WorkerRole};
        use svalnir_agent::runtime::CapabilitySummary;
        use svalnir_core::quantity::Nanoseconds;
        use svalnir_core::state::CapabilityState;
        use svalnir_core::time::WallTime;

        let mut report = capability_report(false);
        report.subject.role = WorkerRole::Agent;
        report
            .capabilities
            .iter_mut()
            .find(|entry| entry.id == CapabilityId::FullDiskAccess)
            .unwrap()
            .state = CapabilityState::Denied;
        let now = report.probed_at.unwrap();
        let reading = |freshness| AgentCapabilityReading::Recorded {
            summary: Box::new(CapabilitySummary::of(&report)),
            freshness,
        };
        let current = reading(Freshness::Current {
            age: Nanoseconds::new(0),
        });
        let result = AgentAccessView::current(&current, now).unwrap();
        assert_eq!(result.state, "denied");
        assert_eq!(result.checked_at, now);
        let old = WallTime::from_unix(now.unix_seconds() + 601, 0).unwrap();
        assert_eq!(AgentAccessView::current(&current, old), None);
        assert_eq!(
            AgentAccessView::current(&reading(Freshness::Stopped), now),
            None
        );
        assert_eq!(
            AgentAccessView::current(&AgentCapabilityReading::NoStatus, now),
            None
        );
    }

    #[test]
    fn the_text_has_one_row_for_each_capability_and_the_hints() {
        let report = capability_report(true);
        let text = render(&report);
        assert!(text.starts_with("Capability report: blocked\n"), "{text}");
        assert!(text.contains("metrics.memory_pressure"), "{text}");
        assert!(text.contains("denied"), "{text}");
        assert!(text.contains("Required and not available: "), "{text}");
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("required"))
                .count(),
            7,
            "{text}"
        );
    }

    #[test]
    fn the_json_is_the_report_of_the_library() {
        let report = capability_report(false);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["summary"]["verdict"], "ready");
        assert_eq!(json["subject"]["role"], "cli");
        assert_eq!(json["capabilities"].as_array().unwrap().len(), 13);
        assert!(render(&report).starts_with("Capability report: ready\n"));
    }
}
