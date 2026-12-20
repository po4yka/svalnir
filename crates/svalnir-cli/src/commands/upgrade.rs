use std::path::Path;

use serde::Serialize;
use svalnir_agent::client::state::{CATALOG_FILE_NAME, StateVersions, VersionState};
use svalnir_agent::client::{AgentPresence, active_config, agent_presence, is_private_directory};
use svalnir_agent::journal::{OperationJournal, UpgradeWork};
use svalnir_agent::observe::read_authority;
use svalnir_agent::runtime::{journal_path, launch_agent::LAUNCH_AGENT_LABEL};

use super::{CommandFailure, Invocation, session, state::render_versions};
use crate::output::{ExitStatus, Kind};
use crate::seams::ServiceHost;
use crate::text::put_line;

#[derive(Default, Serialize)]
struct UpgradeCheck {
    ready: bool,
    blockers: Vec<&'static str>,
    versions: Option<StateVersions>,
    work: Option<UpgradeWork>,
}

fn safe_files(path: &Path) -> bool {
    ["", "-wal", "-shm", "-journal"].iter().all(|suffix| {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        match std::fs::symlink_metadata(file) {
            Ok(metadata) => metadata.is_file(),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        }
    })
}

impl UpgradeCheck {
    fn inspect(&mut self, directory: &Path, host: &dyn ServiceHost) {
        let database = journal_path(directory);
        if !is_private_directory(directory) {
            self.blockers.push(
                if std::fs::symlink_metadata(directory)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                {
                    "state_absent"
                } else {
                    "state_not_private"
                },
            );
            return;
        }
        if !safe_files(&database) || !safe_files(&directory.join(CATALOG_FILE_NAME)) {
            self.blockers.push("unsafe_database");
            return;
        }
        let uid = session::current_uid();
        match host.is_loaded(uid.get(), LAUNCH_AGENT_LABEL) {
            Ok(false) => (),
            Ok(true) => self.blockers.push("agent_registered"),
            Err(_) => self.blockers.push("service_unknown"),
        }
        if agent_presence(&database) != AgentPresence::Absent {
            self.blockers.push("coordinator_busy");
            return;
        }
        let versions = StateVersions::read(directory);
        self.versions = Some(versions);
        if !matches!(
            versions.catalog.state,
            VersionState::Current | VersionState::Absent | VersionState::Migratable
        ) {
            self.blockers.push("catalog_incompatible");
        }
        if versions.journal.state != VersionState::Current {
            self.blockers.push("journal_incompatible");
            return;
        }
        let Ok(journal) = OperationJournal::open_read_only(&database) else {
            self.blockers.push("journal_unreadable");
            return;
        };
        let Ok(authority) = read_authority(&journal, uid) else {
            self.blockers.push("authority_unreadable");
            return;
        };
        if authority
            .state
            .pause
            .as_ref()
            .is_none_or(|pause| pause.deadline.is_some())
        {
            self.blockers.push("pause_required");
        }
        if authority.state.active.is_some() && active_config(&journal, &authority.state).is_err() {
            self.blockers.push("policy_incompatible");
        }
        let Ok(work) = journal.upgrade_work() else {
            self.blockers.push("work_unreadable");
            return;
        };
        self.work = Some(work);
        if work.open_requests > 0 {
            self.blockers.push("open_requests");
        }
        if work.unsettled_operations > 0 {
            self.blockers.push("unsettled_operations");
        }
        if agent_presence(&database) != AgentPresence::Absent {
            self.blockers.push("coordinator_busy");
        }
        if !read_authority(&journal, uid).is_ok_and(|latest| latest.revision == authority.revision)
        {
            self.blockers.push("authority_changed");
        }
        self.ready = self.blockers.is_empty();
    }

    fn render(&self) -> String {
        let mut out = String::new();
        put_line!(
            out,
            "Upgrade check: {}",
            if self.ready { "ready" } else { "blocked" }
        );
        for code in &self.blockers {
            let advice = match *code {
                "agent_registered" | "service_unknown" | "coordinator_busy" => {
                    "Stop the agent and close other clients. Verify service status."
                }
                "pause_required" => "Run 'svalnir agent pause' without a time limit.",
                "open_requests" | "unsettled_operations" => {
                    "Use the installed build to resolve pending work. Check history before retrying."
                }
                _ => "Check the state directory with the installed build. Keep a backup.",
            };
            put_line!(out, "  {code}: {advice}");
        }
        if let Some(versions) = &self.versions {
            render_versions(&mut out, versions);
        }
        if let Some(work) = &self.work {
            put_line!(
                out,
                "Open requests: {}. Unsettled operations: {}. Unconsumed plans: {}.",
                work.open_requests,
                work.unsettled_operations,
                work.pending_plans
            );
            if work.incompatible_plans > 0 {
                put_line!(
                    out,
                    "Prepare {} incompatible plans again before use.",
                    work.incompatible_plans
                );
            }
        }
        out
    }
}

pub(super) fn run(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let mut check = UpgradeCheck::default();
    check.inspect(
        &invocation.environment.state_directory()?,
        invocation.environment.seams.service_host().as_ref(),
    );
    let status = if check.ready {
        ExitStatus::Success
    } else {
        ExitStatus::Conflict
    };
    invocation.emit_with_status(Kind::Report, &check, UpgradeCheck::render, status)
}
