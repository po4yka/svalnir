use std::{collections::BTreeSet, path::Path};

use svalnir_agent::{
    client::{
        self, AgentPresence,
        cleanup::{review, trash},
    },
    journal::{JournalOptions, OperationJournal},
    observe,
    platform::account::verify_process_home,
    runtime::journal_path,
    scan::{CancellationToken, ConsentGate, ScanResult},
};
use svalnir_core::{
    action::{ClientRole, Plan},
    file::LosslessPath,
    id::{PlanId, ScanId},
    plan::check_expiry,
};

use super::{ActionPort, live::LivePort};

const CHANGED: &str = "The selection changed or could not be measured. Review Trash again.";
const POLICY: &str = "Apply a configuration before you prepare a permanent deletion.";
const BUSY: &str = "Stop the background agent before deleting from Trash. Only this window can use its own access to Trash. No request was queued.";
const JOURNAL: &str = "The operation journal is unavailable. Check Diagnostics.";

fn gate(state: &Path) -> Result<ConsentGate, String> {
    let home = verify_process_home().map_err(|error| error.to_string())?;
    let gate =
        crate::data::live::consent_gate(Some(state)).ok_or("The home directory is unavailable.")?;
    if gate.home.to_path_buf() != home {
        return Err("The home directory changed.".to_owned());
    }
    Ok(gate)
}

pub(crate) fn list(state: &Path, cancel: &CancellationToken) -> Result<ScanResult, String> {
    let id = ScanId::new(client::new_id("scan")).map_err(|_| CHANGED)?;
    review::list_trash(&gate(state)?, id, cancel).map_err(|error| match error {
        "consent_required" => {
            "Allow Svalnir Full Disk Access in System Settings to review local Trash.".to_owned()
        }
        "trash_review_incomplete" => {
            "Trash exceeded the review limits. No items were selected.".to_owned()
        }
        _ => format!("Cannot read local Trash ({error})."),
    })
}

fn active(journal: &OperationJournal) -> Result<client::ActiveConfig, String> {
    let stored = observe::read_authority(journal, observe::current_uid()).map_err(|_| JOURNAL)?;
    client::active_config(journal, &stored.state).map_err(|_| POLICY.to_owned())
}

fn local(state: &Path) -> Result<(), String> {
    if !client::is_private_directory(state) {
        return Err(
            "Apply a configuration in a private state directory before deletion.".to_owned(),
        );
    }
    match client::agent_presence(&journal_path(state)) {
        AgentPresence::Absent => Ok(()),
        AgentPresence::Agent => Err(BUSY.to_owned()),
        AgentPresence::Unknown | AgentPresence::OtherCoordinator => {
            Err("Another operation may be running. Try again later.".to_owned())
        }
    }
}

pub(crate) fn prepare(
    state: &Path,
    scan: &ScanResult,
    named: &BTreeSet<LosslessPath>,
) -> Result<Plan, String> {
    let gate = gate(state)?;
    local(state)?;
    let journal = observe::open_existing_journal_read_only(&journal_path(state))
        .map_err(|_| JOURNAL)?
        .ok_or(POLICY)?;
    let revision = active(&journal)?;
    let environment = super::live_cleanup::LiveEnvironment::host();
    seal(
        state,
        &gate,
        scan,
        named,
        &revision,
        environment.evidence.as_ref(),
    )
}

fn seal(
    state: &Path,
    gate: &ConsentGate,
    scan: &ScanResult,
    named: &BTreeSet<LosslessPath>,
    revision: &client::ActiveConfig,
    source: &dyn svalnir_agent::rules::DiscoveryEnvironment,
) -> Result<Plan, String> {
    if named.is_empty()
        || review::trash_root(gate)? != scan.root
        || !named
            .iter()
            .all(|path| path.to_path_buf().parent() == Some(scan.root.to_path_buf().as_path()))
    {
        return Err(CHANGED.to_owned());
    }
    let home = gate.home.to_path_buf();
    let state = state.canonicalize().map_err(|_| JOURNAL)?;
    let id = PlanId::new(client::new_id("plan")).map_err(|_| CHANGED)?;
    let root = trash::scan_root(scan).map_err(|_| CHANGED)?;
    let selected = trash::select_entries(
        scan,
        &trash::SelectionInputs {
            root: &root,
            permanent: true,
            plan_text: id.as_str(),
            home: Some(&home),
            state_directory: Some(&state),
            named: Some(named),
        },
    )
    .map_err(|_| CHANGED)?;
    if !selected.stale.is_empty() || selected.entries.len() != named.len() {
        return Err(CHANGED.to_owned());
    }
    review::check_selection(named, observe::current_uid(), source).map_err(|code| {
        format!("Cannot delete the selection safely ({code}). Review Trash again.")
    })?;
    let host = observe::Host::open().map_err(|error| error.to_string())?;
    let (clock, wall) = client::control_time(host.context()).map_err(|error| error.to_string())?;
    let outcome = trash::build_scan_plan(
        &trash::ScanPlanInputs {
            plan_id: &id,
            principal: &client::principal(ClientRole::Gui),
            policy_revision: &revision.active.revision.revision_id,
            config: &revision.config,
            clock: &clock,
            created_wall: wall,
            home: Some(&gate.home),
            permanent: true,
            entries: &selected.entries,
            preset: None,
        },
        scan.started.wall,
    )
    .map_err(|error| error.to_string())?;
    if let Some(refusal) = trash::protection_refusal(&outcome) {
        return Err(format!(
            "A protected item cannot be deleted ({}).",
            refusal.code()
        ));
    }
    outcome
        .plan
        .filter(|plan| plan.targets.len() == named.len())
        .ok_or_else(|| {
            "Cannot safely delete the full selection. Review each item again.".to_owned()
        })
}

pub(crate) fn expires_at(plan: &Plan) -> std::time::SystemTime {
    super::live::expiry_wall(plan)
}

pub(crate) fn apply(state: &Path, plan: &Plan) -> Result<String, String> {
    let gate = gate(state)?;
    review::trash_root(&gate)?;
    local(state)?;
    let mut journal =
        observe::open_existing_journal(&journal_path(state), &JournalOptions::default())
            .map_err(|_| JOURNAL)?
            .ok_or(JOURNAL)?;
    let host = observe::Host::open().map_err(|error| error.to_string())?;
    let (clock, _) = client::control_time(host.context()).map_err(|error| error.to_string())?;
    if check_expiry(plan, &clock).is_err()
        || active(&journal)?.active.revision.revision_id != plan.authority.policy_revision
    {
        return Err("This plan expired or the policy changed. Review Trash again.".to_owned());
    }
    journal.try_record_plan(plan).map_err(|_| JOURNAL)?;
    drop(journal);
    let operation = client::local_trash::apply(state, &gate.home.to_path_buf(), plan)
        .map_err(|error| error.to_string())?;
    let id = operation.operation_id().as_str();
    let summary = LivePort::new(Some(state.to_path_buf()))
        .cleanup_outcome(id)
        .map_or_else(
            || "Check History for the result.".to_owned(),
            |outcome| format!("{}\n{}", outcome.removed_text(), outcome.capacity_text()),
        );
    Ok(format!(
        "Operation {id} ({})\n{summary}",
        operation.state().as_str()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::{Action, ActionState};
    use svalnir_agent::rules::fixture::{FixtureEnvironment, FixtureUse};
    use svalnir_agent::scan::FullDiskAccess;
    use svalnir_core::{
        action::{ActionClass, TargetBinding},
        config::GuardedFolder,
    };

    #[test]
    fn permanent_review_binds_only_the_displayed_selection_and_rejects_changes() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().canonicalize().unwrap();
        let state = home.join("state");
        client::create_state_directory(&state).unwrap();
        let port = LivePort::new(Some(state.clone()));
        let status = port.submit(&Action::GuardedFolders {
            include: vec![GuardedFolder::Documents],
        });
        assert!(matches!(status, ActionState::Accepted { .. }), "{status:?}");
        let journal = observe::open_existing_journal_read_only(&journal_path(&state))
            .unwrap()
            .unwrap();
        let revision = active(&journal).unwrap();
        let root = home.join(".Trash");
        std::fs::create_dir(&root).unwrap();
        let chosen = root.join("chosen");
        std::fs::write(&chosen, b"one").unwrap();
        std::fs::write(root.join("kept"), b"two").unwrap();
        let gate = ConsentGate {
            home: LosslessPath::from_path(&home).unwrap(),
            full_disk_access: FullDiskAccess::Granted,
            left_out: Vec::new(),
        };
        let scan = review::list_trash(
            &gate,
            ScanId::new("review").unwrap(),
            &CancellationToken::new(),
        )
        .unwrap();
        let named = BTreeSet::from([LosslessPath::from_path(&chosen).unwrap()]);
        let source = FixtureEnvironment::days_later(0);
        let plan = seal(&state, &gate, &scan, &named, &revision, &source).unwrap();
        assert_eq!(plan.targets.len(), 1);
        assert_eq!(plan.steps[0].action_class, ActionClass::DeleteSelectedFiles);
        assert!(
            matches!(&plan.targets[0].binding,TargetBinding::File(file) if file.relative_entry.as_bytes()==b"chosen")
        );
        assert!(journal.try_plan(&plan.plan_id).unwrap().is_none());
        for (status, reason) in [
            (FixtureUse::InUse, "unit_in_use"),
            (FixtureUse::Unknown, "unit_use_unknown"),
        ] {
            source.set_use(status);
            assert!(
                seal(&state, &gate, &scan, &named, &revision, &source)
                    .unwrap_err()
                    .contains(reason)
            );
        }
        source.set_use(FixtureUse::NotInUse);
        assert!(seal(&state, &gate, &scan, &BTreeSet::new(), &revision, &source).is_err());
        let new = root.join("new");
        std::fs::write(&new, b"later").unwrap();
        let added = BTreeSet::from([LosslessPath::from_path(&new).unwrap()]);
        assert!(seal(&state, &gate, &scan, &added, &revision, &source).is_err());
        std::fs::write(&chosen, b"modified after review").unwrap();
        assert!(seal(&state, &gate, &scan, &named, &revision, &source).is_err());
        assert!(chosen.is_file() && new.is_file() && root.join("kept").is_file());
    }
}
