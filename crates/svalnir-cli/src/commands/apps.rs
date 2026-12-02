//! `apps uninstall APP`: the manual Trash plan of one application and of
//! its selected data (`docs/ACTION_CONTRACTS.md` section 7, "Uninstall
//! plan of one application"; backlog task `APP-05`).
//!
//! The command reads the application inventory, makes the plan, and
//! stores it as `clean plan` does; it moves nothing. `clean apply --plan
//! PLAN_ID` applies the plan through the coordinator.

use std::path::PathBuf;

use serde::Serialize;
use svalnir_agent::apps::{HostSignatures, InventoryRequest};
use svalnir_agent::client::cleanup::ManualPlanInputs;
use svalnir_agent::client::cleanup::uninstall::{
    UninstallEntry, UninstallError, UninstallPlan, UninstallSelection, UninstallSources,
    plan_uninstall,
};
use svalnir_agent::journal::OperationJournal;
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::DiscoveryHost;
use svalnir_agent::scan::{CancellationToken, WallScanClock};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::PlanId;
use svalnir_core::plan::explain;

use super::clean::{self, PlanView};
use super::plan_store::RootRecord;
use super::session::{self, ActiveConfig, Now};
use super::{CommandFailure, Invocation};
use crate::cli::AppsUninstallArgs;
use crate::environment::Environment;
use crate::host::Host;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

/// The statement of the plan.
const UNINSTALL_NOTE: &str = "The plan moves the bundle, then each selected data entry, to the Trash; the Trash keeps the files, and a move to the Trash is not reclaimed capacity. A running application is refused, and the plan does not stop it. Apply it with `svalnir clean apply --plan PLAN_ID`.";

/// The application of the plan.
#[derive(Debug, Serialize)]
struct ApplicationView {
    path: PathBuf,
    identifier: Option<String>,
    name: String,
    team_identifier: Option<String>,
}

/// The result of `apps uninstall`.
#[derive(Debug, Serialize)]
struct UninstallView {
    #[serde(flatten)]
    plan: PlanView,
    application: ApplicationView,
    /// Each data entry with its evidence class, its selection, and its
    /// refusal.
    entries: Vec<UninstallEntry>,
}

impl UninstallView {
    fn render(&self) -> String {
        let mut out: String = self.plan.render();
        put_line!(
            out,
            "Application: {} ({})",
            self.application.name,
            self.application.path.display()
        );
        for entry in &self.entries {
            let size: String = entry.size.allocated().map_or_else(
                || "size unavailable".to_owned(),
                |(bytes, complete)| {
                    format!(
                        "{}{}",
                        human_bytes(bytes.get()),
                        if complete { "" } else { " or more" }
                    )
                },
            );
            let state: String = match (entry.selected, entry.refusal) {
                (true, _) => "selected".to_owned(),
                (false, Some(reason)) => format!("refused: {reason}"),
                (false, None) => "not selected".to_owned(),
            };
            let weak: &str = if entry.evidence.is_weak() {
                "   [weak evidence: name only]"
            } else {
                ""
            };
            put_line!(
                out,
                "  {}   {}   {size}   {state}{weak}",
                entry.path.display(),
                entry.evidence.as_str()
            );
        }
        out
    }
}

/// The error of a refusal.
fn uninstall_error(error: &UninstallError) -> ErrorBody {
    match error {
        UninstallError::Refused { code, reason, path } => {
            let mut message: String = match *code {
                "application_not_found" => "the application inventory has no such application".to_owned(),
                "application_ambiguous" => "two bundles have this identifier; name the bundle path".to_owned(),
                "application_protected" => "the application is an Apple application, Svalnir, or a protected location; no plan can move it".to_owned(),
                "application_not_movable" => "the user cannot move the bundle; a helper operation for it is a later task".to_owned(),
                "application_running" => "a process of the user uses the bundle, for example because the application runs; quit it first; the plan does not stop it".to_owned(),
                "application_use_unknown" => "the use check of the bundle is not complete".to_owned(),
                "entry_not_found" => "the path is not a data entry of the application".to_owned(),
                "entry_refused" => "a named data entry is one that no plan can have".to_owned(),
                _ => "a target is not the object that the inventory read".to_owned(),
            };
            if let Some(reason) = reason {
                message.push_str(" (");
                message.push_str(reason);
                message.push(')');
            }
            if let Some(path) = path {
                message.push_str(": ");
                message.push_str(&path.display().to_string());
            }
            message.push_str("; the command made no change");
            let family: ErrorFamily = match *code {
                "application_not_found" | "application_ambiguous" | "entry_not_found" => {
                    ErrorFamily::Request
                }
                "application_use_unknown" | "target_changed" => ErrorFamily::Evidence,
                _ => ErrorFamily::Eligibility,
            };
            ErrorBody::new(*code, family, ErrorStage::Dispatch, &message).with_fields(&["app"])
        }
        UninstallError::Plan(error) => super::evict::manual_plan_error(error),
    }
}

/// The root record of the plan document for a root of a target.
fn root_record(root: &svalnir_agent::rules::BoundRoot) -> Option<RootRecord> {
    Some(RootRecord {
        root_id: root.binding.root_id.clone(),
        path: LosslessPath::from_path(&root.binding.path).ok()?,
        object: root.object,
        volume: root.volume.clone(),
    })
}

/// `apps uninstall APP`.
pub(crate) fn uninstall(
    arguments: &AppsUninstallArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let resolve = |paths: &[PathBuf], fields: &'static [&'static str]| {
        paths
            .iter()
            .map(|path| environment.resolve(path, fields))
            .collect::<Result<Vec<PathBuf>, ErrorBody>>()
    };
    let selection = UninstallSelection {
        with: resolve(&arguments.entries, &["entry"])?,
        without: resolve(&arguments.without, &["without"])?,
    };
    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let mut journal: OperationJournal = session::open_journal(environment)?;
    let authority = session::read_authority(&journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(&journal, &authority.state)?;
    let locations: ProtectedLocations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let discovery_host: DiscoveryHost =
        DiscoveryHost::manual(session::current_uid(), locations.clone(), &config);
    let evidence = environment.seams.discovery_environment();
    let mut request: InventoryRequest = InventoryRequest::of_host(
        locations.home_directory().map(std::path::Path::to_path_buf),
        environment.seams.full_disk_access(),
    );
    if cfg!(test) {
        // A test reads only the fixture home directory.
        request
            .folders
            .retain(|folder| folder.folder == svalnir_core::app::AppFolder::User);
    }
    let plan_text: String = session::new_id("plan");
    let home: Option<LosslessPath> = locations
        .home_directory()
        .and_then(|home| LosslessPath::from_path(home).ok());
    let principal = session::principal();
    let inputs = ManualPlanInputs {
        plan_text: &plan_text,
        principal: &principal,
        policy_revision: &active.revision.revision_id,
        config: &config,
        clock: &now.clock,
        created_wall: now.wall,
        home_directory: home.as_ref(),
    };
    let cancel = CancellationToken::new();
    let planned: UninstallPlan = plan_uninstall(
        &arguments.app,
        &selection,
        &UninstallSources {
            inventory: &request,
            signatures: &HostSignatures,
            host: &discovery_host,
            environment: evidence.as_ref(),
            cancel: &cancel,
            clock: &WallScanClock,
        },
        &inputs,
    )
    .map_err(|error| uninstall_error(&error))?;
    let roots: Vec<RootRecord> = planned.roots.iter().filter_map(root_record).collect();
    clean::store_plan(&mut journal, environment, &planned.outcome, roots.clone())?;
    let view = UninstallView {
        plan: PlanView {
            scan_id: None,
            explanation: explain(&planned.outcome, &now.clock),
            stale_entries: Vec::new(),
            operation_id: None,
            cleanup_roots: roots.into_iter().map(|root| root.path).collect(),
            has_plan_document: true,
            plan_document: "used",
            discovery: None,
            owner: None,
            repository_warnings: Vec::new(),
            worktree: None,
            duplicates: None,
            note: UNINSTALL_NOTE,
        },
        application: ApplicationView {
            path: planned.application.path.clone(),
            identifier: planned.application.identifier().map(str::to_owned),
            name: planned.application.info.name().to_owned(),
            team_identifier: planned
                .application
                .signature
                .team_identifier()
                .map(str::to_owned),
        },
        entries: planned.entries,
    };
    invocation.emit(Kind::Report, &view, UninstallView::render)?;
    Ok(ExitStatus::Success)
}

/// The check of `clean apply` for an uninstall plan: it is never for a
/// coding agent (`docs/ACTION_CONTRACTS.md` section 7).
///
/// # Errors
///
/// Returns the refusal for a coding agent.
pub(crate) fn check_apply(
    plan: &svalnir_core::action::Plan,
    arguments: &crate::cli::CleanApplyArgs,
) -> Result<(), ErrorBody> {
    if plan.uninstall.is_some() && arguments.coding_agent {
        return Err(coding_agent_refused(&plan.plan_id));
    }
    Ok(())
}

/// The refusal of an uninstall plan for a coding agent.
fn coding_agent_refused(plan_id: &PlanId) -> ErrorBody {
    ErrorBody::new(
        "coding_agent_not_permitted",
        ErrorFamily::Eligibility,
        ErrorStage::Admission,
        "a coding agent cannot apply the uninstall plan of an application; a person applies it with `svalnir clean apply`; the command made no change",
    )
    .with_fields(&["plan"])
    .with_plan(plan_id.as_str())
}
