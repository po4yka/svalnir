//! `clean plan`, `clean show`, and `clean apply`.
//!
//! `clean plan` and `clean show` change no file of the user: they read a
//! saved scan, the current identity of each recorded entry, and the
//! journal, and they write only the sealed plan and the plan document of
//! this client. `clean apply` hands the plan to the coordinator
//! ([`super::apply`]).
//!
//! The candidates of a plan in the `trash` or the `permanent` mode are the
//! entries that the saved scan record names: its largest files and its
//! largest directories below the scan root. The user names each entry of
//! the plan ([`super::selection`]); with no entry, the command lists the
//! candidates and makes no plan. The plan builder leaves out an
//! overlapping entry and states the reason, and the command refuses a
//! named entry that a protection covers.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

use serde::Serialize;
use svalnir_agent::journal::OperationJournal;
#[cfg(test)]
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::root_id_of;
use svalnir_agent::scan::ScanResult;
use svalnir_core::action::{Plan, TargetBinding};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{OperationId, PlanId, RootId, ScanId, TargetId};
use svalnir_core::plan::{
    CleanupEntry, PlanBuildError, PlanExplanation, PlanMode, PlanOutcome, PlanPreview,
    SelectionPreset, SizeEstimate, TargetPreview, explain, mode_of,
};
#[cfg(test)]
use svalnir_core::policy::ProtectionFact;

use super::apply::{self, ApplyFlow};
use super::plan_store::{self, PlanDocument, RootRecord};
use super::session::{self, ActiveConfig, Now, journal_error};
use super::{CommandFailure, Invocation};
use super::{plan_view, selection};
use crate::cli::{CleanApplyArgs, CleanMode, CleanPlanArgs, PlanRef};
use crate::environment::Environment;
use crate::host::Host;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::text::{escape, put_line};

pub(crate) const PLAN_NOTE: &str = "This command changed no file. The plan gives no authority: apply it with `svalnir clean apply --plan PLAN_ID`, which asks for the approval of this plan and checks each target again.";

pub(crate) const EMPTY_PLAN_NOTE: &str =
    "No entry is in the plan, so there is no plan to apply. This command changed no file.";

pub(crate) use svalnir_agent::client::cleanup::trash::{RepositoryWarning, StaleEntry};
use svalnir_agent::client::cleanup::trash::{
    ScanPlanInputs, ScanRoot, ScanRootError, SelectionInputs, build_scan_plan, recorded_paths,
    repository_warnings, scan_root, select_entries,
};

/// The entries of `entries` that are a directory with a Git repository, or
/// a directory that the repository check could not examine in full, each
/// with the reason (`client::cleanup::trash::repository_refusals`).
pub(crate) fn repository_refusals<'a>(
    entries: impl Iterator<Item = &'a LosslessPath>,
) -> Vec<RepositoryWarning> {
    svalnir_agent::client::cleanup::trash::repository_refusals(entries)
}

/// The result of `clean plan` and `clean show`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct PlanView {
    /// The scan that supplied the candidates.
    pub(crate) scan_id: Option<ScanId>,
    /// The plan, its consequence, its targets, and the entries that were
    /// left out.
    pub(crate) explanation: PlanExplanation,
    /// The entries of the scan record that are not candidates now.
    pub(crate) stale_entries: Vec<StaleEntry>,
    /// The operation of the plan, when it was applied.
    pub(crate) operation_id: Option<OperationId>,
    /// The cleanup roots of the plan, from the root path that the sealed
    /// plan binds for each file target: the executor changes no entry that
    /// is not below one of them. Empty when the plan has no file target.
    pub(crate) cleanup_roots: Vec<LosslessPath>,
    /// False when this client has no usable plan document: the estimates
    /// and the entries that were left out are then not known. The paths
    /// are those of the sealed plan.
    pub(crate) has_plan_document: bool,
    /// `used`, `absent`, `not_readable`, or `disagrees_with_plan`.
    pub(crate) plan_document: &'static str,
    /// The rule discovery behind the plan, for a plan of the `evict` mode
    /// that this invocation made. A plan of a scan has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) discovery: Option<super::evict::DiscoveryView>,
    /// The owner command of a plan of the `owner` mode that this
    /// invocation made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<super::owner::OwnerView>,
    /// The selected directories of a `trash` or `permanent` plan that hold
    /// a Git repository, for `clean plan`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) repository_warnings: Vec<RepositoryWarning>,
    /// The confirmation of the plan of one linked Git worktree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) worktree: Option<super::worktree::WorktreeView>,
    /// The kept copy of each target of a duplicate plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) duplicates: Option<super::duplicates::DuplicatesPlanView>,
    pub(crate) note: &'static str,
}

impl PlanView {
    pub(crate) fn render(&self) -> String {
        let mut out = String::new();
        plan_view::render(&self.explanation, &self.cleanup_roots, &mut out);
        if !self.repository_warnings.is_empty() {
            put_line!(
                out,
                "\nWarning: {} selected entries hold a Git repository, or could not be checked for one. A repository can hold commits and changes that exist nowhere else. The plan does not refuse these entries:",
                self.repository_warnings.len()
            );
            for warning in self
                .repository_warnings
                .iter()
                .take(plan_view::TEXT_LIST_LIMIT)
            {
                let at: String = warning.path.as_ref().map_or_else(String::new, |path| {
                    format!("  (at {})", path.display_label())
                });
                put_line!(
                    out,
                    "  {}  {}{at}",
                    warning.code,
                    warning.entry.display_label()
                );
            }
            if self.repository_warnings.len() > plan_view::TEXT_LIST_LIMIT {
                out.push_str("  ...\n");
            }
        }
        if !self.stale_entries.is_empty() {
            put_line!(
                out,
                "\nNot candidates now ({} entries of the scan record):",
                self.stale_entries.len()
            );
            for entry in self.stale_entries.iter().take(plan_view::TEXT_LIST_LIMIT) {
                put_line!(out, "  {}  {}", entry.reason, entry.path.display_label());
            }
            if self.stale_entries.len() > plan_view::TEXT_LIST_LIMIT {
                out.push_str("  ...\n");
            }
        }
        if let Some(discovery) = &self.discovery {
            discovery.render(&mut out);
        }
        if let Some(owner) = &self.owner {
            owner.render(&mut out);
        }
        if let Some(worktree) = &self.worktree {
            worktree.render(&mut out);
        }
        if let Some(duplicates) = &self.duplicates {
            duplicates.render(&mut out);
        }
        if let Some(operation_id) = &self.operation_id {
            put_line!(out, "\nApplied: operation {operation_id}");
        }
        if !self.has_plan_document {
            out.push_str(match self.plan_document {
                "not_readable" => {
                    "\nThe plan document of this client cannot be read, so the estimates are not known.\n"
                }
                "disagrees_with_plan" => {
                    "\nThe plan document of this client does not agree with the stored plan and is not used, so the estimates are not known.\n"
                }
                _ => {
                    "\nThis client has no plan document for the plan, so the estimates are not known.\n"
                }
            });
        }
        put_line!(out, "\n{}", escape(self.note));
        out
    }
}

pub(crate) fn plan_error(error: &PlanBuildError) -> ErrorBody {
    let code: &'static str = match error {
        PlanBuildError::ScanChanged => {
            return scan_stale("the selected tree changed or cannot be verified");
        }
        PlanBuildError::TooManyEntries { .. } => "selection_too_large",
        PlanBuildError::Rule(_) => "rule_mode_not_validated",
        PlanBuildError::UnsupportedExecutor => "helper_not_available",
        PlanBuildError::Authority | PlanBuildError::Principal => "plan_authority_not_usable",
        PlanBuildError::Lifetime | PlanBuildError::Limits => "plan_limits_not_usable",
        _ => "plan_not_buildable",
    };
    ErrorBody::new(
        code,
        error.family(),
        ErrorStage::Admission,
        format!("the plan cannot be built: {error}; the command made no change"),
    )
}

pub(crate) fn scan_stale(detail: &str) -> ErrorBody {
    ErrorBody::new(
        "scan_stale",
        ErrorFamily::Evidence,
        ErrorStage::Collection,
        format!("the saved scan does not describe the current state: {detail}; scan again; the command made no change"),
    )
    .with_fields(&["scan"])
    .with_next_action(NextAction::RefreshObservation)
}

/// The cleanup root of a scan (`client::cleanup::trash::scan_root`), with
/// the error codes of the CLI.
fn root_record(scan: &ScanResult) -> Result<RootRecord, ErrorBody> {
    let root: ScanRoot = scan_root(scan).map_err(scan_root_error)?;
    Ok(RootRecord {
        root_id: root.root_id,
        path: root.path,
        object: root.object,
        volume: root.volume,
    })
}

/// The error of the CLI for a cleanup root that a plan cannot have.
pub(crate) fn scan_root_error(error: ScanRootError) -> ErrorBody {
    match error {
        ScanRootError::RootWithoutComponent => ErrorBody::new(
            "plan_not_buildable",
            ErrorFamily::Request,
            ErrorStage::Admission,
            "the path `/` cannot be a cleanup root; scan a directory below it and clean that scan; the command made no change",
        )
        .with_fields(&["scan"]),
        ScanRootError::Stale(detail) => scan_stale(detail),
        ScanRootError::VolumeIdentity => ErrorBody::new(
            "volume_identity_unavailable",
            ErrorFamily::Evidence,
            ErrorStage::Collection,
            "the volume of the scan root has no identity that a plan can bind; the command made no change",
        ),
        ScanRootError::Identity => session::identity_error(),
    }
}

/// The root of each file target and of each owner-operation target of a
/// sealed plan: its identity, its path, and its object.
fn plan_roots(plan: &Plan) -> Vec<(&RootId, &LosslessPath, &FileObjectEvidence)> {
    plan.targets
        .iter()
        .filter_map(|target| match &target.binding {
            TargetBinding::File(binding) => {
                Some((&binding.root_id, &binding.root_path, &binding.root_object))
            }
            TargetBinding::OwnerOperation(owner) => {
                Some((&owner.root_id, &owner.root_path, &owner.root_object))
            }
            TargetBinding::Application(_) | TargetBinding::Process(_) => None,
        })
        .collect()
}

/// Whether a plan document agrees with the sealed plan of the journal:
/// the same digest, the same plan, and cleanup roots that are exactly
/// those that the file targets and the owner-operation targets of the
/// plan bind, each with the path and the object that the sealed plan binds
/// for it and with the identity that its values give.
///
/// A root that no target binds is refused. The document gives the
/// executor no root: the coordinator takes the approved roots from the
/// sealed plan. The check keeps a changed document out of the view and out
/// of the volumes of the capacity observations.
fn document_agrees(document: &PlanDocument, plan: &Plan) -> bool {
    let bound_roots: Vec<(&RootId, &LosslessPath, &FileObjectEvidence)> = plan_roots(plan);
    let bound: BTreeSet<&RootId> = bound_roots.iter().map(|(root_id, _, _)| *root_id).collect();
    let named: BTreeSet<&RootId> = document.roots.iter().map(|root| &root.root_id).collect();
    named == bound
        && roots_agree(&document.roots, &bound_roots)
        && named.len() == document.roots.len()
        && document.roots.iter().all(|root| {
            root_id_of(&root.path, root.object, &root.volume).as_ref() == Some(&root.root_id)
        })
        && &document.digest == plan.digest()
        && document.outcome.plan.as_ref() == Some(plan)
}

/// Whether each root that a sealed plan binds has, in `roots`, a record with
/// the same identity, the same path, and the same object. The sealed plan
/// binds the path and the object of the root of each target, so the root of
/// a document must be that root.
fn roots_agree(
    roots: &[RootRecord],
    bound: &[(&RootId, &LosslessPath, &FileObjectEvidence)],
) -> bool {
    bound.iter().all(|(root_id, path, object)| {
        roots
            .iter()
            .any(|root| &root.root_id == *root_id && &root.path == *path && &root.object == *object)
    })
}

/// The display path of each file target of a stored plan: the path of its
/// cleanup root and its relative entry, which the sealed plan binds. No
/// plan document is necessary, and the path text of a document is not
/// used.
pub(crate) fn bound_paths(plan: &Plan) -> BTreeMap<TargetId, LosslessPath> {
    plan.targets
        .iter()
        .filter_map(|target| match &target.binding {
            TargetBinding::File(binding) => Some((target.target_id.clone(), bound_path(binding)?)),
            TargetBinding::Application(_)
            | TargetBinding::Process(_)
            | TargetBinding::OwnerOperation(_) => None,
        })
        .collect()
}

/// The path of a file target: the path of its cleanup root and its
/// relative entry, which the sealed plan binds.
fn bound_path(binding: &svalnir_core::action::FileBinding) -> Option<LosslessPath> {
    let mut bytes: Vec<u8> = binding.root_path.as_bytes().to_vec();
    if bytes.last() != Some(&b'/') {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(binding.relative_entry.as_bytes());
    LosslessPath::from_bytes(bytes).ok()
}

/// The hard protection of a file entry, from the catalog of protected
/// file locations: storage of the operating system, swap storage, the
/// state directory of Svalnir, and the home directory with each directory
/// that contains it ([`ProtectedLocations`]). The coordinator applies the
/// same catalog again at admission, the filesystem executor refuses the
/// home directory and its ancestors, and the plan builder applies the
/// `[protections]` table.
///
/// `home` and `state_directory` have no symbolic link, as `canonicalize`
/// gives them. The catalog compares path text.
#[cfg(test)]
fn file_protection(
    path: &Path,
    home: Option<&Path>,
    state_directory: Option<&Path>,
) -> ProtectionFact {
    locations_of(home, state_directory).of_text(path)
}

#[cfg(test)]
fn locations_of(home: Option<&Path>, state_directory: Option<&Path>) -> ProtectedLocations {
    ProtectedLocations::from_resolved(
        home.map(Path::to_path_buf),
        state_directory.map(Path::to_path_buf),
    )
}

/// The hard protection of the entry at `path`, for its own location and
/// for its resolved form ([`ProtectedLocations::of_entry`]).
#[cfg(test)]
fn entry_protection(
    path: &Path,
    home: Option<&Path>,
    state_directory: Option<&Path>,
) -> ProtectionFact {
    locations_of(home, state_directory).of_entry(path)
}

/// The candidates of a plan and the entries that are not candidates.
struct Selection {
    entries: Vec<CleanupEntry>,
    stale: Vec<StaleEntry>,
}

/// Makes the candidates of a plan from the entries that the scan record
/// names, or only from those of `named`
/// (`client::cleanup::trash::select_entries`).
fn select(
    scan: &ScanResult,
    root: &RootRecord,
    mode: CleanMode,
    plan_text: &str,
    environment: &Environment,
    named: Option<&BTreeSet<LosslessPath>>,
) -> Result<Selection, ErrorBody> {
    let home: Option<PathBuf> = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok());
    // A state directory that does not resolve gives no state directory, so
    // an entry that no other rule protects has an unknown protection.
    let state_directory: Option<PathBuf> =
        std::fs::canonicalize(environment.state_directory()?).ok();
    let root = ScanRoot {
        root_id: root.root_id.clone(),
        path: root.path.clone(),
        object: root.object,
        volume: root.volume.clone(),
    };
    let selected = select_entries(
        scan,
        &SelectionInputs {
            root: &root,
            permanent: mode == CleanMode::Permanent,
            plan_text,
            home: home.as_deref(),
            state_directory: state_directory.as_deref(),
            named,
        },
    )
    .map_err(|_| session::identity_error())?;
    Ok(Selection {
        entries: selected.entries,
        stale: selected.stale,
    })
}

fn plan_not_found(plan_id: &str) -> ErrorBody {
    ErrorBody::new(
        "plan_not_found",
        ErrorFamily::Evidence,
        ErrorStage::Storage,
        "the journal has no plan with this ID; the command made no change",
    )
    .with_fields(&["plan"])
    .with_plan(plan_id)
    .with_next_action(NextAction::PrepareNewPlan)
}

fn parse_plan_id(text: &str) -> Result<PlanId, ErrorBody> {
    PlanId::new(text)
        .map_err(|_| session::invalid_identifier("invalid_plan_id", "plan ID", &["plan"]))
}

/// The selection of one plan of a scan.
struct ScanSelection<'a> {
    started: Option<svalnir_core::time::WallTime>,
    plan_id: &'a PlanId,
    policy_revision: &'a svalnir_core::id::PolicyRevisionId,
    mode: CleanMode,
    entries: &'a [CleanupEntry],
    preset: Option<&'a SelectionPreset>,
}

/// Builds the plan of a selection with the plan builder
/// (`client::cleanup::trash::build_scan_plan`).
fn build(
    environment: &Environment,
    now: &Now,
    config: &svalnir_core::config::ValidatedConfig,
    selection: &ScanSelection<'_>,
) -> Result<PlanOutcome, ErrorBody> {
    let home: Option<LosslessPath> = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .and_then(|home| LosslessPath::from_path(&home).ok());
    let principal = session::principal();
    build_scan_plan(
        &ScanPlanInputs {
            plan_id: selection.plan_id,
            principal: &principal,
            policy_revision: selection.policy_revision,
            config,
            clock: &now.clock,
            created_wall: now.wall,
            home: home.as_ref(),
            permanent: selection.mode == CleanMode::Permanent,
            entries: selection.entries,
            preset: selection.preset,
        },
        selection.started,
    )
    .map_err(|error| plan_error(&error))
}

/// The candidates of a scan for review, with no selection: no plan, no
/// plan document, and no journal change.
fn list_candidates(
    scan: &ScanResult,
    mode: CleanMode,
    local_trash: bool,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let root: RootRecord = root_record(scan)?;
    let listed: Selection = select(scan, &root, mode, "candidate", invocation.environment, None)?;
    let mut view = selection::CandidatesView::new(
        scan.scan_id.clone(),
        if mode == CleanMode::Permanent {
            "permanent"
        } else {
            "trash"
        },
        &listed.entries,
        listed.stale,
    );
    if local_trash {
        let mut saved = scan.clone();
        let eligible: BTreeSet<_> = listed.entries.iter().map(|entry| &entry.path).collect();
        saved.largest_files.retain(|f| eligible.contains(&f.path));
        saved
            .largest_directories
            .retain(|f| eligible.contains(&f.path));
        let path = invocation
            .environment
            .plan_directory()?
            .join("trash-review.json");
        plan_store::write_document(
            invocation.environment,
            &path,
            &(plan_store::DOCUMENT_VERSION, &saved),
        )?;
        view.note = "No plan was made. Select top-level names with clean plan --mode permanent --trash --entry NAME. Permanent removal cannot be undone.";
    }
    invocation.emit(Kind::Report, &view, selection::CandidatesView::render)?;
    Ok(selection::NO_ENTRY_STATUS)
}

/// `clean plan --mode evict`: no entry, and a rule or a preset.
fn evict_plan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    if !arguments.entries.is_empty() {
        return Err(selection::entry_not_accepted().into());
    }
    if arguments.rule.is_none() && arguments.profile.is_none() {
        return Err(rule_required().into());
    }
    super::evict::plan(arguments, invocation)
}

/// The error of the `evict` mode with no rule and no preset.
fn rule_required() -> ErrorBody {
    ErrorBody::new(
        "rule_required",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        "the `evict` mode needs `--rule RULE_ID`, or `--profile PRESET` to select the rules of a preset; the command made no change",
    )
    .with_fields(&["rule", "profile"])
}

pub(crate) fn plan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    super::inspect::check_plan_options(arguments)?;
    if arguments.duplicates.is_some() {
        return super::duplicates::plan(arguments, invocation);
    }
    if arguments.mode == CleanMode::Owner {
        return super::owner::plan(arguments, invocation);
    }
    if arguments.mode == CleanMode::Evict {
        return evict_plan(arguments, invocation);
    }
    // A preset only filters: the plan builder leaves out each entry that
    // the preset does not include. An entry of a scan has no rule, so the
    // preset of this build includes none of them.
    let preset: Option<SelectionPreset> = arguments
        .profile
        .as_deref()
        .map(|name| super::evict::preset(name, None))
        .transpose()?;
    if arguments.mode == CleanMode::Restore {
        return restore_plan(arguments, invocation);
    }
    if arguments.local_trash.trash {
        let scan = trash_review(arguments, invocation.environment)?;
        return plan_scan(arguments, invocation, scan, None, None);
    }
    let Some(scan_text) = arguments.scan.as_deref() else {
        return Err(ErrorBody::new(
            "scan_required",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "the `trash` and `permanent` modes need `--scan SCAN_ID`: their candidates are the entries of a saved scan; the command made no change",
        )
        .with_fields(&["scan"])
        .into());
    };
    let environment: &Environment = invocation.environment;
    let scan: ScanResult = super::scan::load_scan(scan_text, environment)?;
    plan_scan(arguments, invocation, scan, preset.as_ref(), None)
}

fn trash_error(code: &'static str) -> ErrorBody {
    ErrorBody::new(
        code,
        ErrorFamily::Evidence,
        ErrorStage::Storage,
        format!(
            "Trash review failed ({code}). Check Full Disk Access and list the local Trash again with clean plan --mode permanent --trash. No item was removed."
        ),
    )
}

fn trash_review(
    arguments: &CleanPlanArgs,
    environment: &Environment,
) -> Result<ScanResult, ErrorBody> {
    use svalnir_agent::client::cleanup::review::{list_trash, trash_root};
    let gate =
        super::scan::consent_gate(environment).ok_or_else(|| trash_error("home_not_known"))?;
    let path = environment.plan_directory()?.join("trash-review.json");
    if arguments.entries.is_empty() {
        let id = ScanId::new(session::new_id("trash")).map_err(|_| session::identity_error())?;
        let scan = list_trash(&gate, id, &svalnir_agent::scan::CancellationToken::new())
            .map_err(trash_error)?;

        return Ok(scan);
    }
    let root = trash_root(&gate).map_err(trash_error)?;
    let missing = || trash_error("trash_review_required");
    let (version, scan): (u32, ScanResult) =
        plan_store::read_document(&path, missing)?.ok_or_else(missing)?;
    if version != plan_store::DOCUMENT_VERSION
        || scan.root != root
        || scan.schema_version != svalnir_agent::scan::SCAN_RESULT_SCHEMA_VERSION
    {
        return Err(missing());
    }
    Ok(scan)
}

struct Restoring {
    operation: OperationId,
    items: BTreeMap<LosslessPath, svalnir_agent::client::cleanup::restore::Transfer>,
}

fn restore_error(code: &'static str) -> ErrorBody {
    ErrorBody::new(
        code,
        ErrorFamily::Evidence,
        ErrorStage::Storage,
        format!(
            "Cannot restore the selected transfer ({code}). Check the Trash item and its original folder. Nothing was moved."
        ),
    )
}

fn restore_plan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    use svalnir_agent::client::cleanup::{restore, review};
    let environment = invocation.environment;
    let operation = OperationId::new(
        arguments
            .local_trash
            .operation
            .as_deref()
            .ok_or_else(|| restore_error("operation_required"))?,
    )
    .map_err(|_| restore_error("invalid_operation_id"))?;
    let gate =
        super::scan::consent_gate(environment).ok_or_else(|| trash_error("home_not_known"))?;
    let root = review::trash_root(&gate).map_err(trash_error)?;
    let items = restore::transfers(
        &session::open_journal(environment)?,
        &operation,
        session::current_uid(),
        &root.to_path_buf(),
    )
    .map_err(restore_error)?;
    let id = ScanId::new(session::new_id("restore")).map_err(|_| session::identity_error())?;
    let scan = review::list_trash(&gate, id, &svalnir_agent::scan::CancellationToken::new())
        .map_err(trash_error)?;
    plan_scan(
        arguments,
        invocation,
        scan,
        None,
        Some(Restoring { operation, items }),
    )
}

fn selected_paths(
    arguments: &CleanPlanArgs,
    scan: &ScanResult,
    restore: Option<&Restoring>,
    environment: &Environment,
) -> Result<BTreeSet<LosslessPath>, CommandFailure> {
    let named: BTreeSet<LosslessPath> = if let Some(r) = restore {
        if arguments.entries.is_empty() {
            r.items.keys().cloned().collect()
        } else {
            let names = svalnir_agent::client::cleanup::review::named_trash_entries(
                scan,
                &arguments.entries,
            )
            .map_err(restore_error)?;
            if names.iter().any(|name| !r.items.contains_key(name)) {
                return Err(restore_error("trash_transfer_unavailable").into());
            }
            names
        }
    } else if arguments.local_trash.trash {
        svalnir_agent::client::cleanup::review::named_trash_entries(scan, &arguments.entries)
            .map_err(trash_error)?
    } else {
        selection::named_entries(
            // The scan root is the cleanup root and never a target.
            &recorded_paths(scan)
                .filter(|path| *path != &scan.root)
                .collect::<Vec<&LosslessPath>>(),
            &arguments.entries,
            environment,
        )?
    };
    Ok(named)
}

fn plan_scan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
    scan: ScanResult,
    preset: Option<&SelectionPreset>,
    restore: Option<Restoring>,
) -> Result<ExitStatus, CommandFailure> {
    let environment = invocation.environment;
    if arguments.entries.is_empty() && restore.is_none() {
        return list_candidates(
            &scan,
            arguments.mode,
            arguments.local_trash.trash,
            invocation,
        );
    }
    let named = selected_paths(arguments, &scan, restore.as_ref(), environment)?;
    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let mut journal: OperationJournal = session::open_journal(environment)?;
    let authority = session::read_authority(&journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(&journal, &authority.state)?;

    let plan_text: String = session::new_id("plan");
    let plan_id: PlanId = PlanId::new(plan_text.clone()).map_err(|_| session::identity_error())?;
    let root: RootRecord = root_record(&scan)?;
    let chosen: Selection = select(
        &scan,
        &root,
        arguments.mode,
        &plan_text,
        environment,
        Some(&named),
    )?;
    if arguments.local_trash.trash {
        if !chosen.stale.is_empty() || chosen.entries.len() != named.len() {
            return Err(trash_error("trash_entry_changed").into());
        }
        svalnir_agent::client::cleanup::review::check_selection(
            &named,
            session::current_uid(),
            environment.seams.discovery_environment().as_ref(),
        )
        .map_err(trash_error)?;
    }
    if restore.is_some() && (!chosen.stale.is_empty() || chosen.entries.len() != named.len()) {
        return Err(restore_error("trash_item_changed").into());
    }
    let mut outcome: PlanOutcome = build(
        environment,
        &now,
        &config,
        &ScanSelection {
            started: scan.started.wall,
            plan_id: &plan_id,
            policy_revision: &active.revision.revision_id,
            mode: arguments.mode,
            entries: &chosen.entries,
            preset,
        },
    )?;
    selection::refuse_protected(&outcome)?;
    if let Some(r) = restore {
        svalnir_agent::client::cleanup::restore::seal(&mut outcome, &r.operation, &r.items)
            .map_err(restore_error)?;
    }
    let has_plan: bool = outcome.plan.is_some();
    if let Some(plan) = &outcome.plan {
        // The journal has the sealed plan before the document names it.
        journal
            .try_record_plan(plan)
            .map_err(|error| journal_error(&error))?;
        let mut document =
            PlanDocument::new(plan_id.clone(), plan.digest().clone(), outcome.clone());
        document.roots = vec![root.clone()];
        document.scan_id = Some(scan.scan_id.clone());
        plan_store::save_plan(environment, &document)?;
        plan_store::prune(environment);
    }
    let explanation: PlanExplanation = explain(&outcome, &now.clock);
    let repository_warnings: Vec<RepositoryWarning> = repository_warnings(&explanation);
    let view = PlanView {
        scan_id: Some(scan.scan_id),
        explanation,
        stale_entries: chosen.stale,
        operation_id: None,
        cleanup_roots: has_plan.then_some(root.path).into_iter().collect(),
        has_plan_document: has_plan,
        plan_document: if has_plan { "used" } else { "absent" },
        discovery: None,
        owner: None,
        repository_warnings,
        worktree: None,
        duplicates: None,
        note: if has_plan { PLAN_NOTE } else { EMPTY_PLAN_NOTE },
    };
    invocation.emit(Kind::Report, &view, PlanView::render)?;
    Ok(ExitStatus::Success)
}

/// Records the sealed plan of `outcome` in the journal, then saves its
/// plan document with the cleanup roots `roots`. An outcome with no plan
/// records and saves nothing.
///
/// # Errors
///
/// Returns the error of the journal or of the plan store.
pub(crate) fn store_plan(
    journal: &mut OperationJournal,
    environment: &Environment,
    outcome: &PlanOutcome,
    roots: Vec<RootRecord>,
) -> Result<(), ErrorBody> {
    let Some(plan) = &outcome.plan else {
        return Ok(());
    };
    // The journal has the sealed plan before the document names it.
    journal
        .try_record_plan(plan)
        .map_err(|error| journal_error(&error))?;
    let mut document =
        PlanDocument::new(plan.plan_id.clone(), plan.digest().clone(), outcome.clone());
    document.roots = roots;
    plan_store::save_plan(environment, &document)?;
    plan_store::prune(environment);
    Ok(())
}

/// What this client has as the plan document of a stored plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocumentState {
    /// The document agrees with the stored plan and is used.
    Used,
    /// There is no document.
    Absent,
    /// The document cannot be read or decoded.
    NotReadable,
    /// The document does not agree with the stored plan.
    Disagrees,
}

impl DocumentState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Used => "used",
            Self::Absent => "absent",
            Self::NotReadable => "not_readable",
            Self::Disagrees => "disagrees_with_plan",
        }
    }
}

/// The stored plan and the plan document of this client. A document that
/// does not agree with the stored plan is not used.
pub(crate) struct StoredPlan {
    pub(crate) plan: Plan,
    pub(crate) document: Option<PlanDocument>,
    pub(crate) document_state: DocumentState,
}

impl StoredPlan {
    /// The cleanup roots of the plan: the root path that the sealed plan
    /// binds for each file target and the scope root of each owner
    /// operation, one time for each root identity. The digest that the user
    /// approves covers these values, so the list needs no plan document.
    pub(crate) fn cleanup_roots(&self) -> Vec<LosslessPath> {
        let roots: BTreeMap<&RootId, &LosslessPath> = plan_roots(&self.plan)
            .into_iter()
            .map(|(root_id, path, _)| (root_id, path))
            .collect();
        roots.into_values().cloned().collect()
    }
}

/// Reads the stored plan and the plan document of this client.
///
/// A document that cannot be read is not an error of this function: the
/// journal has the plan and its operation, and a result that needs no
/// document is not lost. [`StoredPlan::document_state`] has the reason.
pub(crate) fn load_plan(
    journal: Option<&OperationJournal>,
    environment: &Environment,
    plan_id: &PlanId,
) -> Result<StoredPlan, ErrorBody> {
    let plan: Plan = journal
        .ok_or_else(|| plan_not_found(plan_id.as_str()))?
        .try_plan(plan_id)
        .map_err(|error| journal_error(&error))?
        .ok_or_else(|| plan_not_found(plan_id.as_str()))?;
    let (document, document_state): (Option<PlanDocument>, DocumentState) =
        match plan_store::load_plan(environment, plan_id) {
            Ok(Some(document)) if document_agrees(&document, &plan) => {
                (Some(document), DocumentState::Used)
            }
            Ok(Some(_)) => (None, DocumentState::Disagrees),
            Ok(None) => (None, DocumentState::Absent),
            // A document of a different version is refused, as a stored
            // plan of a different version is: there is no migration.
            Err(error) if &*error.code == plan_store::PLAN_VERSION_NOT_SUPPORTED => {
                return Err(error.with_plan(plan_id.as_str()));
            }
            Err(_) => (None, DocumentState::NotReadable),
        };
    Ok(StoredPlan {
        plan,
        document,
        document_state,
    })
}

/// The stored plan of an operation for a report, when the journal has it.
/// A plan or a document that cannot be read gives a report with no
/// display path and no measurement.
pub(crate) fn load_for_report(
    journal: &OperationJournal,
    environment: &Environment,
    plan_id: &PlanId,
) -> Option<StoredPlan> {
    load_plan(Some(journal), environment, plan_id).ok()
}

/// The builder result of a stored plan: that of the plan document, or a
/// result with the plan and no display data.
pub(crate) fn outcome_of(stored: &StoredPlan) -> Result<PlanOutcome, ErrorBody> {
    if let Some(document) = &stored.document {
        // The display path of a file target comes from the values that
        // the sealed plan binds, not from the text of the document.
        let mut outcome: PlanOutcome = document.outcome.clone();
        for preview in &mut outcome.preview.targets {
            match stored
                .plan
                .target(&preview.target_id)
                .map(|target| &target.binding)
            {
                Some(TargetBinding::File(binding)) => preview.path = bound_path(binding),
                Some(TargetBinding::OwnerOperation(owner)) => {
                    preview.path = Some(owner.root_path.clone());
                }
                _ => {}
            }
        }
        return Ok(outcome);
    }
    let mode: PlanMode = mode_of(&stored.plan).ok_or_else(|| {
        ErrorBody::new(
            "plan_not_executable",
            ErrorFamily::Request,
            ErrorStage::Storage,
            "the stored plan has a mode that this build does not recognize",
        )
    })?;
    Ok(PlanOutcome {
        mode,
        preview: PlanPreview {
            targets: stored
                .plan
                .targets
                .iter()
                .map(|target| TargetPreview {
                    target_id: target.target_id.clone(),
                    // The path of a file target is in the sealed plan.
                    path: match &target.binding {
                        TargetBinding::File(binding) => bound_path(binding),
                        TargetBinding::OwnerOperation(owner) => Some(owner.root_path.clone()),
                        TargetBinding::Application(_) | TargetBinding::Process(_) => None,
                    },
                    estimate: SizeEstimate::default(),
                })
                .collect(),
            batches: Vec::new(),
            omitted: Vec::new(),
            preset: None,
        },
        plan: Some(stored.plan.clone()),
    })
}

pub(crate) fn show(
    arguments: &PlanRef,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let plan_id: PlanId = parse_plan_id(&arguments.plan)?;
    let environment: &Environment = invocation.environment;
    let journal: Option<OperationJournal> = session::open_existing_journal(environment)?;
    let stored: StoredPlan = load_plan(journal.as_ref(), environment, &plan_id)?;
    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let operation_id: Option<OperationId> = match &journal {
        Some(journal) => apply::existing_operation(journal, &plan_id)?
            .map(|operation| operation.operation_id().clone()),
        None => None,
    };
    let view = PlanView {
        scan_id: stored
            .document
            .as_ref()
            .and_then(|document| document.scan_id.clone()),
        explanation: explain(&outcome_of(&stored)?, &now.clock),
        stale_entries: Vec::new(),
        operation_id,
        cleanup_roots: stored.cleanup_roots(),
        has_plan_document: stored.document.is_some(),
        plan_document: stored.document_state.as_str(),
        discovery: None,
        owner: None,
        repository_warnings: Vec::new(),
        worktree: stored
            .plan
            .worktree
            .as_ref()
            .map(super::worktree::WorktreeView::of),
        duplicates: super::duplicates::DuplicatesPlanView::of(&stored.plan),
        note: "This command changed nothing.",
    };
    invocation.emit(Kind::Report, &view, PlanView::render)?;
    Ok(ExitStatus::Success)
}

/// Whether the CLI mode `mode` of `--only-modes` permits a plan of the
/// mode `plan`. `owner` permits an owner operation of each kind; a stop
/// plan has no CLI mode.
fn permits_mode(mode: CleanMode, plan: PlanMode) -> bool {
    use svalnir_core::plan::CleanupMode;
    matches!(
        (mode, plan),
        (CleanMode::Trash, PlanMode::Cleanup(CleanupMode::Trash))
            | (CleanMode::Restore, PlanMode::Cleanup(CleanupMode::Restore))
            | (
                CleanMode::Permanent,
                PlanMode::Cleanup(CleanupMode::Permanent)
            )
            | (CleanMode::Evict, PlanMode::Cleanup(CleanupMode::Evict))
            | (CleanMode::Owner, PlanMode::Owner(_))
    )
}

/// The error for a stored plan whose mode `--only-modes` does not permit.
fn mode_not_permitted(plan_id: &PlanId) -> ErrorBody {
    ErrorBody::new(
        "mode_not_permitted",
        ErrorFamily::Authority,
        ErrorStage::Admission,
        "the mode of the stored plan is not one of the modes that `--only-modes` permits; the command made no change",
    )
    .with_fields(&["only_modes"])
    .with_plan(plan_id.as_str())
}

/// The error for a `--digest` that is not the digest of the stored plan.
fn digest_mismatch(plan_id: &PlanId) -> ErrorBody {
    ErrorBody::new(
        "plan_digest_mismatch",
        ErrorFamily::Evidence,
        ErrorStage::Admission,
        "the digest is not the digest of the stored plan; show the plan again with `svalnir clean show` and approve that plan; the command made no change",
    )
    .with_fields(&["digest"])
    .with_plan(plan_id.as_str())
    .with_next_action(NextAction::PrepareNewPlan)
}

fn checked_mode(arguments: &CleanApplyArgs, plan: &Plan) -> Result<PlanMode, CommandFailure> {
    let plan_id = &plan.plan_id;
    // The digest that was shown for the approval must be that of the
    // stored plan. The approval then binds the same digest.
    if let Some(expected) = &arguments.digest
        && expected.as_str() != plan.digest().as_str()
    {
        return Err(digest_mismatch(plan_id).into());
    }
    let plan_mode: Option<PlanMode> = mode_of(plan);
    // An owner operation is a cleanup of its scope root.
    // The modes that the caller permits, for example `svalnir mcp`. With a
    // list, only a plan of a listed mode is applied: an owner operation
    // needs `owner` in the list, and a stop plan and a plan of no known
    // mode are refused.
    if !arguments.only_modes.is_empty() {
        let permitted: bool = plan_mode.is_some_and(|plan| {
            arguments
                .only_modes
                .iter()
                .any(|permitted| permits_mode(*permitted, plan))
        });
        if !permitted {
            return Err(mode_not_permitted(plan_id).into());
        }
    }
    let Some(mode @ (PlanMode::Cleanup(_) | PlanMode::Owner(_))) = plan_mode else {
        return Err(ErrorBody::new(
            "not_a_cleanup_plan",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "the plan is not a cleanup plan; a stop plan is applied by `svalnir processes stop`; the command made no change",
        )
        .with_fields(&["plan"])
        .with_plan(plan_id.as_str())
        .into());
    };
    Ok(mode)
}

pub(crate) fn apply(
    arguments: &CleanApplyArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let plan_id: PlanId = parse_plan_id(&arguments.plan.plan)?;
    let environment: &Environment = invocation.environment;
    let journal: Option<OperationJournal> = session::open_existing_journal(environment)?;
    // The principal of the request, and for a coding agent the switch of
    // the configuration in effect, before each other check.
    let principal = super::coding_agent::request_principal(arguments, journal.as_ref(), &plan_id)?;
    let stored: StoredPlan = load_plan(journal.as_ref(), environment, &plan_id)?;
    let plan_mode = checked_mode(arguments, &stored.plan)?;
    let authority = match &journal {
        Some(journal) => session::read_authority(journal)?.state,
        None => return Err(plan_not_found(plan_id.as_str()).into()),
    };
    // The sealed plan binds the cleanup root of each file target, so a
    // client with no plan document can apply the plan: the question then
    // has each path and no estimate. A document that is present and that
    // cannot be read, or that does not agree with the stored plan, is a
    // sign of a changed state directory: the plan is not applied. A plan
    // that was applied before is reported in each case.
    let applied_before: bool = match &journal {
        Some(journal) => apply::existing_operation(journal, &plan_id)?.is_some(),
        None => false,
    };
    if !applied_before
        && super::execution::uses_local_trash(&stored.plan, environment)
        && !environment.seams.full_disk_access().opens_gated_areas()
    {
        return Err(ErrorBody::new(
            "consent_required",
            ErrorFamily::Eligibility,
            ErrorStage::Dispatch,
            "Allow this client Full Disk Access before applying a local Trash plan.",
        )
        .into());
    }
    let unusable: Option<&'static str> = match stored.document_state {
        DocumentState::NotReadable => Some(
            "the plan document of this client cannot be read; prepare a new plan; the command made no change",
        ),
        DocumentState::Disagrees => Some(
            "the plan document of this client does not agree with the stored plan; prepare a new plan; the command made no change",
        ),
        DocumentState::Absent | DocumentState::Used => None,
    };
    if let Some(message) = unusable
        && !applied_before
    {
        return Err(ErrorBody::new(
            "plan_document_not_usable",
            ErrorFamily::Evidence,
            ErrorStage::Storage,
            message,
        )
        .with_plan(plan_id.as_str())
        .with_next_action(NextAction::PrepareNewPlan)
        .into());
    }
    // The limits of a request of a coding agent, for a plan of named
    // entries. A plan that was applied before is only reported: its
    // entries are not at their paths now.
    super::worktree::check_apply(&stored.plan, arguments, applied_before)?;
    if arguments.coding_agent
        && matches!(
            plan_mode,
            PlanMode::Cleanup(svalnir_core::plan::CleanupMode::Restore)
        )
    {
        return Err(mode_not_permitted(&plan_id).into());
    }
    if arguments.coding_agent
        && !applied_before
        && matches!(
            plan_mode,
            PlanMode::Cleanup(
                svalnir_core::plan::CleanupMode::Trash | svalnir_core::plan::CleanupMode::Permanent
            )
        )
    {
        super::coding_agent::check(&stored.plan, environment.home.as_deref())?;
    }
    drop(journal);
    // The question has each target and the cleanup roots. A clock that
    // cannot be read gives no question with a part of the scope.
    let now: Now = Now::read(&Host::open()?)?;
    // The confirmation of a worktree plan comes first in the question.
    let mut summary: String = super::worktree::question(&stored.plan);
    plan_view::render_question(
        &explain(&outcome_of(&stored)?, &now.clock),
        &stored.cleanup_roots(),
        &mut summary,
    );
    apply::run(
        ApplyFlow {
            plan: &stored.plan,
            document: stored.document.clone(),
            authority,
            control_plane: None,
            no_wait: arguments.apply.no_wait,
            yes: arguments.apply.yes,
            summary,
            what: "the apply of the plan",
            require_agent: arguments.require_agent,
            principal,
            request_id: None,
        },
        invocation,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use svalnir_core::policy::ProtectionFact;

    use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
    use svalnir_core::id::RootId;

    use super::{entry_protection, file_protection, root_id_of, roots_agree};
    use crate::commands::plan_store::RootRecord;
    use crate::test_support::{TempDirectory, volume_capacity};

    #[test]
    fn a_document_root_must_have_the_path_and_the_object_that_the_plan_binds() {
        let path = |text: &str| LosslessPath::from_bytes(text).unwrap();
        let object = |inode: u64| FileObjectEvidence {
            device: DeviceNumber::new(16_777_233),
            inode: InodeNumber::new(inode),
        };
        let (volume, _capacity, _foundation) = volume_capacity();
        let (a, b) = (path("/work/a"), path("/work/b"));
        let root_id: RootId = root_id_of(&a, object(2), &volume).unwrap();
        let roots = [RootRecord {
            root_id: root_id.clone(),
            path: a.clone(),
            object: object(2),
            volume,
        }];
        let (same, other) = (object(2), object(3));
        assert!(roots_agree(&roots, &[(&root_id, &a, &same)]));
        // The identity is the one of the root in both cases, so only the
        // comparison of the path and of the object refuses them.
        assert!(!roots_agree(&roots, &[(&root_id, &b, &same)]));
        assert!(!roots_agree(&roots, &[(&root_id, &a, &other)]));
    }

    #[test]
    fn a_link_entry_has_the_protection_of_its_own_location_and_of_its_target() {
        let directory = TempDirectory::new();
        let base = std::fs::canonicalize(directory.path()).unwrap();
        let (state, outside, work, home) = (
            base.join("state"),
            base.join("outside"),
            base.join("work"),
            base.join("home"),
        );
        for path in [&state, &outside, &work, &home] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::write(outside.join("file"), b"x").unwrap();
        std::fs::write(state.join("file"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.join("file"), state.join("link")).unwrap();
        std::os::unix::fs::symlink(state.join("file"), work.join("link")).unwrap();
        std::os::unix::fs::symlink(outside.join("file"), work.join("out")).unwrap();
        std::os::unix::fs::symlink(base.join("absent"), work.join("dangling")).unwrap();
        // The configured path of the state directory is a link to it.
        std::os::unix::fs::symlink(&state, base.join("state-link")).unwrap();
        let protection =
            |path: &Path| entry_protection(path, Some(home.as_path()), Some(state.as_path()));
        // A link in the state directory is protected, also when it points out.
        assert_eq!(protection(&state.join("link")), ProtectionFact::Protected);
        // A link whose target is in the state directory, and a link at the
        // configured path of the state directory, are protected: the
        // removal of the second one disconnects the journal.
        assert_eq!(protection(&work.join("link")), ProtectionFact::Protected);
        assert_eq!(
            protection(&base.join("state-link")),
            ProtectionFact::Protected
        );
        // A link to the home directory is protected in the same way.
        std::os::unix::fs::symlink(&home, base.join("home-link")).unwrap();
        assert_eq!(
            protection(&base.join("home-link")),
            ProtectionFact::Protected
        );
        // A link with no protected form is not protected, and a link with
        // no target has an unknown protection.
        assert_eq!(protection(&work.join("out")), ProtectionFact::NotProtected);
        assert_eq!(protection(&work.join("dangling")), ProtectionFact::Unknown);
        assert_eq!(
            protection(&outside.join("file")),
            ProtectionFact::NotProtected
        );
    }

    #[test]
    fn an_entry_with_no_resolved_state_directory_has_an_unknown_protection() {
        let directory = TempDirectory::new();
        let base = std::fs::canonicalize(directory.path()).unwrap();
        let home = base.join("home");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(base.join("file"), b"x").unwrap();
        assert_eq!(
            entry_protection(&base.join("file"), Some(home.as_path()), None),
            ProtectionFact::Unknown
        );
        // An entry whose directory does not resolve is unknown too.
        assert_eq!(
            entry_protection(&base.join("absent/file"), Some(home.as_path()), Some(&home)),
            ProtectionFact::Unknown
        );
    }

    #[test]
    fn the_home_directory_its_ancestors_and_the_state_directory_are_protected() {
        let home = Path::new("/Users/test");
        let state = Path::new("/Users/test/Library/Application Support/Svalnir");
        let protection = |path: &str| file_protection(Path::new(path), Some(home), Some(state));
        assert_eq!(protection("/Users/test"), ProtectionFact::Protected);
        assert_eq!(protection("/Users"), ProtectionFact::Protected);
        assert_eq!(
            protection("/Users/test/Library/Application Support/Svalnir/plans"),
            ProtectionFact::Protected
        );
        assert_eq!(protection("/Users/test/Library"), ProtectionFact::Protected);
        assert_eq!(
            protection("/Users/test/project/build"),
            ProtectionFact::NotProtected
        );
        assert_eq!(
            file_protection(Path::new("/tmp/x"), None, Some(state)),
            ProtectionFact::Unknown
        );
        // The catalog of the core crate also has the storage of the
        // operating system and the swap storage.
        assert_eq!(protection("/System/Library"), ProtectionFact::Protected);
        assert_eq!(
            protection("/private/var/vm/swapfile0"),
            ProtectionFact::Protected
        );
        assert_eq!(protection("/private"), ProtectionFact::Protected);
    }
}
