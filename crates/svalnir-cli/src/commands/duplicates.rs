//! `duplicates find`, `duplicates show`, and `clean plan --mode trash
//! --duplicates` (`docs/INTERFACES.md` section 4; backlog tasks `DUP-01`
//! and `DUP-02`).
//!
//! `duplicates find` and `duplicates show` change no file of the user: the
//! detection opens each file for reading only, and `--save` writes the
//! result to the state directory only. The plan of `clean plan --duplicates`
//! names each copy to move and seals the copy that stays; the coordinator
//! reads the two files again before each step.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;
use svalnir_agent::client::cleanup::duplicates::{
    DuplicateEntries, DuplicateSelectionError, DuplicateSelectionInputs, KeptView, result_root,
    select_duplicates,
};
use svalnir_agent::client::cleanup::trash::{ScanPlanInputs, ScanRoot, build_duplicate_scan_plan};
use svalnir_agent::client::storage::config_in_effect;
use svalnir_agent::duplicates::store::{self, StoreError};
use svalnir_agent::duplicates::{
    DetectionError, DetectionRequest, DetectionSource, NoDetectionObserver, find_duplicates,
};
use svalnir_agent::journal::OperationJournal;
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::scan::{CancellationToken, ScanResult, WallScanClock};
use svalnir_core::action::{Plan, TargetBinding};
use svalnir_core::config::ValidatedConfig;
use svalnir_core::digest::ContentDigest;
use svalnir_core::duplicate::{
    ByteFigure, DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_GROUPS, DEFAULT_MAX_MEMBERS, DEFAULT_MIN_SIZE,
    DuplicateCompletion, DuplicateLimits, DuplicateResult,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{DuplicateResultId, PlanId};
use svalnir_core::plan::{
    DuplicateSelection, ExcludedPaths, PlanExplanation, PlanOutcome, explain,
};
use svalnir_core::quantity::{EntryCount, Nanoseconds};

use super::clean::{EMPTY_PLAN_NOTE, PLAN_NOTE, PlanView, plan_error};
use super::plan_store::{self, PlanDocument, RootRecord};
use super::session::{self, ActiveConfig, Now, journal_error};
use super::{CommandFailure, Invocation, selection};
use crate::cli::{CleanMode, CleanPlanArgs, DuplicatesFindArgs, DuplicatesShowArgs};
use crate::environment::Environment;
use crate::host::Host;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::text::{escape, human_bytes, put_line};

/// The poll interval of the interrupt watcher.
const INTERRUPT_POLL: Duration = Duration::from_millis(50);

/// The largest number of groups that the text output lists.
const TEXT_GROUP_LIMIT: usize = 50;

const FIND_NOTE: &str = "This command changed no file of the user. A duplicate result gives no authority: name the copies to move with `svalnir clean plan --mode trash --duplicates RESULT_ID --entry PATH`; the plan keeps one copy of each group.";

/// Whether the result was saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SaveState {
    NotRequested,
    Saved,
    NotSavedInterrupted,
}

/// The result of `duplicates find` and `duplicates show`.
#[derive(Debug, Serialize)]
struct DuplicatesView {
    #[serde(flatten)]
    result: DuplicateResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    save: Option<SaveState>,
    note: &'static str,
}

fn figure_text(figure: &ByteFigure) -> String {
    match figure {
        ByteFigure::Available { bytes } => human_bytes(bytes.get()),
        ByteFigure::Unavailable { cause } => format!("not known ({cause})"),
    }
}

/// The summary lines of a result: the totals, the completion, and the
/// counts.
fn render_summary(result: &DuplicateResult, out: &mut String) {
    put_line!(
        out,
        "Duplicate result {} of {}: {} groups, {} reclaimable after a removal from the Trash",
        result.result_id,
        result.root.display_label(),
        result.groups.len(),
        human_bytes(result.reclaim_total.get())
    );
    put_line!(
        out,
        "Completion: {}. Files examined: {}, candidates: {}, read in full: {}, bytes read: {}.",
        completion_text(result.completion),
        result.counts.files_examined,
        result.counts.candidates,
        result.counts.read_in_full,
        human_bytes(result.counts.bytes_read.get())
    );
    let counts = &result.counts;
    put_line!(
        out,
        "Not candidates: {} below the minimum size, {} hard-linked, {} protected, {} in a repository, {} dataless, {} not readable, {} changed.",
        counts.below_minimum_size,
        counts.hard_linked,
        counts.protected,
        counts.in_repository,
        counts.dataless,
        counts.not_readable,
        counts.changed
    );
    if result.reclaim_unavailable > 0 {
        put_line!(
            out,
            "{} groups have no reclaim figure, because the private size of a member is not known.",
            result.reclaim_unavailable
        );
    }
    if result.groups_dropped > 0 {
        put_line!(
            out,
            "{} groups were dropped: a member changed during the detection or was not readable.",
            result.groups_dropped
        );
    }
}

impl DuplicatesView {
    fn render(&self) -> String {
        let result: &DuplicateResult = &self.result;
        let mut out = String::new();
        render_summary(result, &mut out);
        for (index, group) in result.groups.iter().take(TEXT_GROUP_LIMIT).enumerate() {
            put_line!(
                out,
                "\nGroup {}: {} copies of {}, reclaim {}{}",
                index + 1,
                group.members.len(),
                human_bytes(group.logical_bytes.get()),
                figure_text(&group.reclaim),
                if group.clones {
                    " (APFS clones share their blocks)"
                } else {
                    ""
                }
            );
            for member in &group.members {
                let mut marks: Vec<&str> = Vec::new();
                if member.excluded_path {
                    marks.push("excluded path, kept");
                }
                if member.clone_family {
                    marks.push("clone");
                }
                let marks: String = if marks.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", marks.join(", "))
                };
                put_line!(out, "  {}{marks}", member.path.display_label());
            }
            if group.members_omitted > 0 {
                put_line!(out, "  ... {} more copies", group.members_omitted);
            }
        }
        let more: u64 = result.groups_omitted.saturating_add(
            u64::try_from(result.groups.len().saturating_sub(TEXT_GROUP_LIMIT)).unwrap_or(0),
        );
        if more > 0 {
            put_line!(out, "\n... {more} more groups (see the JSON output)");
        }
        if !result.regions.is_empty() || result.regions_omitted > 0 {
            put_line!(
                out,
                "\nRegions that the walk could not read: {}",
                result.regions.len() as u64 + result.regions_omitted
            );
        }
        match self.save {
            Some(SaveState::Saved) => {
                put_line!(out, "\nSaved as {}.", result.result_id);
            }
            Some(SaveState::NotSavedInterrupted) => {
                out.push_str("\nThe detection was interrupted, so the result is not saved.\n");
            }
            _ => {}
        }
        put_line!(out, "\n{}", escape(self.note));
        out
    }

    fn status(&self) -> ExitStatus {
        match self.result.completion {
            DuplicateCompletion::Complete => ExitStatus::Success,
            DuplicateCompletion::Cancelled if self.save != Some(SaveState::Saved) => {
                ExitStatus::Interrupted
            }
            _ => ExitStatus::Partial,
        }
    }
}

const fn completion_text(completion: DuplicateCompletion) -> &'static str {
    match completion {
        DuplicateCompletion::Complete => "complete",
        DuplicateCompletion::Partial => "partial: the walk has a region that it could not read",
        DuplicateCompletion::LimitReached => "partial: a bound of the detection was reached",
        DuplicateCompletion::DeadlineReached => "partial: the longest duration was reached",
        DuplicateCompletion::Cancelled => "interrupted",
    }
}

fn request_error(code: &'static str, message: &str, fields: &'static [&'static str]) -> ErrorBody {
    ErrorBody::new(code, ErrorFamily::Request, ErrorStage::Arguments, message)
        .with_fields(fields)
        .with_next_action(NextAction::CorrectRequest)
}

fn detection_error(error: &DetectionError) -> ErrorBody {
    match error {
        DetectionError::Scan(scan) => super::scan::scan_error(scan),
        DetectionError::Root => request_error(
            "invalid_scan_root",
            "the root is not a directory that can be read; the command made no change",
            &["path"],
        ),
        DetectionError::Stale => super::clean::scan_stale(
            "the root of the saved scan is a different directory than at the scan",
        ),
        DetectionError::Limits | DetectionError::Identity => ErrorBody::new(
            "identity_unavailable",
            ErrorFamily::Native,
            ErrorStage::Collection,
            format!("the detection did not start: {error}; the command made no change"),
        ),
    }
}

fn store_error(error: &StoreError) -> ErrorBody {
    match error {
        StoreError::NotFound => ErrorBody::new(
            "duplicate_result_not_found",
            ErrorFamily::Evidence,
            ErrorStage::Storage,
            "no saved duplicate result has this ID: the result was not saved, or the retention removed it; the command made no change",
        )
        .with_fields(&["result"])
        .with_next_action(NextAction::RefreshObservation),
        StoreError::NotUsable => ErrorBody::new(
            "duplicate_result_not_usable",
            ErrorFamily::Evidence,
            ErrorStage::Storage,
            "the saved duplicate result has a different schema version or cannot be decoded; run `svalnir duplicates find --save` again; the command made no change",
        )
        .with_fields(&["result"])
        .with_next_action(NextAction::RefreshObservation),
        StoreError::NotPrivate => ErrorBody::new(
            "state_directory_not_private",
            ErrorFamily::Native,
            ErrorStage::Storage,
            "the state directory or its `duplicates` directory is not a private directory of this user; the command made no change",
        ),
        StoreError::Unavailable(source) => ErrorBody::new(
            "state_store_unavailable",
            ErrorFamily::Recording,
            ErrorStage::Storage,
            format!("the saved duplicate results are not available: {}", source.kind()),
        ),
    }
}

/// The identity of a duplicate result from its text.
fn parse_result_id(text: &str) -> Result<DuplicateResultId, ErrorBody> {
    DuplicateResultId::new(text).map_err(|_| {
        request_error(
            "invalid_result_id",
            "the duplicate result ID is not valid; use the ID that `svalnir duplicates find --save` printed",
            &["result"],
        )
    })
}

/// The protections of a detection: the catalog of protected file locations
/// and the `[protections].excluded_paths` of the revision in effect, or of
/// the template when no revision is in effect or it cannot be read. The
/// list only marks a member; each plan reads the revision in effect again.
fn protections(
    environment: &Environment,
) -> Result<(ProtectedLocations, ExcludedPaths), ErrorBody> {
    let in_effect: Option<ValidatedConfig> = environment
        .state_directory()
        .ok()
        .and_then(|directory| config_in_effect(&directory).ok().flatten());
    let validated: ValidatedConfig = match in_effect {
        Some(config) => config,
        None => svalnir_core::config::parse_and_validate("schema_version = 1\n")
            .result
            .map_err(|_| {
                ErrorBody::new(
                    "config_template_not_valid",
                    ErrorFamily::Native,
                    ErrorStage::Collection,
                    "the configuration template of this build is not valid; the command made no change",
                )
            })?,
    };
    let home: Option<PathBuf> = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok());
    let state: Option<PathBuf> = environment
        .state_directory()
        .ok()
        .and_then(|directory| resolved_location(&directory));
    let home_text: Option<LosslessPath> = home
        .as_ref()
        .and_then(|home| LosslessPath::from_path(home).ok());
    Ok((
        ProtectedLocations::from_resolved(home, state),
        ExcludedPaths::resolve(validated.protections(), home_text.as_ref()),
    ))
}

/// `path` with its symbolic links resolved. A path that does not exist yet
/// is its nearest existing ancestor, resolved, with the names below it: no
/// file is in a directory that does not exist, so that form protects the
/// same files. `None` when no ancestor resolves.
fn resolved_location(path: &std::path::Path) -> Option<PathBuf> {
    let mut missing: Vec<&std::ffi::OsStr> = Vec::new();
    let mut current: &std::path::Path = path;
    loop {
        match std::fs::canonicalize(current) {
            Ok(mut resolved) => {
                for name in missing.iter().rev() {
                    resolved.push(name);
                }
                return Some(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.file_name()?);
                current = current.parent()?;
            }
            Err(_) => return None,
        }
    }
}

/// Runs the detection and stops it when the user interrupts.
fn run_with_interrupt(
    request: &DetectionRequest<'_>,
    environment: &Environment,
) -> Result<DuplicateResult, DetectionError> {
    environment.interrupt.arm();
    let cancel = CancellationToken::new();
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !finished.load(Ordering::SeqCst) {
                if environment.interrupt.is_requested() {
                    cancel.cancel();
                    return;
                }
                std::thread::sleep(INTERRUPT_POLL);
            }
        });
        let result = find_duplicates(request, &cancel, &WallScanClock, &mut NoDetectionObserver);
        finished.store(true, Ordering::SeqCst);
        result
    })
}

pub(crate) fn find(
    arguments: &DuplicatesFindArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let scan: Option<ScanResult> = match (&arguments.path, &arguments.scan) {
        (Some(_), Some(_)) => return Err(super::inspect::option_not_accepted().into()),
        (None, None) => {
            return Err(request_error(
                "duplicates_source_required",
                "name a directory with `PATH` or a saved scan with `--scan SCAN_ID`; the command made no change",
                &["path", "scan"],
            )
            .into());
        }
        (None, Some(scan)) => Some(super::scan::load_scan(scan, environment)?),
        (Some(_), None) => None,
    };
    let root: Option<LosslessPath> = match &arguments.path {
        Some(path) => {
            let resolved: PathBuf = environment.resolve(path, &["path"])?;
            // The root has no symbolic link, so a plan can bind it.
            let resolved: PathBuf = std::fs::canonicalize(&resolved).unwrap_or(resolved);
            Some(LosslessPath::from_path(&resolved).map_err(|_| {
                request_error(
                    "invalid_scan_root",
                    "the path has no exact form; the command made no change",
                    &["path"],
                )
            })?)
        }
        None => None,
    };
    let (locations, excluded) = protections(environment)?;
    // The state directory is made before the work, so that a directory that
    // is not writable fails first.
    let state: Option<PathBuf> = if arguments.save {
        super::home::verify(environment)?;
        Some(environment.create_state_directory()?)
    } else {
        None
    };
    let consent = super::scan::consent_gate(environment);
    let result_id: DuplicateResultId =
        DuplicateResultId::new(session::new_id("dup")).map_err(|_| session::identity_error())?;
    let limits = DuplicateLimits {
        min_size: arguments.min_size.unwrap_or(DEFAULT_MIN_SIZE),
        max_entries: EntryCount::new(20_000_000),
        max_candidates: DEFAULT_MAX_CANDIDATES,
        max_duration: arguments
            .max_duration
            .map(|limit| Nanoseconds::try_from(limit).unwrap_or(Nanoseconds::new(u64::MAX))),
        max_groups: DEFAULT_MAX_GROUPS,
        max_members: DEFAULT_MAX_MEMBERS,
    };
    let source: DetectionSource<'_> = match (&root, &scan) {
        (Some(root), _) => DetectionSource::Root {
            root,
            consent: consent.as_ref(),
        },
        (None, Some(scan)) => DetectionSource::Scan(scan),
        (None, None) => return Err(super::inspect::option_not_accepted().into()),
    };
    let request = DetectionRequest {
        result_id: &result_id,
        source,
        limits,
        locations: &locations,
        excluded: &excluded,
    };
    let result: DuplicateResult =
        run_with_interrupt(&request, environment).map_err(|error| detection_error(&error))?;
    let save: SaveState = match &state {
        None => SaveState::NotRequested,
        Some(_) if result.completion == DuplicateCompletion::Cancelled => {
            SaveState::NotSavedInterrupted
        }
        Some(state) => {
            store::save(state, &result).map_err(|error| store_error(&error))?;
            SaveState::Saved
        }
    };
    let view = DuplicatesView {
        result,
        save: Some(save),
        note: FIND_NOTE,
    };
    invocation.emit(Kind::Snapshot, &view, DuplicatesView::render)?;
    Ok(view.status())
}

pub(crate) fn show(
    arguments: &DuplicatesShowArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let id: DuplicateResultId = parse_result_id(&arguments.result)?;
    let state: PathBuf = invocation.environment.state_directory()?;
    let result: DuplicateResult = store::load(&state, &id).map_err(|error| store_error(&error))?;
    let view = DuplicatesView {
        result,
        save: None,
        note: FIND_NOTE,
    };
    invocation.emit(Kind::Report, &view, DuplicatesView::render)?;
    Ok(ExitStatus::Success)
}

/// The duplicate binding of a plan, for `clean plan` and `clean show`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DuplicatesPlanView {
    /// The duplicate result that the user selected the copies from.
    pub(crate) result_id: DuplicateResultId,
    /// Each target with its kept copy.
    pub(crate) kept: Vec<KeptView>,
}

impl DuplicatesPlanView {
    /// The view of the sealed binding of `plan`, or `None` for a plan with
    /// no duplicate binding.
    pub(crate) fn of(plan: &Plan) -> Option<Self> {
        let binding = plan.duplicates.as_ref()?;
        let kept: Vec<KeptView> = binding
            .targets
            .iter()
            .filter_map(|record| {
                let TargetBinding::File(file) = &plan.target(&record.target_id)?.binding else {
                    return None;
                };
                let mut path: Vec<u8> = file.root_path.as_bytes().to_vec();
                path.push(b'/');
                path.extend_from_slice(file.relative_entry.as_bytes());
                Some(KeptView {
                    path: LosslessPath::from_bytes(path).ok()?,
                    kept_path: record.kept.path.clone(),
                    digest: record.content.clone(),
                    logical_bytes: record.logical_bytes,
                })
            })
            .collect();
        Some(Self {
            result_id: binding.result_id.clone(),
            kept,
        })
    }

    pub(crate) fn render(&self, out: &mut String) {
        put_line!(
            out,
            "\nCopies that stay (duplicate result {}):",
            self.result_id
        );
        for kept in &self.kept {
            put_line!(
                out,
                "  {}  is kept for  {}",
                kept.kept_path.display_label(),
                kept.path.display_label()
            );
        }
        out.push_str("Before each step, the coordinator reads the copy and the copy that stays again; a step whose files differ from the plan is skipped.\n");
    }
}

fn selection_error(error: &DuplicateSelectionError) -> ErrorBody {
    match error {
        DuplicateSelectionError::NotInResult(path) => request_error(
            "entry_not_in_result",
            &format!(
                "`{}` is not a member of a group of the duplicate result; the command made no change",
                path.display_label()
            ),
            &["entry"],
        ),
        DuplicateSelectionError::AllCopies(digest) => request_error(
            "duplicate_selection_all_copies",
            &format!(
                "the selection names each copy of the group {}, so no copy would stay; leave one copy out; the command made no change",
                ContentDigest::as_str(digest)
            ),
            &["entry"],
        ),
        DuplicateSelectionError::Identity => session::identity_error(),
    }
}

/// The checked request of a duplicate plan: the saved result, the named
/// members, and the cleanup root of the result. The selection is checked
/// before a file is read again or a journal is opened.
fn requested_selection(
    arguments: &CleanPlanArgs,
    environment: &Environment,
) -> Result<(DuplicateResult, BTreeSet<LosslessPath>, ScanRoot), ErrorBody> {
    let Some(result_text) = arguments.duplicates.as_deref() else {
        return Err(super::inspect::option_not_accepted());
    };
    if arguments.mode != CleanMode::Trash
        || arguments.scan.is_some()
        || arguments.rule.is_some()
        || arguments.profile.is_some()
        || arguments.include_clear
    {
        return Err(super::inspect::option_not_accepted());
    }
    if arguments.entries.is_empty() {
        return Err(request_error(
            "entry_required",
            "name each copy to move with `--entry PATH`; `svalnir duplicates show RESULT_ID` lists the groups; the command made no change",
            &["entry"],
        ));
    }
    let id: DuplicateResultId = parse_result_id(result_text)?;
    let result: DuplicateResult =
        store::load(&environment.state_directory()?, &id).map_err(|error| store_error(&error))?;
    let mut named: BTreeSet<LosslessPath> = BTreeSet::new();
    for entry in &arguments.entries {
        let resolved: PathBuf = environment.resolve(entry, &["entry"])?;
        let exact: LosslessPath = LosslessPath::from_path(&resolved).map_err(|_| {
            request_error(
                "entry_not_in_result",
                "an entry has no exact path form, so it is not a member of the duplicate result; the command made no change",
                &["entry"],
            )
        })?;
        // A path with a symbolic link names the member of its resolved form.
        let path: LosslessPath = if result.member(&exact).is_some() {
            exact
        } else {
            std::fs::canonicalize(&resolved)
                .ok()
                .and_then(|resolved| LosslessPath::from_path(&resolved).ok())
                .filter(|resolved| result.member(resolved).is_some())
                .unwrap_or(exact)
        };
        named.insert(path);
    }
    // The selection is checked before a file is read again or a journal is
    // opened.
    for path in &named {
        if result.member(path).is_none() {
            return Err(selection_error(&DuplicateSelectionError::NotInResult(
                path.clone(),
            )));
        }
    }
    let root: ScanRoot = result_root(&result).map_err(|error| match error {
        svalnir_agent::client::cleanup::trash::ScanRootError::Stale(detail) => ErrorBody::new(
            "duplicate_result_stale",
            ErrorFamily::Evidence,
            ErrorStage::Collection,
            format!("the duplicate result does not describe the current state: {detail}; run the detection again; the command made no change"),
        )
        .with_fields(&["duplicates"])
        .with_next_action(NextAction::RefreshObservation),
        other => super::clean::scan_root_error(other),
    })?;
    Ok((result, named, root))
}

/// `clean plan --mode trash --duplicates RESULT_ID --entry PATH...`.
pub(crate) fn plan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let (result, named, root) = requested_selection(arguments, environment)?;
    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let mut journal: OperationJournal = session::open_journal(environment)?;
    let authority = session::read_authority(&journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(&journal, &authority.state)?;

    let plan_text: String = session::new_id("plan");
    let plan_id: PlanId = PlanId::new(plan_text.clone()).map_err(|_| session::identity_error())?;
    let home: Option<PathBuf> = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok());
    let state_directory: Option<PathBuf> =
        std::fs::canonicalize(environment.state_directory()?).ok();
    let chosen: DuplicateEntries = select_duplicates(
        &result,
        &DuplicateSelectionInputs {
            root: &root,
            plan_text: &plan_text,
            home: home.as_deref(),
            state_directory: state_directory.as_deref(),
            named: &named,
        },
    )
    .map_err(|error| selection_error(&error))?;
    let home_text: Option<LosslessPath> = home
        .as_ref()
        .and_then(|home| LosslessPath::from_path(home).ok());
    let principal = session::principal();
    let outcome: PlanOutcome = build_duplicate_scan_plan(
        &ScanPlanInputs {
            plan_id: &plan_id,
            principal: &principal,
            policy_revision: &active.revision.revision_id,
            config: &config,
            clock: &now.clock,
            created_wall: now.wall,
            home: home_text.as_ref(),
            permanent: false,
            entries: &chosen.entries,
            preset: None,
        },
        &DuplicateSelection {
            result_id: &result.result_id,
            targets: &chosen.targets,
        },
    )
    .map_err(|error| plan_error(&error))?;
    selection::refuse_protected(&outcome)?;
    let record: RootRecord = RootRecord {
        root_id: root.root_id.clone(),
        path: root.path.clone(),
        object: root.object,
        volume: root.volume.clone(),
    };
    let has_plan: bool = outcome.plan.is_some();
    if let Some(plan) = &outcome.plan {
        // The journal has the sealed plan before the document names it.
        journal
            .try_record_plan(plan)
            .map_err(|error| journal_error(&error))?;
        let mut document =
            PlanDocument::new(plan_id.clone(), plan.digest().clone(), outcome.clone());
        document.roots = vec![record.clone()];
        plan_store::save_plan(environment, &document)?;
        plan_store::prune(environment);
    }
    let duplicates: Option<DuplicatesPlanView> =
        outcome.plan.as_ref().and_then(DuplicatesPlanView::of);
    let explanation: PlanExplanation = explain(&outcome, &now.clock);
    let view = PlanView {
        scan_id: None,
        explanation,
        stale_entries: chosen.stale,
        operation_id: None,
        cleanup_roots: has_plan.then_some(record.path).into_iter().collect(),
        has_plan_document: has_plan,
        plan_document: if has_plan { "used" } else { "absent" },
        discovery: None,
        owner: None,
        repository_warnings: Vec::new(),
        worktree: None,
        duplicates,
        note: if has_plan { PLAN_NOTE } else { EMPTY_PLAN_NOTE },
    };
    invocation.emit(Kind::Report, &view, PlanView::render)?;
    Ok(ExitStatus::Success)
}
